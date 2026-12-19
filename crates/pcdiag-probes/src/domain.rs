//! `DomainProbe` for Windows: the DC locator (`DsGetDcNameW`) and the
//! Netlogon secure channel query and verification (`I_NetLogonControl2`).

use std::net::IpAddr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pcdiag_core::probe::{
    DcInfo, DomainProbe, KerberosTicket, LdapOutcome, LdapStage, SecureChannel,
};
use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::Foundation::{HANDLE, LUID, NTSTATUS};
use windows::Win32::NetworkManagement::NetManagement::{
    I_NetLogonControl2, NETLOGON_CONTROL_TC_QUERY, NETLOGON_CONTROL_TC_VERIFY, NETLOGON_INFO_2,
    NETLOGON_VERIFY_STATUS_RETURNED, NetApiBufferFree,
};
use windows::Win32::Networking::ActiveDirectory::{
    DOMAIN_CONTROLLER_INFOW, DS_CLOSEST_FLAG, DS_DIRECTORY_SERVICE_REQUIRED, DS_FORCE_REDISCOVERY,
    DS_GC_FLAG, DS_IS_DNS_NAME, DS_PDC_FLAG, DS_RETURN_DNS_NAME, DS_TIMESERV_FLAG,
    DS_WRITABLE_FLAG, DsGetDcNameW,
};
use windows::Win32::Networking::Ldap::{
    LDAP, LDAP_OPT_AREC_EXCLUSIVE, LDAP_OPT_PROTOCOL_VERSION, LDAP_OPT_REFERRALS, LDAP_SCOPE_BASE,
    LDAP_TIMEVAL, LDAP_VERSION3, LDAPMessage, LdapGetLastError, ldap_bind_sW, ldap_connect,
    ldap_first_entry, ldap_get_valuesW, ldap_initW, ldap_msgfree, ldap_search_stW,
    ldap_set_optionW, ldap_sslinitW, ldap_unbind, ldap_value_freeW,
};
use windows::Win32::Security::Authentication::Identity::{
    GetUserNameExW, KERB_QUERY_TKT_CACHE_EX_RESPONSE, KERB_QUERY_TKT_CACHE_REQUEST,
    KERB_TICKET_CACHE_INFO_EX, KerbQueryTicketCacheExMessage, LSA_STRING, LSA_UNICODE_STRING,
    LsaCallAuthenticationPackage, LsaConnectUntrusted, LsaDeregisterLogonProcess,
    LsaFreeReturnBuffer, LsaLookupAuthenticationPackage, NameSamCompatible,
};
use windows::core::{HSTRING, PCWSTR, PSTR, PWSTR};

use crate::blocking::blocking;

/// The locator may try DNS, then NetBIOS broadcasts; on a network without
/// a controller that takes several seconds.
const LOCATOR_TIMEOUT: Duration = Duration::from_secs(8);
const NETLOGON_TIMEOUT: Duration = Duration::from_secs(8);
const LOCAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Connect and search have their own 3 s limits; the bind has none, so
/// the whole session gets this.
const LDAP_TIMEOUT: Duration = Duration::from_secs(8);
const LDAP_STEP_SECONDS: i32 = 3;
/// `LDAP_AUTH_NEGOTIATE` of winldap.h (`LDAP_AUTH_OTHERKIND | 0x0400`),
/// not in the generated bindings: the user's Kerberos or NTLM logon.
const LDAP_AUTH_NEGOTIATE: u32 = 0x0486;

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NO_SUCH_DOMAIN: u32 = 1355;

#[derive(Debug, Default)]
pub struct WindowsDomain;

#[async_trait]
impl DomainProbe for WindowsDomain {
    async fn find_dc(&self, domain: &str, rediscover: bool) -> ProbeResult<Option<DcInfo>> {
        let domain = domain.to_owned();
        blocking(LOCATOR_TIMEOUT, move || find_dc(&domain, rediscover)).await
    }

    async fn secure_channel(&self, domain: &str) -> ProbeResult<SecureChannel> {
        let domain = domain.to_owned();
        blocking(NETLOGON_TIMEOUT, move || {
            secure_channel(&domain, NETLOGON_CONTROL_TC_QUERY)
        })
        .await
    }

    async fn verify_secure_channel(&self, domain: &str) -> ProbeResult<SecureChannel> {
        let domain = domain.to_owned();
        blocking(NETLOGON_TIMEOUT, move || {
            secure_channel(&domain, NETLOGON_CONTROL_TC_VERIFY)
        })
        .await
    }

    async fn logon_user(&self) -> ProbeResult<String> {
        blocking(LOCAL_TIMEOUT, logon_user).await
    }

    async fn kerberos_tickets(&self) -> ProbeResult<Vec<KerberosTicket>> {
        blocking(LOCAL_TIMEOUT, kerberos_tickets).await
    }

    async fn ldap(&self, host: &str, ssl: bool, bind: bool) -> ProbeResult<LdapOutcome> {
        let host = host.to_owned();
        blocking(LDAP_TIMEOUT, move || Ok(ldap_session(&host, ssl, bind))).await
    }
}

/// # Safety
/// `s` must be null or a valid NUL-terminated UTF-16 string.
unsafe fn text(s: PWSTR) -> Option<String> {
    if s.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller.
    let value = String::from_utf16_lossy(unsafe { s.as_wide() });
    Some(
        value
            .trim_start_matches('\\')
            .trim_end_matches('.')
            .to_owned(),
    )
    .filter(|v| !v.is_empty())
}

fn find_dc(domain: &str, rediscover: bool) -> ProbeResult<Option<DcInfo>> {
    let mut flags = DS_DIRECTORY_SERVICE_REQUIRED | DS_IS_DNS_NAME | DS_RETURN_DNS_NAME;
    if rediscover {
        flags |= DS_FORCE_REDISCOVERY;
    }
    let mut info: *mut DOMAIN_CONTROLLER_INFOW = std::ptr::null_mut();
    let started = Instant::now();
    // SAFETY: valid strings and out pointer; the buffer is freed below.
    let code = unsafe {
        DsGetDcNameW(
            PCWSTR::null(),
            &HSTRING::from(domain),
            None,
            PCWSTR::null(),
            flags,
            &raw mut info,
        )
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match code {
        0 => {}
        ERROR_NO_SUCH_DOMAIN => return Ok(None),
        ERROR_ACCESS_DENIED => return Err(ProbeError::AccessDenied),
        other => {
            return Err(ProbeError::Other(format!(
                "DsGetDcNameW: {other} ({})",
                windows::core::HRESULT::from_win32(other).message()
            )));
        }
    }
    // SAFETY: success returns a valid structure owned by us.
    let result = unsafe {
        let i = &*info;
        DcInfo {
            name: text(i.DomainControllerName).unwrap_or_default(),
            address: text(i.DomainControllerAddress).and_then(|a| a.parse::<IpAddr>().ok()),
            domain: text(i.DomainName).unwrap_or_default(),
            forest: text(i.DnsForestName),
            dc_site: text(i.DcSiteName),
            client_site: text(i.ClientSiteName),
            is_pdc: i.Flags & DS_PDC_FLAG != 0,
            is_gc: i.Flags & DS_GC_FLAG != 0,
            is_time_server: i.Flags & DS_TIMESERV_FLAG != 0,
            is_writable: i.Flags & DS_WRITABLE_FLAG != 0,
            is_closest: i.Flags & DS_CLOSEST_FLAG != 0,
            elapsed_ms,
        }
    };
    // SAFETY: allocated by DsGetDcNameW, freed once.
    unsafe {
        let _ = NetApiBufferFree(Some(info.cast_const().cast()));
    }
    Ok(Some(result))
}

/// `function`: `NETLOGON_CONTROL_TC_QUERY` (anyone) or
/// `NETLOGON_CONTROL_TC_VERIFY` (admins only).
fn secure_channel(domain: &str, function: u32) -> ProbeResult<SecureChannel> {
    let name = HSTRING::from(domain);
    // Data points at a NETLOGON_CONTROL_DATA_INFORMATION union whose member
    // is the domain name pointer: so a pointer to the pointer, as in C's
    // `(LPBYTE)&DomainName`. Passing the string itself made RPC read its
    // characters as an address and crash the process (lab, 0xC0000005).
    let name_ptr: *const u16 = name.as_ptr();
    let mut buffer: *mut u8 = std::ptr::null_mut();
    // SAFETY: level 2 with TC_QUERY or TC_VERIFY takes a pointer to the domain name
    // pointer (both live for the call) and returns NETLOGON_INFO_2, freed
    // below.
    let code = unsafe {
        I_NetLogonControl2(
            PCWSTR::null(),
            function,
            2,
            (&raw const name_ptr).cast(),
            &raw mut buffer,
        )
    };
    if code == ERROR_ACCESS_DENIED {
        // The caller may not ask; not the same as a channel status of 5
        // (the controller refused the computer's password).
        return Err(ProbeError::AccessDenied);
    }
    if code != 0 {
        // The call itself failed (Netlogon not running, not a member...):
        // report the status the way the channel would.
        return Ok(SecureChannel {
            dc: None,
            status: code,
            verification: None,
        });
    }
    // SAFETY: success returns a NETLOGON_INFO_2 we own.
    let result = unsafe {
        let info = &*buffer.cast::<NETLOGON_INFO_2>();
        SecureChannel {
            dc: text(info.netlog2_trusted_dc_name),
            status: info.netlog2_tc_connection_status,
            // With TC_VERIFY this member holds the verification status.
            verification: (info.netlog2_flags & NETLOGON_VERIFY_STATUS_RETURNED != 0)
                .then_some(info.netlog2_pdc_connection_status),
        }
    };
    // SAFETY: allocated by I_NetLogonControl2, freed once.
    unsafe {
        let _ = NetApiBufferFree(Some(buffer.cast_const().cast()));
    }
    Ok(result)
}

fn logon_user() -> ProbeResult<String> {
    let mut len = 0u32;
    // SAFETY: size query with no buffer.
    let _ = unsafe { GetUserNameExW(NameSamCompatible, None, &raw mut len) };
    if len == 0 {
        return Err(ProbeError::Other(format!(
            "GetUserNameExW: {}",
            windows::core::Error::from_thread()
        )));
    }
    let mut buffer = vec![0u16; len as usize + 1];
    // SAFETY: the buffer holds `len` characters.
    let ok = unsafe {
        GetUserNameExW(
            NameSamCompatible,
            Some(PWSTR(buffer.as_mut_ptr())),
            &raw mut len,
        )
    };
    if !ok {
        return Err(ProbeError::Other(format!(
            "GetUserNameExW: {}",
            windows::core::Error::from_thread()
        )));
    }
    Ok(String::from_utf16_lossy(&buffer[..len as usize]))
}

fn nt_error(status: NTSTATUS, call: &str) -> ProbeError {
    ProbeError::Other(format!("{call}: NTSTATUS 0x{:08X}", status.0))
}

/// # Safety
/// `s` must describe valid UTF-16 memory or be empty.
unsafe fn unicode(s: &LSA_UNICODE_STRING) -> String {
    if s.Buffer.is_null() || s.Length == 0 {
        return String::new();
    }
    // SAFETY: Length is in bytes, guaranteed valid by the caller.
    let chars = unsafe { std::slice::from_raw_parts(s.Buffer.0, usize::from(s.Length) / 2) };
    String::from_utf16_lossy(chars)
}

/// FILETIME ticks to Unix seconds; the "never" value stays far away.
fn unix_seconds(filetime: i64) -> i64 {
    filetime / 10_000_000 - 11_644_473_600
}

/// Closes the LSA connection on every path.
struct Lsa(HANDLE);

impl Drop for Lsa {
    fn drop(&mut self) {
        // SAFETY: a handle from LsaConnectUntrusted, closed once.
        unsafe {
            let _ = LsaDeregisterLogonProcess(self.0);
        }
    }
}

fn kerberos_tickets() -> ProbeResult<Vec<KerberosTicket>> {
    let mut handle = HANDLE::default();
    // SAFETY: out pointer to a handle.
    let status = unsafe { LsaConnectUntrusted(&raw mut handle) };
    if status.is_err() {
        return Err(nt_error(status, "LsaConnectUntrusted"));
    }
    let lsa = Lsa(handle);
    let mut name = *b"Kerberos";
    let package_name = LSA_STRING {
        Length: 8,
        MaximumLength: 8,
        Buffer: PSTR(name.as_mut_ptr()),
    };
    let mut package = 0u32;
    // SAFETY: valid handle, string and out pointer.
    let status =
        unsafe { LsaLookupAuthenticationPackage(lsa.0, &raw const package_name, &raw mut package) };
    if status.is_err() {
        return Err(nt_error(status, "LsaLookupAuthenticationPackage"));
    }
    // LogonId 0 = the caller's own logon session.
    let request = KERB_QUERY_TKT_CACHE_REQUEST {
        MessageType: KerbQueryTicketCacheExMessage,
        LogonId: LUID::default(),
    };
    let mut response: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut length = 0u32;
    let mut protocol = 0i32;
    // SAFETY: the request lives across the call; the response is freed below.
    let status = unsafe {
        LsaCallAuthenticationPackage(
            lsa.0,
            package,
            (&raw const request).cast(),
            u32::try_from(size_of::<KERB_QUERY_TKT_CACHE_REQUEST>()).unwrap_or(u32::MAX),
            Some(&raw mut response),
            Some(&raw mut length),
            Some(&raw mut protocol),
        )
    };
    if status.is_err() {
        return Err(nt_error(status, "LsaCallAuthenticationPackage"));
    }
    if protocol != 0 {
        if !response.is_null() {
            // SAFETY: LSA buffer, freed once.
            unsafe {
                let _ = LsaFreeReturnBuffer(response);
            }
        }
        // No logon session with Kerberos (a local account): no tickets.
        return Ok(Vec::new());
    }
    if response.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: on success the LSA returns a KERB_QUERY_TKT_CACHE_EX_RESPONSE
    // whose ticket array holds CountOfTickets entries.
    let tickets = unsafe {
        let head = &*response.cast::<KERB_QUERY_TKT_CACHE_EX_RESPONSE>();
        let first = (&raw const head.Tickets).cast::<KERB_TICKET_CACHE_INFO_EX>();
        std::slice::from_raw_parts(first, head.CountOfTickets as usize)
            .iter()
            .map(|t| KerberosTicket {
                server: unicode(&t.ServerName),
                realm: unicode(&t.ServerRealm),
                start: unix_seconds(t.StartTime),
                end: unix_seconds(t.EndTime),
                renew_until: if t.RenewTime > 0 {
                    unix_seconds(t.RenewTime)
                } else {
                    0
                },
                encryption: t.EncryptionType,
            })
            .collect()
    };
    // SAFETY: LSA buffer, freed once.
    unsafe {
        let _ = LsaFreeReturnBuffer(response);
    }
    Ok(tickets)
}

/// Unbinds (and frees) the session on every path.
struct Session(*mut LDAP);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: a session from ldap_initW / ldap_sslinitW, freed once.
        unsafe {
            let _ = ldap_unbind(self.0);
        }
    }
}

/// Frees a search result on every path.
struct Message(*mut LDAPMessage);

impl Drop for Message {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a result from ldap_search_stW, freed once.
            unsafe {
                let _ = ldap_msgfree(self.0);
            }
        }
    }
}

fn ldap_session(host: &str, ssl: bool, bind: bool) -> LdapOutcome {
    let started = Instant::now();
    let mut outcome = LdapOutcome {
        failed: None,
        naming_context: None,
        elapsed_ms: 0,
    };
    let failed = ldap_steps(host, ssl, bind, &mut outcome);
    outcome.failed = failed;
    outcome.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    outcome
}

fn ldap_steps(
    host: &str,
    ssl: bool,
    bind: bool,
    outcome: &mut LdapOutcome,
) -> Option<(LdapStage, u32)> {
    let name = HSTRING::from(host);
    // SAFETY: a valid host name; the session is freed by `Session`.
    let ld = unsafe {
        if ssl {
            ldap_sslinitW(&name, 636, 1)
        } else {
            ldap_initW(&name, 389)
        }
    };
    if ld.is_null() {
        // SAFETY: plain call.
        return Some((LdapStage::Connect, unsafe { LdapGetLastError() }));
    }
    let session = Session(ld);
    let version = LDAP_VERSION3;
    // SAFETY: options of a live session; on/off options take the value
    // itself as the pointer (LDAP_OPT_ON = 1, LDAP_OPT_OFF = 0).
    unsafe {
        let _ = ldap_set_optionW(
            session.0,
            LDAP_OPT_PROTOCOL_VERSION as i32,
            (&raw const version).cast(),
        );
        let _ = ldap_set_optionW(session.0, LDAP_OPT_REFERRALS as i32, std::ptr::null());
        // The host is one controller: no SRV lookup for other ones.
        let _ = ldap_set_optionW(
            session.0,
            LDAP_OPT_AREC_EXCLUSIVE as i32,
            std::ptr::without_provenance(1), // LDAP_OPT_ON
        );
    }
    let mut timeout = LDAP_TIMEVAL {
        tv_sec: LDAP_STEP_SECONDS,
        tv_usec: 0,
    };
    // SAFETY: live session, valid timeout.
    let code = unsafe { ldap_connect(session.0, &raw mut timeout) };
    if code != 0 {
        return Some((LdapStage::Connect, code));
    }

    let attribute: Vec<u16> = "defaultNamingContext\0".encode_utf16().collect();
    let attributes = [attribute.as_ptr(), std::ptr::null()];
    let mut result = Message(std::ptr::null_mut());
    // SAFETY: live session; the attribute list is NULL-terminated.
    let code = unsafe {
        ldap_search_stW(
            session.0,
            &HSTRING::new(),
            LDAP_SCOPE_BASE,
            &HSTRING::from("(objectClass=*)"),
            attributes.as_ptr(),
            0,
            &raw mut timeout,
            &raw mut result.0,
        )
    };
    if code != 0 {
        return Some((LdapStage::RootDse, code));
    }
    // SAFETY: a successful result; values are freed after reading.
    unsafe {
        let entry = ldap_first_entry(session.0, result.0);
        if !entry.is_null() {
            let values = ldap_get_valuesW(session.0, entry, PCWSTR(attribute.as_ptr()));
            if !values.is_null() {
                outcome.naming_context = text(*values);
                let _ = ldap_value_freeW(Some(values.cast_const().cast()));
            }
        }
    }

    if bind {
        // SAFETY: live session; NULL name and credentials = current user.
        let code = unsafe {
            ldap_bind_sW(
                session.0,
                PCWSTR::null(),
                PCWSTR::null(),
                LDAP_AUTH_NEGOTIATE,
            )
        };
        if code != 0 {
            return Some((LdapStage::Bind, code));
        }
    }
    None
}
