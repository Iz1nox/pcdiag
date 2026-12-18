//! `DomainProbe` for Windows: the DC locator (`DsGetDcNameW`) and the
//! Netlogon secure channel query (`I_NetLogonControl2`).

use std::net::IpAddr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pcdiag_core::probe::{DcInfo, DomainProbe, SecureChannel};
use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::NetworkManagement::NetManagement::{
    I_NetLogonControl2, NETLOGON_CONTROL_TC_QUERY, NETLOGON_INFO_2, NetApiBufferFree,
};
use windows::Win32::Networking::ActiveDirectory::{
    DOMAIN_CONTROLLER_INFOW, DS_CLOSEST_FLAG, DS_DIRECTORY_SERVICE_REQUIRED, DS_FORCE_REDISCOVERY,
    DS_GC_FLAG, DS_IS_DNS_NAME, DS_PDC_FLAG, DS_RETURN_DNS_NAME, DS_TIMESERV_FLAG,
    DS_WRITABLE_FLAG, DsGetDcNameW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::blocking::blocking;

/// The locator may try DNS, then NetBIOS broadcasts; on a network without
/// a controller that takes several seconds.
const LOCATOR_TIMEOUT: Duration = Duration::from_secs(8);
const NETLOGON_TIMEOUT: Duration = Duration::from_secs(8);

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
        blocking(NETLOGON_TIMEOUT, move || secure_channel(&domain)).await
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

fn secure_channel(domain: &str) -> ProbeResult<SecureChannel> {
    let name = HSTRING::from(domain);
    let mut buffer: *mut u8 = std::ptr::null_mut();
    // SAFETY: level 2 with TC_QUERY takes the domain name as data and
    // returns NETLOGON_INFO_2, freed below.
    let code = unsafe {
        I_NetLogonControl2(
            PCWSTR::null(),
            NETLOGON_CONTROL_TC_QUERY,
            2,
            name.as_ptr().cast(),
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
        });
    }
    // SAFETY: success returns a NETLOGON_INFO_2 we own.
    let result = unsafe {
        let info = &*buffer.cast::<NETLOGON_INFO_2>();
        SecureChannel {
            dc: text(info.netlog2_trusted_dc_name),
            status: info.netlog2_tc_connection_status,
        }
    };
    // SAFETY: allocated by I_NetLogonControl2, freed once.
    unsafe {
        let _ = NetApiBufferFree(Some(buffer.cast_const().cast()));
    }
    Ok(result)
}
