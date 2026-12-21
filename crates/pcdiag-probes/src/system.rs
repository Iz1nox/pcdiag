//! `SystemProbe` for Windows: computer name, elevation and domain
//! membership from local APIs (no WMI, no network except the AD lookup in
//! `computer_object_dn`).

use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::probe::{JoinStatus, SystemProbe};
use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA,
    ERROR_NO_SUCH_DOMAIN, GetLastError, HANDLE, HLOCAL, LocalFree, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::NetManagement::{
    NETSETUP_JOIN_STATUS, NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName,
    NetSetupUnjoined, NetSetupWorkgroupName,
};
use windows::Win32::Networking::ActiveDirectory::{
    DSROLE_PRIMARY_DOMAIN_INFO_BASIC, DsRoleFreeMemory, DsRoleGetPrimaryDomainInformation,
    DsRolePrimaryDomainInfoBasic,
};
use windows::Win32::Security::Authentication::Identity::{
    GetComputerObjectNameW, GetUserNameExW, NameFullyQualifiedDN, NameSamCompatible,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SESSION, WTS_INFO_CLASS, WTSDomainName, WTSFreeMemory, WTSQuerySessionInformationW,
    WTSUserName,
};
use windows::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR};

use crate::blocking::blocking;

/// Local calls answer in microseconds; this only guards against a hung
/// LSA. The AD lookup talks to a domain controller and gets longer.
const LOCAL_TIMEOUT: Duration = Duration::from_secs(5);
const AD_TIMEOUT: Duration = Duration::from_secs(8);

/// Machine roles of `DSROLE_MACHINE_ROLE` that mean "in a domain":
/// member workstation, member server, backup and primary DC.
const DOMAIN_ROLES: [i32; 4] = [1, 3, 4, 5];

#[derive(Debug, Default)]
pub struct WindowsSystem;

#[async_trait]
impl SystemProbe for WindowsSystem {
    async fn computer_name(&self) -> ProbeResult<String> {
        blocking(LOCAL_TIMEOUT, computer_name).await
    }

    async fn is_elevated(&self) -> ProbeResult<bool> {
        blocking(LOCAL_TIMEOUT, is_elevated).await
    }

    async fn join_status(&self) -> ProbeResult<JoinStatus> {
        blocking(LOCAL_TIMEOUT, join_status).await
    }

    async fn domain_dns_name(&self) -> ProbeResult<Option<String>> {
        blocking(LOCAL_TIMEOUT, domain_dns_name).await
    }

    async fn computer_object_dn(&self) -> ProbeResult<Option<String>> {
        // Outside a domain there is no object to look up (and the call
        // would only fail with a less clear error).
        if self.domain_dns_name().await?.is_none() {
            return Ok(None);
        }
        blocking(AD_TIMEOUT, computer_object_dn).await.map(Some)
    }

    async fn user_sid(&self) -> ProbeResult<String> {
        blocking(LOCAL_TIMEOUT, user_sid).await
    }

    async fn account_name(&self) -> ProbeResult<String> {
        blocking(LOCAL_TIMEOUT, account_name).await
    }

    async fn session_user(&self) -> ProbeResult<Option<String>> {
        blocking(LOCAL_TIMEOUT, session_user).await
    }
}

fn computer_name() -> ProbeResult<String> {
    let mut buffer = [0u16; 64];
    let mut len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: buffer and its length match.
    unsafe {
        GetComputerNameExW(
            ComputerNameNetBIOS,
            Some(PWSTR(buffer.as_mut_ptr())),
            &mut len,
        )
    }
    .map_err(|e| {
        win32_error(
            WIN32_ERROR::from_error(&e).unwrap_or_default(),
            "GetComputerNameExW",
        )
    })?;
    Ok(String::from_utf16_lossy(&buffer[..len as usize]))
}

fn is_elevated() -> ProbeResult<bool> {
    let mut token = HANDLE::default();
    // SAFETY: pseudo-handle of this process; token closed below.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.map_err(|e| {
        win32_error(
            WIN32_ERROR::from_error(&e).unwrap_or_default(),
            "OpenProcessToken",
        )
    })?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: output buffer is a TOKEN_ELEVATION of the given size.
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &mut returned,
        )
    };
    // SAFETY: token was opened above.
    unsafe {
        let _ = CloseHandle(token);
    }
    result.map_err(|e| {
        win32_error(
            WIN32_ERROR::from_error(&e).unwrap_or_default(),
            "GetTokenInformation",
        )
    })?;
    Ok(elevation.TokenIsElevated != 0)
}

fn user_sid() -> ProbeResult<String> {
    let mut token = HANDLE::default();
    // SAFETY: pseudo-handle of this process; token closed below.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.map_err(|e| {
        win32_error(
            WIN32_ERROR::from_error(&e).unwrap_or_default(),
            "OpenProcessToken",
        )
    })?;
    // TOKEN_USER is a pointer and a u32 followed by the SID itself; a SID
    // has at most 68 bytes, so 256 bytes always do. u64 keeps it aligned.
    let mut buffer = [0u64; 32];
    let mut returned = 0u32;
    // SAFETY: the buffer is writable and its size is given in bytes.
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            u32::try_from(size_of_val(&buffer)).unwrap_or(0),
            &mut returned,
        )
    };
    // SAFETY: token was opened above.
    unsafe {
        let _ = CloseHandle(token);
    }
    result.map_err(|e| {
        win32_error(
            WIN32_ERROR::from_error(&e).unwrap_or_default(),
            "GetTokenInformation",
        )
    })?;
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID
    // points into the same buffer.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = PWSTR::null();
    // SAFETY: sid is valid (above); the string is freed with LocalFree.
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(|e| {
        win32_error(
            WIN32_ERROR::from_error(&e).unwrap_or_default(),
            "ConvertSidToStringSidW",
        )
    })?;
    // SAFETY: text is a NUL-terminated string from the call above.
    let sid_text = unsafe { pwstr_to_string(text) };
    // SAFETY: allocated by ConvertSidToStringSidW with LocalAlloc.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
    }
    Ok(sid_text)
}

fn session_user() -> ProbeResult<Option<String>> {
    let user = session_text(WTSUserName)?;
    if user.is_empty() {
        return Ok(None);
    }
    Ok(Some(format!("{}\\{user}", session_text(WTSDomainName)?)))
}

/// One text about the session of this process.
fn session_text(class: WTS_INFO_CLASS) -> ProbeResult<String> {
    let mut buffer = PWSTR::null();
    let mut bytes = 0;
    // SAFETY: on success the call sets buffer to a NUL-terminated text,
    // freed below.
    unsafe {
        WTSQuerySessionInformationW(None, WTS_CURRENT_SESSION, class, &mut buffer, &mut bytes)
            .map_err(|e| {
                win32_error(
                    WIN32_ERROR::from_error(&e).unwrap_or_default(),
                    "WTSQuerySessionInformationW",
                )
            })?;
        let text = buffer.to_string().unwrap_or_default();
        WTSFreeMemory(buffer.as_ptr().cast());
        Ok(text)
    }
}

/// The name comes from the logon session kept by the LSA, so it does not
/// need a domain controller.
fn account_name() -> ProbeResult<String> {
    // DOMAIN (15) + backslash + user (at most 256).
    let mut buffer = [0u16; 512];
    let mut len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: buffer and its length match.
    let ok = unsafe {
        GetUserNameExW(
            NameSamCompatible,
            Some(PWSTR(buffer.as_mut_ptr())),
            &mut len,
        )
    };
    if !ok {
        // SAFETY: reads this thread's last error.
        return Err(win32_error(unsafe { GetLastError() }, "GetUserNameExW"));
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..end]))
}

fn join_status() -> ProbeResult<JoinStatus> {
    let mut name = PWSTR::null();
    let mut status = NETSETUP_JOIN_STATUS::default();
    // SAFETY: local query; the buffer is freed below.
    let code = unsafe { NetGetJoinInformation(PCWSTR::null(), &mut name, &mut status) };
    if code != 0 {
        return Err(win32_error(WIN32_ERROR(code), "NetGetJoinInformation"));
    }
    // SAFETY: on success `name` is a valid NUL-terminated string or null.
    let text = unsafe { pwstr_to_string(name) };
    // SAFETY: buffer allocated by NetGetJoinInformation.
    unsafe {
        let _ = NetApiBufferFree(Some(name.0.cast_const().cast()));
    }
    if status == NetSetupDomainName {
        Ok(JoinStatus::Domain(text))
    } else if status == NetSetupWorkgroupName {
        Ok(JoinStatus::Workgroup(text))
    } else if status == NetSetupUnjoined {
        Ok(JoinStatus::Unjoined)
    } else {
        Err(ProbeError::Other(format!(
            "NetGetJoinInformation: unknown status {}",
            status.0
        )))
    }
}

fn domain_dns_name() -> ProbeResult<Option<String>> {
    let mut buffer: *mut u8 = std::ptr::null_mut();
    // SAFETY: local query; the buffer is freed below.
    let code = unsafe {
        DsRoleGetPrimaryDomainInformation(PCWSTR::null(), DsRolePrimaryDomainInfoBasic, &mut buffer)
    };
    if code != 0 {
        return Err(win32_error(
            WIN32_ERROR(code),
            "DsRoleGetPrimaryDomainInformation",
        ));
    }
    // SAFETY: on success the buffer holds DSROLE_PRIMARY_DOMAIN_INFO_BASIC.
    let name = unsafe {
        let info = &*buffer.cast::<DSROLE_PRIMARY_DOMAIN_INFO_BASIC>();
        if DOMAIN_ROLES.contains(&info.MachineRole.0) {
            // NT4-style domains have no DNS name; fall back to NetBIOS.
            let dns = pwstr_to_string(info.DomainNameDns);
            Some(if dns.is_empty() {
                pwstr_to_string(info.DomainNameFlat)
            } else {
                dns
            })
        } else {
            None
        }
    };
    // SAFETY: buffer allocated by DsRoleGetPrimaryDomainInformation.
    unsafe { DsRoleFreeMemory(buffer.cast()) };
    Ok(name)
}

fn computer_object_dn() -> ProbeResult<String> {
    let mut len = 0u32;
    // First call asks for the size.
    // SAFETY: null buffer with zero length is the documented size query.
    let ok = unsafe { GetComputerObjectNameW(NameFullyQualifiedDN, None, &mut len) };
    if !ok {
        // SAFETY: reads this thread's last error.
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER && err != ERROR_MORE_DATA {
            return Err(win32_error(err, "GetComputerObjectNameW"));
        }
    }
    let mut buffer = vec![0u16; len as usize + 1];
    let mut len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: buffer and its length match.
    let ok = unsafe {
        GetComputerObjectNameW(
            NameFullyQualifiedDN,
            Some(PWSTR(buffer.as_mut_ptr())),
            &mut len,
        )
    };
    if !ok {
        // SAFETY: reads this thread's last error.
        return Err(win32_error(
            unsafe { GetLastError() },
            "GetComputerObjectNameW",
        ));
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..end]))
}

/// # Safety
/// `s` must be null or a valid NUL-terminated UTF-16 string.
unsafe fn pwstr_to_string(s: PWSTR) -> String {
    if s.is_null() {
        String::new()
    } else {
        // SAFETY: guaranteed by the caller.
        String::from_utf16_lossy(unsafe { s.as_wide() })
    }
}

fn win32_error(code: WIN32_ERROR, call: &str) -> ProbeError {
    match code {
        ERROR_ACCESS_DENIED => ProbeError::AccessDenied,
        // No domain controller could be reached.
        ERROR_NO_SUCH_DOMAIN => {
            ProbeError::Unavailable(format!("{call}: domain controller not reachable"))
        }
        other => ProbeError::Other(format!(
            "{call}: {} ({})",
            other.0,
            windows::core::HRESULT::from_win32(other.0).message()
        )),
    }
}
