//! Starting a service of Windows, through the Service Control Manager.

use std::time::{Duration, Instant};

use windows::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_REQUEST_TIMEOUT};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, StartServiceW,
};
use windows::core::{Error, HSTRING, PCWSTR, Result};

const POLL: Duration = Duration::from_millis(100);

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: opened by the calls below and closed only here.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// Starts a stopped service and waits until it runs. A running one needs
/// no rights at all.
pub(crate) fn start(name: &str, limit: Duration) -> Result<()> {
    let name = HSTRING::from(name);
    // SAFETY: plain calls with strings that outlive them.
    let manager =
        Handle(unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }?);
    let open = |access| unsafe { OpenServiceW(manager.0, &name, access) }.map(Handle);
    let service = open(SERVICE_QUERY_STATUS)?;
    if state(&service)? == SERVICE_RUNNING {
        return Ok(());
    }
    let starter = open(SERVICE_START)?;
    // SAFETY: the handle is open; no arguments for the service.
    if let Err(err) = unsafe { StartServiceW(starter.0, None) }
        && err.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult()
    {
        return Err(err);
    }
    let started = Instant::now();
    while state(&service)? != SERVICE_RUNNING {
        if started.elapsed() >= limit {
            return Err(Error::from_hresult(
                ERROR_SERVICE_REQUEST_TIMEOUT.to_hresult(),
            ));
        }
        std::thread::sleep(POLL);
    }
    Ok(())
}

fn state(service: &Handle) -> Result<SERVICE_STATUS_CURRENT_STATE> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: the handle is open and the structure is ours.
    unsafe { QueryServiceStatus(service.0, &raw mut status) }?;
    Ok(status.dwCurrentState)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing is started here: RpcSs runs in every Windows.
    #[test]
    fn a_running_service_is_left_alone_and_a_missing_one_is_an_error() {
        start("RpcSs", Duration::from_secs(1)).unwrap();
        let err = start("pcdiag-nie-ma", Duration::from_secs(1)).unwrap_err();
        // ERROR_SERVICE_DOES_NOT_EXIST
        assert_eq!(err.code().0.cast_unsigned(), 0x8007_0424);
    }
}
