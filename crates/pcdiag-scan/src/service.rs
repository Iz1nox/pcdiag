//! Starting and restarting a service of Windows, through the Service Control Manager.

use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_REQUEST_TIMEOUT,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, ENUM_SERVICE_STATUSW, EnumDependentServicesW,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT,
    SERVICE_ACTIVE, SERVICE_CONTROL_STOP, SERVICE_ENUMERATE_DEPENDENTS, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, StartServiceW,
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
    let manager = manager()?;
    let service = open(&manager, name, SERVICE_QUERY_STATUS)?;
    if state(&service)? == SERVICE_RUNNING {
        return Ok(());
    }
    let starter = open(&manager, name, SERVICE_START)?;
    // SAFETY: the handle is open; no arguments for the service.
    if let Err(err) = unsafe { StartServiceW(starter.0, None) }
        && err.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult()
    {
        return Err(err);
    }
    wait(&service, SERVICE_RUNNING, Instant::now() + limit)
}

/// Stops a service together with the running ones that depend on it, and
/// starts them all again. Returns their names, the service first. A
/// stopped service is only started.
pub(crate) fn restart(name: &str, limit: Duration) -> Result<Vec<String>> {
    let manager = manager()?;
    let service = open(
        &manager,
        name,
        SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS | SERVICE_STOP | SERVICE_START,
    )?;
    let dependents = if state(&service)? == SERVICE_STOPPED {
        Vec::new()
    } else {
        running_dependents(&service)?
    };
    let deadline = Instant::now() + limit;
    let stopped = dependents
        .iter()
        .try_for_each(|name| {
            stop(
                &open(&manager, name, SERVICE_QUERY_STATUS | SERVICE_STOP)?,
                deadline,
            )
        })
        .and_then(|()| stop(&service, deadline));
    // Also after a failure: what was stopped must run again.
    let mut names = vec![name.to_owned()];
    names.extend(dependents.into_iter().rev());
    let mut started = Ok(());
    for name in &names {
        let result = start(name, limit);
        started = started.and(result);
    }
    stopped.and(started).map(|()| names)
}

fn stop(service: &Handle, deadline: Instant) -> Result<()> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: the handle is open and the structure is ours.
    if let Err(err) = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &raw mut status) }
        && err.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult()
        // It stops already.
        && state(service)? != SERVICE_STOP_PENDING
    {
        return Err(err);
    }
    wait(service, SERVICE_STOPPED, deadline)
}

fn wait(service: &Handle, wanted: SERVICE_STATUS_CURRENT_STATE, deadline: Instant) -> Result<()> {
    while state(service)? != wanted {
        if Instant::now() >= deadline {
            return Err(Error::from_hresult(
                ERROR_SERVICE_REQUEST_TIMEOUT.to_hresult(),
            ));
        }
        std::thread::sleep(POLL);
    }
    Ok(())
}

/// In the order in which they have to be stopped.
fn running_dependents(service: &Handle) -> Result<Vec<String>> {
    let (mut needed, mut count) = (0, 0);
    // SAFETY: without a buffer the call only measures.
    let measured = unsafe {
        EnumDependentServicesW(
            service.0,
            SERVICE_ACTIVE,
            None,
            0,
            &raw mut needed,
            &raw mut count,
        )
    };
    match measured {
        Ok(()) => return Ok(Vec::new()),
        Err(err) if err.code() == ERROR_MORE_DATA.to_hresult() => {}
        Err(err) => return Err(err),
    }
    let size = size_of::<ENUM_SERVICE_STATUSW>();
    // The names lie behind the structures, in the same buffer.
    let length = usize::try_from(needed).unwrap_or(0).div_ceil(size);
    let mut buffer = vec![ENUM_SERVICE_STATUSW::default(); length];
    // SAFETY: the buffer has at least `needed` bytes and outlives the
    // names read from it.
    unsafe {
        EnumDependentServicesW(
            service.0,
            SERVICE_ACTIVE,
            Some(buffer.as_mut_ptr()),
            needed,
            &raw mut needed,
            &raw mut count,
        )?;
        buffer
            .iter()
            .take(usize::try_from(count).unwrap_or(0))
            .map(|entry| entry.lpServiceName.to_string().map_err(Error::from))
            .collect()
    }
}

fn manager() -> Result<Handle> {
    // SAFETY: this computer and its default database.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.map(Handle)
}

fn open(manager: &Handle, name: &str, access: u32) -> Result<Handle> {
    // SAFETY: the string outlives the call.
    unsafe { OpenServiceW(manager.0, &HSTRING::from(name), access) }.map(Handle)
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

    #[test]
    fn dependents_are_listed_and_a_missing_service_is_not_restarted() {
        let service = open(
            &manager().unwrap(),
            "EventSystem",
            SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS,
        )
        .unwrap();
        let names = running_dependents(&service).unwrap();
        assert!(
            names.iter().any(|n| n.eq_ignore_ascii_case("SENS")),
            "{names:?}"
        );
        assert!(restart("pcdiag-nie-ma", Duration::from_secs(1)).is_err());
    }
}
