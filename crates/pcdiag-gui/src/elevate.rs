//! "Uruchom jako administrator": starts the program again through UAC.
//! The manifest stays `asInvoker` (PLAN.md section 2, rule 4); rights are
//! raised only when the user asks for it.

#[cfg(windows)]
use std::os::windows::io::{FromRawHandle, OwnedHandle};

/// How the request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The elevated copy runs; this one should close.
    Started,
    /// The user said no in the UAC window.
    Declined,
    /// Windows error code.
    Failed(u32),
}

/// Starts the whole program again. Waits for the answer in the UAC
/// window, so not to be called on the UI thread.
#[cfg(windows)]
pub fn restart_as_admin() -> Outcome {
    // The elevated copy draws the same way.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = if crate::renderer::gpu_requested(&args) {
        crate::renderer::GPU
    } else {
        ""
    };
    match start_as_admin(args) {
        Ok(_) => Outcome::Started,
        Err(outcome) => outcome,
    }
}

/// This exe with `args`, through UAC; the process, to wait for its end.
#[cfg(windows)]
pub fn start_as_admin(args: &str) -> Result<Option<OwnedHandle>, Outcome> {
    use windows::Win32::Foundation::{ERROR_CANCELLED, WIN32_ERROR};
    use windows::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{HSTRING, PCWSTR, w};

    let Some(exe) = own_path() else {
        return Err(Outcome::Failed(2));
    };
    let exe = HSTRING::from(exe);
    let args = HSTRING::from(args);
    // SAFETY: initializes COM for this thread, as ShellExecuteExW wants;
    // undone below when it succeeded.
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        // This thread may end right after the call.
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(args.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: the strings outlive the call and the size field is set.
    let result = unsafe { ShellExecuteExW(&mut info) };
    if com.is_ok() {
        // SAFETY: matches the successful CoInitializeEx above.
        unsafe { CoUninitialize() };
    }
    match result {
        Ok(()) => Ok((!info.hProcess.is_invalid()).then(|| {
            // SAFETY: SEE_MASK_NOCLOSEPROCESS gives the handle to us.
            unsafe { OwnedHandle::from_raw_handle(info.hProcess.0) }
        })),
        Err(err) => Err(match WIN32_ERROR::from_error(&err) {
            Some(ERROR_CANCELLED) => Outcome::Declined,
            Some(code) => Outcome::Failed(code.0),
            None => Outcome::Failed(err.code().0.cast_unsigned()),
        }),
    }
}

#[cfg(not(windows))]
pub fn restart_as_admin() -> Outcome {
    Outcome::Failed(0)
}

/// Path of this exe that an administrator can open too. A drive letter
/// mapped to a share exists only in the user's own session, so `Z:\...`
/// becomes `\\server\share\...`.
#[cfg(windows)]
fn own_path() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let full = std::fs::canonicalize(&exe).unwrap_or(exe);
    Some(plain_path(full.to_str()?))
}

/// Without the `\\?\` prefix of `canonicalize`, which the shell does not
/// take.
pub fn plain_path(path: &str) -> String {
    if let Some(share) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{share}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(path).to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_for_the_shell() {
        for (canonical, plain) in [
            (r"\\?\C:\Narzędzia\pcdiag.exe", r"C:\Narzędzia\pcdiag.exe"),
            (
                r"\\?\UNC\fs01\narzedzia\pcdiag.exe",
                r"\\fs01\narzedzia\pcdiag.exe",
            ),
            (r"C:\pcdiag.exe", r"C:\pcdiag.exe"),
        ] {
            assert_eq!(plain_path(canonical), plain);
        }
    }

    #[cfg(windows)]
    #[test]
    fn own_path_exists_and_has_no_prefix() {
        let path = own_path().unwrap();
        assert!(!path.starts_with(r"\\?\"));
        assert!(std::path::Path::new(&path).is_file());
    }
}
