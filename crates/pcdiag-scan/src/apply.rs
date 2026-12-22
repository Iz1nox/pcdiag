//! Runs a fix (PLAN.md section 6): a program of Windows by its full path,
//! without a shell, a console window or anything to type into, in a Job
//! Object and with a limit of time.

use std::io::{Read, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pcdiag_core::fix::{Action, End, Fix, Outcome};
use windows::Win32::Globalization::{CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar};
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, w};

use crate::service;
use crate::supervisor::Job;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const POLL: Duration = Duration::from_millis(30);

/// Waits until the fix ends: not for the thread of a window.
#[must_use]
pub fn apply(fix: &Fix) -> Outcome {
    let failed = |why: String| Outcome {
        end: End::Failed(why),
        output: String::new(),
    };
    let Some(system) = system_directory() else {
        return failed("GetSystemDirectory".into());
    };
    match fix.action {
        Action::Run(exe, args) => run(
            &system.join(format!("{exe}.exe")),
            args,
            fix.input(),
            fix.limit(),
        ),
        Action::RunWithService(service, exe, args) => match service::start(service, fix.limit()) {
            Ok(()) => run(
                &system.join(format!("{exe}.exe")),
                args,
                fix.input(),
                fix.limit(),
            ),
            Err(why) => failed(why.message()),
        },
        Action::Open(what) => {
            let file = if Path::new(what).extension().is_some() {
                system.join(what)
            } else {
                system.join(format!("{what}.exe"))
            };
            match open(&file) {
                Ok(()) => Outcome {
                    end: End::Opened,
                    output: String::new(),
                },
                Err(why) => failed(why.message()),
            }
        }
        Action::RestartService(name) => match service::restart(name, fix.limit()) {
            Ok(names) => Outcome {
                end: End::Exited(0),
                output: names.join("\n"),
            },
            Err(why) => failed(why.message()),
        },
    }
}

fn run(exe: &Path, args: &[&str], input: &'static str, limit: Duration) -> Outcome {
    let failed = |why: std::io::Error| Outcome {
        end: End::Failed(why.to_string()),
        output: String::new(),
    };
    let job = Job::new();
    let mut child = match Command::new(exe)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(child) => child,
        Err(err) => return failed(err),
    };
    job.assign(Some(child.as_raw_handle()));
    // The pipe keeps the answers until the command asks, and closes: a
    // further question gets no answer instead of waiting for one.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    // Read all the time: a full pipe would stop the command.
    let stdout = child.stdout.take().map(collect);
    let stderr = child.stderr.take().map(collect);

    let started = Instant::now();
    let end = loop {
        match child.try_wait() {
            Ok(Some(status)) => break End::Exited(status.code().unwrap_or(-1)),
            Ok(None) if started.elapsed() >= limit => {
                let _ = child.kill();
                let _ = child.wait();
                break End::TimedOut;
            }
            Ok(None) => std::thread::sleep(POLL),
            Err(err) => break End::Failed(err.to_string()),
        }
    };
    // Ends whatever the command left behind, which could hold the pipes.
    drop(job);
    let mut bytes = Vec::new();
    for reader in [stdout, stderr].into_iter().flatten() {
        bytes.extend(reader.join().unwrap_or_default());
    }
    Outcome {
        end,
        output: decode(&bytes).trim().replace("\r\n", "\n"),
    }
}

fn collect(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        bytes
    })
}

/// Console programs write to a pipe in the OEM code page: 852 on Polish
/// Windows.
fn decode(bytes: &[u8]) -> String {
    let flags = MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0);
    // SAFETY: the first call only measures, the second one writes into a
    // buffer of that size.
    let wide = unsafe {
        let size = MultiByteToWideChar(CP_OEMCP, flags, bytes, None);
        let mut wide = vec![0u16; usize::try_from(size).unwrap_or(0)];
        MultiByteToWideChar(CP_OEMCP, flags, bytes, Some(&mut wide));
        wide
    };
    String::from_utf16_lossy(&wide)
}

/// Opens as a double click would: `devmgmt.msc` belongs to the console
/// `mmc.exe`, which asks for more rights when the user has them.
fn open(file: &Path) -> windows::core::Result<()> {
    let file = HSTRING::from(file);
    // SAFETY: initializes COM for this thread, as ShellExecuteExW wants;
    // undone below when it succeeded.
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("open"),
        lpFile: PCWSTR(file.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: the strings outlive the call and the size field is set.
    let result = unsafe { ShellExecuteExW(&raw mut info) };
    if com.is_ok() {
        // SAFETY: matches the successful CoInitializeEx above.
        unsafe { CoUninitialize() };
    }
    result
}

fn system_directory() -> Option<PathBuf> {
    let mut buffer = [0u16; 260];
    // SAFETY: writes at most the length of the buffer.
    let length = usize::try_from(unsafe { GetSystemDirectoryW(Some(&mut buffer)) }).ok()?;
    let path = buffer.get(..length).filter(|p| !p.is_empty())?;
    Some(PathBuf::from(String::from_utf16_lossy(path)))
}

/// On harmless programs: a test must not change the computer.
#[cfg(test)]
mod tests {
    use super::*;

    fn system(exe: &str) -> PathBuf {
        system_directory().unwrap().join(exe)
    }

    #[test]
    fn output_and_exit_code() {
        let ok = run(
            &system("where.exe"),
            &["ipconfig"],
            "",
            Duration::from_secs(20),
        );
        assert_eq!(ok.end, End::Exited(0));
        assert!(ok.output.to_lowercase().contains("ipconfig.exe"), "{ok:?}");
        let bad = run(
            &system("reg.exe"),
            &["query", r"HKCU\pcdiag-nie-ma-takiego"],
            "",
            Duration::from_secs(20),
        );
        assert_eq!(bad.end, End::Exited(1));
        assert!(!bad.output.is_empty(), "the error output is kept");
        assert!(!bad.success());
    }

    #[test]
    fn questions_get_the_prepared_answer() {
        let sorted = run(
            &system("sort.exe"),
            &[],
            "N\r\nA\r\n",
            Duration::from_secs(20),
        );
        assert_eq!(sorted.output, "A\nN");
    }

    #[test]
    fn a_command_that_takes_too_long_is_killed() {
        let started = Instant::now();
        let outcome = run(
            &system("ping.exe"),
            &["-n", "30", "127.0.0.1"],
            "",
            Duration::from_millis(300),
        );
        assert_eq!(outcome.end, End::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_missing_program_is_an_error() {
        let outcome = run(
            &system("pcdiag-nie-ma.exe"),
            &[],
            "",
            Duration::from_secs(5),
        );
        assert!(matches!(outcome.end, End::Failed(_)), "{outcome:?}");
    }
}
