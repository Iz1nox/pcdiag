//! Runs a fix (PLAN.md section 6): a program of Windows by its full path,
//! without a shell, a console window or anything to type into, in a Job
//! Object and with a limit of time.

use std::io::{Read, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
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
/// For a fix that takes minutes.
const SLOW_POLL: Duration = Duration::from_millis(250);

/// The link to whoever waits for a long fix.
pub struct Control<'a> {
    /// Gets each new percentage that the command writes.
    pub progress: &'a mut dyn FnMut(u8),
    /// Asked all the time; `true` kills the command.
    pub stopped: &'a dyn Fn() -> bool,
}

/// Waits until the fix ends: not for the thread of a window.
#[must_use]
pub fn apply(fix: &Fix, control: &mut Control<'_>) -> Outcome {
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
            fix.long().then_some(control),
        ),
        Action::RunWithService(service, exe, args) => match service::start(service, fix.limit()) {
            Ok(()) => run(
                &system.join(format!("{exe}.exe")),
                args,
                fix.input(),
                fix.limit(),
                None,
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

/// With `control` for a command that shows percentages.
fn run(
    exe: &Path,
    args: &[&str],
    input: &'static str,
    limit: Duration,
    mut control: Option<&mut Control<'_>>,
) -> Outcome {
    let long = control.is_some();
    if control.as_ref().is_some_and(|control| (control.stopped)()) {
        return Outcome {
            end: End::Cancelled,
            output: String::new(),
        };
    }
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
    let (written, errors) = (Buffer::default(), Buffer::default());
    let readers = [
        child
            .stdout
            .take()
            .map(|pipe| collect(pipe, written.clone())),
        child
            .stderr
            .take()
            .map(|pipe| collect(pipe, errors.clone())),
    ];

    let started = Instant::now();
    let mut shown = None;
    let end = loop {
        if let Some(control) = &mut control {
            let percent = percent(&written.lock().unwrap_or_else(PoisonError::into_inner));
            if percent.is_some() && percent != shown {
                shown = percent;
                (control.progress)(percent.unwrap_or(0));
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => break End::Exited(status.code().unwrap_or(-1)),
            Ok(None) if started.elapsed() >= limit => {
                let _ = child.kill();
                let _ = child.wait();
                break End::TimedOut;
            }
            Ok(None) if control.as_ref().is_some_and(|c| (c.stopped)()) => {
                let _ = child.kill();
                let _ = child.wait();
                break End::Cancelled;
            }
            Ok(None) => std::thread::sleep(if long { SLOW_POLL } else { POLL }),
            Err(err) => break End::Failed(err.to_string()),
        }
    };
    // Ends whatever the command left behind, which could hold the pipes.
    drop(job);
    for reader in readers.into_iter().flatten() {
        let _ = reader.join();
    }
    let output = [written, errors]
        .map(|bytes| decode(&bytes.lock().unwrap_or_else(PoisonError::into_inner)))
        .concat();
    Outcome {
        end,
        output: if long {
            without_progress(&output)
        } else {
            output.trim().replace("\r\n", "\n")
        },
    }
}

/// What the command has written so far.
type Buffer = Arc<Mutex<Vec<u8>>>;

fn collect(mut pipe: impl Read + Send + 'static, to: Buffer) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut part = [0; 4096];
        while let Ok(size) = pipe.read(&mut part) {
            if size == 0 {
                break;
            }
            to.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(&part[..size]);
        }
    })
}

/// The last percentage in the output: `Verification 23% complete.` of sfc
/// or `[====   20.0%   ]` of DISM. Digits are the same in every encoding
/// here, but for the zero bytes of UTF-16.
fn percent(output: &[u8]) -> Option<u8> {
    let tail: Vec<u8> = output[output.len().saturating_sub(1024)..]
        .iter()
        .copied()
        .filter(|byte| *byte != 0)
        .collect();
    let end = tail.iter().rposition(|byte| *byte == b'%')?;
    let start = tail[..end]
        .iter()
        .rposition(|byte| !byte.is_ascii_digit() && !matches!(byte, b'.' | b',' | b' '))
        .map_or(0, |before| before + 1);
    let number = std::str::from_utf8(&tail[start..end]).ok()?;
    let whole = number.trim().split(['.', ',']).next()?;
    whole.parse().ok().filter(|percent| *percent <= 100)
}

/// Percentages are written over each other on one line of a console.
fn without_progress(output: &str) -> String {
    output
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.contains('%'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Console programs write to a pipe in the OEM code page: 852 on Polish
/// Windows. Only sfc writes UTF-16.
fn decode(bytes: &[u8]) -> String {
    if bytes.len() > 1 && bytes[1] == 0 {
        let wide: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        return String::from_utf16_lossy(&wide);
    }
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
            None,
        );
        assert_eq!(ok.end, End::Exited(0));
        assert!(ok.output.to_lowercase().contains("ipconfig.exe"), "{ok:?}");
        let bad = run(
            &system("reg.exe"),
            &["query", r"HKCU\pcdiag-nie-ma-takiego"],
            "",
            Duration::from_secs(20),
            None,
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
            None,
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
            None,
        );
        assert_eq!(outcome.end, End::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn percentages_of_sfc_and_dism() {
        let wide =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let sfc = wide(
            "\r\r\nBeginning system scan.\r\r\n\r\r\n\rVerification 9% complete.\rVerification 41% complete.",
        );
        assert_eq!(percent(&sfc), Some(41));
        assert_eq!(without_progress(&decode(&sfc)), "Beginning system scan.");
        assert_eq!(decode(&wide("\r\nZażółć")), "\r\nZażółć");
        let dism = b"\r\nImage Version: 10.0\r\n\r\n\r[==          4.5%              ] \r[=====     62,3%        ] ";
        assert_eq!(percent(dism), Some(62));
        assert_eq!(without_progress(&decode(dism)), "Image Version: 10.0");
        assert_eq!(percent(b"100%"), Some(100));
        assert_eq!(percent(b"Version: 10.0"), None);
        assert_eq!(percent(b"% 7"), None);
    }

    #[test]
    fn a_long_command_shows_progress_and_can_be_stopped() {
        let mut seen = Vec::new();
        let started = Instant::now();
        // The summary of ping: "(0% loss)".
        let outcome = run(
            &system("ping.exe"),
            &["-n", "2", "127.0.0.1"],
            "",
            Duration::from_secs(20),
            Some(&mut Control {
                progress: &mut |percent| seen.push(percent),
                stopped: &|| false,
            }),
        );
        assert_eq!(outcome.end, End::Exited(0));
        // Seen only when it comes before the end; never anything else.
        assert!(seen.iter().all(|percent| *percent == 0), "{seen:?}");

        let outcome = run(
            &system("ping.exe"),
            &["-n", "60", "127.0.0.1"],
            "",
            Duration::from_secs(50),
            Some(&mut Control {
                progress: &mut |_| {},
                stopped: &|| started.elapsed() > Duration::from_secs(2),
            }),
        );
        assert_eq!(outcome.end, End::Cancelled);
        assert!(outcome.output.contains("127.0.0.1"), "{outcome:?}");
        assert!(started.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn a_missing_program_is_an_error() {
        let outcome = run(
            &system("pcdiag-nie-ma.exe"),
            &[],
            "",
            Duration::from_secs(5),
            None,
        );
        assert!(matches!(outcome.end, End::Failed(_)), "{outcome:?}");
    }
}
