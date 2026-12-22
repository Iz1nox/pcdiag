//! One fix with the rights of an administrator (PLAN.md section 6). The
//! window stays without them: it starts this exe again through UAC as
//! `pcdiag.exe --elevated-fix <id> --result <file>`, waits for its end
//! and reads the result from the file: a JSON line for each new
//! percentage of a long fix, then one for the end.
//!
//! The window cannot stop a process of an administrator. So it keeps a
//! second file open, `fix-....run`, that Windows deletes with its last
//! handle: when the user stops the fix, closes the program, or when the
//! program crashes. The elevated side stops when that file is gone.

use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pcdiag_core::fix::{End, Fix, Outcome};
use pcdiag_scan::Control;
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{GENERIC_WRITE, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_DELETE_ON_CLOSE};
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

use crate::elevate::{self, plain_path};
use crate::fixes::Answer;

const FIX: &str = "--elevated-fix";
const RESULT: &str = "--result";
/// The fix has its own limit; this is for the process around it.
const SLACK: Duration = Duration::from_secs(30);
const POLL_MS: u32 = 200;
/// Results that nobody has read, after a crash or a closed window.
const FORGOTTEN: Duration = Duration::from_secs(24 * 60 * 60);

/// One line of the result file.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Line {
    Percent(u8),
    Ended(Outcome),
}

/// The window's side. Waits for the answer in the UAC window and for the
/// end of the fix; `tell` gets what happens before the end.
pub fn run(fix: &Fix, folder: &Path, stop: &AtomicBool, tell: &dyn Fn(Answer)) -> Answer {
    let failed = |end| {
        Answer::Ended(Outcome {
            end,
            output: String::new(),
        })
    };
    let file = match result_file(folder) {
        Ok(file) => file,
        Err(err) => return failed(End::Failed(err.to_string())),
    };
    let mut keep = match fix.long().then(|| keep_running(&file)).transpose() {
        Ok(keep) => keep,
        Err(err) => return failed(End::Failed(err.to_string())),
    };
    // A path cannot contain a quotation mark.
    let args = format!("{FIX} {} {RESULT} \"{}\"", fix.id, file.display());
    let process = match elevate::start_as_admin(&args) {
        Ok(Some(process)) => process,
        Ok(None) => return failed(End::Failed("no process".into())),
        Err(elevate::Outcome::Declined) => return Answer::Declined,
        Err(elevate::Outcome::Failed(code)) => {
            return failed(End::Failed(
                std::io::Error::from_raw_os_error(code.cast_signed()).to_string(),
            ));
        }
        Err(elevate::Outcome::Started) => return failed(End::Failed("started".into())),
    };
    tell(Answer::Running(None));
    // The service of the fix and its command have a limit each.
    let limit = fix.limit() * 2 + SLACK;
    let handle = HANDLE(process.as_raw_handle());
    let started = Instant::now();
    let mut shown = None;
    loop {
        // SAFETY: the process handle is open until the end of this
        // function.
        if unsafe { WaitForSingleObject(handle, POLL_MS) } == WAIT_OBJECT_0 {
            break;
        }
        if started.elapsed() > limit {
            return failed(End::TimedOut);
        }
        if stop.load(Ordering::Relaxed) {
            // Closes and so deletes the file.
            keep = None;
        }
        if let (Some(_), Some(Line::Percent(percent))) = (&keep, last_line(&file))
            && shown != Some(percent)
        {
            shown = Some(percent);
            tell(Answer::Running(shown));
        }
    }
    let outcome = match last_line(&file) {
        Some(Line::Ended(outcome)) => Some(outcome),
        _ => None,
    };
    let _ = std::fs::remove_file(&file);
    outcome.map_or_else(
        || {
            let mut code = 0;
            // SAFETY: as above; the code goes to a local variable.
            let _ = unsafe { GetExitCodeProcess(handle, &raw mut code) };
            failed(End::Failed(format!("{FIX}: {code}")))
        },
        Answer::Ended,
    )
}

/// The last whole line: the other side may be writing the next one.
fn last_line(file: &Path) -> Option<Line> {
    let text = std::fs::read(file).ok()?;
    let whole = &text[..text.iter().rposition(|byte| *byte == b'\n')?];
    serde_json::from_slice(whole.rsplit(|byte| *byte == b'\n').next()?).ok()
}

fn keep_running(file: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .access_mode(GENERIC_WRITE.0 | DELETE.0)
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE.0)
        .open(file.with_extension("run"))
}

/// Only a file that is surely gone counts, not a share that does not
/// answer for a moment.
fn wanted(file: &Path) -> bool {
    !matches!(
        std::fs::metadata(file.with_extension("run")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

/// Deletes old results of ours that nobody has read.
pub fn tidy(folder: &Path) {
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let old = entry
            .metadata()
            .and_then(|data| data.modified())
            .is_ok_and(|time| time.elapsed().is_ok_and(|age| age > FORGOTTEN));
        if old && is_result_file(&entry.path()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// A name that does not exist yet, in a form that an administrator sees
/// too (see [`elevate`] about mapped drives).
fn result_file(folder: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(folder)?;
    let folder = std::fs::canonicalize(folder)?;
    let folder = plain_path(folder.to_str().ok_or(std::io::ErrorKind::InvalidFilename)?);
    let moment = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Ok(Path::new(&folder).join(format!("fix-{}-{moment}.json", std::process::id())))
}

/// The elevated side: `None` when the arguments are not for it, else the
/// exit code.
///
/// Whoever starts it chooses the arguments, so they get as little as
/// possible: a fix of the registry that needs these rights, and a new
/// file with a name of ours. An existing file is never touched.
pub fn serve(args: &[String]) -> Option<u8> {
    if args.first()? != FIX {
        return None;
    }
    let [_, id, flag, file] = args else {
        return Some(64);
    };
    let file = Path::new(file);
    let Some(fix) = Fix::find(id).filter(|fix| fix.requires_admin) else {
        return Some(64);
    };
    if flag != RESULT || !is_result_file(file) {
        return Some(64);
    }
    // Before the fix: without a place for the result it must not run.
    let Ok(mut result) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(file)
    else {
        return Some(74);
    };
    let mut write = |line: &Line| {
        let mut json = serde_json::to_vec(line).map_err(std::io::Error::from)?;
        json.push(b'\n');
        result.write_all(&json)
    };
    let outcome = pcdiag_scan::apply(
        fix,
        &mut Control {
            // Without a percentage the fix is still as good.
            progress: &mut |percent| _ = write(&Line::Percent(percent)),
            stopped: &|| !wanted(file),
        },
    );
    let written = write(&Line::Ended(outcome));
    Some(if written.is_ok() { 0 } else { 74 })
}

fn is_result_file(file: &Path) -> bool {
    file.is_absolute()
        && file
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("fix-")?.strip_suffix(".json"))
            .is_some_and(|middle| {
                !middle.is_empty() && middle.bytes().all(|b| b.is_ascii_digit() || b == b'-')
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::TestDir;

    fn args(id: &str, file: &Path) -> Vec<String> {
        vec![
            FIX.into(),
            id.into(),
            RESULT.into(),
            file.to_str().unwrap().into(),
        ]
    }

    /// Only refusals: a test must not run a fix.
    #[test]
    fn the_elevated_side_does_only_what_it_is_for() {
        assert_eq!(serve(&[]), None);
        assert_eq!(serve(&["--gpu".into()]), None);
        assert_eq!(serve(&[FIX.into()]), Some(64));

        let dir = TestDir::new("elevated");
        let good = result_file(&dir.0).unwrap();
        assert!(is_result_file(&good));
        for id in ["cmd", "domain.klist_purge"] {
            assert_eq!(serve(&args(id, &good)), Some(64), "{id}");
        }
        for name in [
            "fix-.json",
            "fix-1.exe",
            "hosts",
            "fix-a.json",
            "fix-1:x.json",
        ] {
            let file = dir.0.join(name);
            assert_eq!(serve(&args("net.flush_dns", &file)), Some(64), "{name}");
        }
        assert_eq!(
            serve(&args("net.flush_dns", Path::new("fix-1.json"))),
            Some(64)
        );
        std::fs::write(&good, "x").unwrap();
        assert_eq!(serve(&args("net.flush_dns", &good)), Some(74));
        assert_eq!(std::fs::read(&good).unwrap(), b"x");
    }

    #[test]
    fn an_outcome_survives_the_file() {
        let dir = TestDir::new("lines");
        for end in [
            End::Exited(-1),
            End::Opened,
            End::TimedOut,
            End::Cancelled,
            End::Failed("ż".into()),
        ] {
            let outcome = Outcome {
                end,
                output: "ą\n\"b\"".into(),
            };
            let json = serde_json::to_string(&Line::Ended(outcome.clone())).unwrap();
            let file = dir.0.join("fix-1.json");
            std::fs::write(&file, format!("{{\"percent\":7}}\n{json}")).unwrap();
            assert_eq!(last_line(&file), Some(Line::Percent(7)), "not whole yet");
            std::fs::write(&file, format!("{{\"percent\":7}}\n{json}\n")).unwrap();
            assert_eq!(last_line(&file), Some(Line::Ended(outcome)));
        }
    }

    #[test]
    fn a_long_fix_is_wanted_while_the_window_holds_its_file() {
        let dir = TestDir::new("keep");
        let file = result_file(&dir.0).unwrap();
        assert!(!wanted(&file));
        let keep = keep_running(&file).unwrap();
        assert!(wanted(&file));
        assert!(wanted(&file), "looking does not end it");
        drop(keep);
        assert!(!wanted(&file));
    }

    #[test]
    fn only_old_results_are_deleted() {
        let dir = TestDir::new("tidy");
        let old = SystemTime::now() - 2 * FORGOTTEN;
        for (name, time) in [
            ("fix-1.json", old),
            ("fix-2.json", SystemTime::now()),
            ("fixes.log", old),
        ] {
            let file = std::fs::File::create(dir.0.join(name)).unwrap();
            file.set_modified(time).unwrap();
        }
        tidy(&dir.0);
        assert!(!dir.0.join("fix-1.json").exists());
        assert!(dir.0.join("fix-2.json").exists());
        assert!(dir.0.join("fixes.log").exists());
    }
}
