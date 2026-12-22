//! One fix with the rights of an administrator (PLAN.md section 6). The
//! window stays without them: it starts this exe again through UAC as
//! `pcdiag.exe --elevated-fix <id> --result <file>`, waits for its end
//! and reads the result from the file.

use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pcdiag_core::fix::{End, Fix, Outcome};
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

use crate::elevate::{self, plain_path};
use crate::fixes::Answer;

const FIX: &str = "--elevated-fix";
const RESULT: &str = "--result";
/// The fix has its own limit; this is for the process around it.
const SLACK: Duration = Duration::from_secs(30);

/// The window's side. Waits for the answer in the UAC window and for the
/// end of the fix.
pub fn run(fix: &Fix, folder: &Path) -> Answer {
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
    // The service of the fix and its command have a limit each.
    let limit = fix.limit() * 2 + SLACK;
    let handle = HANDLE(process.as_raw_handle());
    // SAFETY: the process handle is open until the end of this function.
    let ended = unsafe {
        WaitForSingleObject(handle, u32::try_from(limit.as_millis()).unwrap_or(u32::MAX))
    };
    if ended != WAIT_OBJECT_0 {
        return failed(End::TimedOut);
    }
    let outcome = std::fs::read(&file)
        .ok()
        .and_then(|json| serde_json::from_slice(&json).ok());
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
    let Some(fix) = Fix::find(id).filter(|fix| fix.ready() && fix.requires_admin) else {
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
    let outcome = pcdiag_scan::apply(fix);
    let written = serde_json::to_vec(&outcome)
        .map_err(std::io::Error::from)
        .and_then(|json| result.write_all(&json));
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
        for id in ["cmd", "domain.klist_purge", "integrity.sfc"] {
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
        for end in [
            End::Exited(-1),
            End::Opened,
            End::TimedOut,
            End::Failed("ż".into()),
        ] {
            let outcome = Outcome {
                end,
                output: "ą\n\"b\"".into(),
            };
            let json = serde_json::to_vec(&outcome).unwrap();
            assert_eq!(serde_json::from_slice::<Outcome>(&json).unwrap(), outcome);
        }
    }
}
