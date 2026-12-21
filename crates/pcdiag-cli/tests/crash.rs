//! A native crash in one check (an access violation in a probe, as in the
//! lab with TC_QUERY) must not take the other results with it.
//!
//! Debug builds of pcdiag-cli end the worker when the check named in
//! `PCDIAG_TEST_CRASH` starts, and silence it for good on
//! `PCDIAG_TEST_HANG` (see `test_hook` in main.rs).

use std::process::Command;
use std::time::{Duration, Instant};

fn run_with(hook: (&str, &str), only: &str, extra: &[&str]) -> (Option<i32>, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_pcdiag-cli"))
        .args(["run", "--mode", "home", "--only", only, "--json", "-"])
        .args(extra)
        .env(hook.0, hook.1)
        .output()
        .expect("pcdiag-cli starts");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "no JSON report ({err}), exit code {:?}, stderr:\n{}",
            out.status.code().map(|c| format!("{c:#x}")),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), report)
}

fn result<'a>(report: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    report["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("no result for {id}"))
}

#[test]
fn crash_in_one_check_keeps_the_others() {
    let (code, report) = run_with(
        ("PCDIAG_TEST_CRASH", "sys.info"),
        "sys.info,storage.free_space",
        &[],
    );
    let crashed = result(&report, "sys.info");
    assert_eq!(crashed["status"], "error");
    assert_eq!(crashed["summary"]["key"], "error.crashed");
    assert_eq!(crashed["summary"]["args"]["code"], "0xC0000409");
    let other = result(&report, "storage.free_space");
    assert_ne!(other["summary"]["key"], "error.crashed");
    // Error without any Fail: exit code 3, "diagnosis incomplete".
    if other["status"] != "fail" {
        assert_eq!(code, Some(3));
    }
}

#[test]
fn a_silent_worker_is_killed_by_the_watchdog() {
    // Timeout 1 s: the watchdog kills the worker after 1 + 10 s of
    // silence, and the check it hung on gets a timeout.
    let started = Instant::now();
    let (_, report) = run_with(
        ("PCDIAG_TEST_HANG", "sys.info"),
        "sys.info",
        &["--timeout", "1"],
    );
    let hung = result(&report, "sys.info");
    assert_eq!(hung["status"], "error");
    assert_eq!(hung["summary"]["key"], "error.timeout");
    assert!(started.elapsed() < Duration::from_secs(30));
}
