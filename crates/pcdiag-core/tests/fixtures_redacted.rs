//! Guard of PLAN.md section 11: nothing under `fixtures/` may identify a
//! real machine. Looks for domain SIDs, MACs and IP addresses that the
//! redaction module would replace, and for the name of the computer and
//! account running the test (read now, never stored in the repository).

use std::path::{Path, PathBuf};

use pcdiag_core::redact::{KnownNames, find_leaks};

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn fixtures_are_redacted() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let mut paths = Vec::new();
    files(&root, &mut paths);
    assert!(paths.len() > 10, "fixtures not found in {}", root.display());

    let names = KnownNames::from_env();
    assert!(
        !names.hosts.is_empty() && !names.users.is_empty(),
        "COMPUTERNAME and USERNAME must be set: the guard needs them"
    );
    let mut leaks = Vec::new();
    for path in &paths {
        let text = std::fs::read_to_string(path).unwrap();
        for leak in find_leaks(&text, &names) {
            leaks.push(format!("{}: {leak}", path.display()));
        }
    }
    assert!(
        leaks.is_empty(),
        "run `cargo xtask redact-fixture <file>`:\n{}",
        leaks.join("\n")
    );
}
