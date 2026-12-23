//! Developer tasks: `cargo xtask <task>`.
//!
//! - `redact-fixture <file> [--host NAME] [--user NAME] [--domain NAME]`:
//!   anonymises a fixture captured on a real computer, in place
//!   (PLAN.md section 11). The names of this computer and account are
//!   taken from the environment; more can be given with the flags.
//!   Show the result to the owner before committing it.
//! - `licenses`: lists the dependencies and their licences for the screen
//!   "O programie"; run it after a change of the dependencies.
//! - `icon`: draws the icon of both programs.
//! - `package`: builds the files of a release.

mod icon;
mod licenses;
mod package;

use std::path::PathBuf;
use std::process::ExitCode;

use pcdiag_core::redact::{KnownNames, Redactor, find_leaks};

const USAGE: &str =
    "usage: cargo xtask redact-fixture <file> [--host NAME] [--user NAME] [--domain NAME]
       cargo xtask licenses
       cargo xtask icon
       cargo xtask package";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args.first().map(String::as_str) {
        Some("redact-fixture") => redact_fixture(&args[1..]),
        Some("licenses") => licenses::write(),
        Some("icon") => icon::write(),
        Some("package") => package::write(),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(64);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn redact_fixture(args: &[String]) -> Result<(), String> {
    let mut names = KnownNames::from_env();
    let mut file: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--host" => names.hosts.push(value()?),
            "--user" => names.users.push(value()?),
            "--domain" => names.domains.push(value()?),
            flag if flag.starts_with("--") => {
                return Err(format!("unknown option {flag}\n{USAGE}"));
            }
            path if file.is_none() => file = Some(PathBuf::from(path)),
            extra => return Err(format!("unexpected argument {extra}\n{USAGE}")),
        }
    }
    let file = file.ok_or(USAGE)?;
    let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let original = decode(&bytes).map_err(|e| format!("{}: {e}", file.display()))?;

    let mut redactor = Redactor::new(names.clone());
    let redacted = match serde_json::from_str::<serde_json::Value>(&original) {
        Ok(mut doc) => {
            redactor.redact_json(&mut doc);
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())? + "\n"
        }
        // Not JSON: plain text (e.g. captured command output).
        Err(_) => redactor.redact_text(&original),
    };
    let leaks = find_leaks(&redacted, &names);
    if !leaks.is_empty() {
        return Err(format!(
            "not written, still identifying after redaction:\n{}",
            leaks.join("\n")
        ));
    }
    std::fs::write(&file, &redacted).map_err(|e| format!("{}: {e}", file.display()))?;
    let s = &redactor.stats;
    println!(
        "{}: replaced {} names, {} SIDs, {} IP addresses, {} MACs, {} serial numbers",
        file.display(),
        s.names,
        s.sids,
        s.ips,
        s.macs,
        s.serials
    );
    println!("Review the file before committing it (CLAUDE.md, \"Fixture'y i prywatność\").");
    Ok(())
}

/// UTF-8 (with or without the BOM that `Out-File -Encoding utf8` writes
/// in Windows PowerShell) or UTF-16 LE with BOM (`>` in Windows
/// PowerShell). The result is written back as UTF-8 without BOM.
fn decode(bytes: &[u8]) -> Result<String, String> {
    if let Some(utf16) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = utf16
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect();
        return String::from_utf16(&units).map_err(|e| e.to_string());
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(bytes.to_vec()).map_err(|_| {
        "not UTF-8 or UTF-16; save the capture with `| Out-File -Encoding utf8 <file>`".to_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn encodings() {
        assert_eq!(decode(b"{\"a\": 1}").unwrap(), "{\"a\": 1}");
        assert_eq!(decode(b"\xEF\xBB\xBFza\xC5\x82").unwrap(), "zał");
        assert_eq!(decode(&[0xFF, 0xFE, b'o', 0, b'k', 0]).unwrap(), "ok");
        // cp852 "ł" is 0x88: refused with a hint, not mangled.
        assert!(decode(b"Po\x88").unwrap_err().contains("Out-File"));
    }
}
