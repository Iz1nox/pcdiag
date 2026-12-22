//! `cargo xtask licenses`: what the program is built from and on what
//! terms, for the screen "O programie". The result is committed, so an
//! ordinary build needs neither this task nor the network.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = "x86_64-pc-windows-msvc";
const SLINT_TERMS: &str = "LicenseRef-Slint-Royalty-free-2.0";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Package {
    name: String,
    version: String,
    license: String,
    repository: String,
}

pub fn folder() -> PathBuf {
    root().join("crates/pcdiag-gui/licenses")
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Writes `packages.tsv` and `texts.txt`.
pub fn write() -> Result<(), String> {
    let packages = packages()?;
    let sources = sources()?;
    let fail = |e: std::io::Error| e.to_string();
    std::fs::create_dir_all(folder()).map_err(fail)?;
    std::fs::write(folder().join("packages.tsv"), table(&packages)).map_err(fail)?;
    std::fs::write(folder().join("texts.txt"), texts(&packages, &sources)?).map_err(fail)?;
    println!("{} packages", packages.len());
    Ok(())
}

fn cargo(args: &[&str]) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(args)
        // The output is parsed, and CI asks cargo for colours.
        .env("CARGO_TERM_COLOR", "never")
        .current_dir(root())
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    String::from_utf8(output.stdout).map_err(|e| e.to_string())
}

/// Everything linked into the two programs or run by their macros, with
/// the features that they really use.
fn packages() -> Result<BTreeSet<Package>, String> {
    let tree = cargo(&[
        "tree",
        "--locked",
        "-p",
        "pcdiag-gui",
        "-p",
        "pcdiag-cli",
        "-e",
        "normal",
        "--target",
        TARGET,
        "--prefix",
        "none",
        "--format",
        "{p}|{l}|{r}",
    ])?;
    Ok(tree.lines().filter_map(package).collect())
}

/// `png v0.18.1|MIT OR Apache-2.0|https://...`, sometimes with ` (*)`.
fn package(line: &str) -> Option<Package> {
    let mut parts = line.split('|');
    let mut id = parts.next()?.split(' ');
    let name = id.next()?;
    if name.is_empty() || name.starts_with("pcdiag-") {
        return None;
    }
    let version = id.next()?.trim_start_matches('v');
    let license = parts.next()?.replace('/', " OR ").replace("  ", " ");
    let repository = parts.next().unwrap_or("").trim_end_matches(" (*)");
    Some(Package {
        name: name.into(),
        version: version.into(),
        // Slint offers three; this project took this one (README.md).
        license: if license.contains(SLINT_TERMS) {
            "Slint Royalty-free 2.0".into()
        } else {
            license
        },
        repository: repository.into(),
    })
}

fn table(packages: &BTreeSet<Package>) -> String {
    let mut out = String::new();
    for p in packages {
        let _ = writeln!(out, "{}\t{}\t{}", p.name, p.version, p.license);
    }
    out
}

/// Folder of the sources of each package.
fn sources() -> Result<BTreeMap<(String, String), PathBuf>, String> {
    let json = cargo(&[
        "metadata",
        "--locked",
        "--format-version",
        "1",
        "--filter-platform",
        TARGET,
    ])?;
    let json: serde_json::Value = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    let packages = json["packages"].as_array().ok_or("no packages")?;
    Ok(packages
        .iter()
        .filter_map(|p| {
            let text = |key: &str| p[key].as_str().map(str::to_owned);
            let folder = Path::new(p["manifest_path"].as_str()?).parent()?.to_owned();
            Some(((text("name")?, text("version")?), folder))
        })
        .collect())
}

/// The texts, each once, under the packages that carry it.
fn texts(
    packages: &BTreeSet<Package>,
    sources: &BTreeMap<(String, String), PathBuf>,
) -> Result<String, String> {
    let mut users: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut without = Vec::new();
    for p in packages {
        let folder = sources
            .get(&(p.name.clone(), p.version.clone()))
            .ok_or_else(|| format!("no sources of {}", p.name))?;
        let title = format!("{} {} ({})", p.name, p.version, p.license);
        let found = if p.license.starts_with("Slint") {
            // Every Slint package has these terms, some without the file.
            let slint = sources
                .iter()
                .find(|((name, _), _)| name == "slint")
                .ok_or("no slint")?;
            vec![slint.1.join(format!("LICENSES/{SLINT_TERMS}.md"))]
        } else {
            files(folder, &p.license)?
        };
        if found.is_empty() {
            without.push(format!("{title}, {}", p.repository));
        }
        for file in found {
            let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let text = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
            let text: Vec<&str> = text.trim().lines().map(str::trim_end).collect();
            users
                .entry(text.join("\n"))
                .or_default()
                .push(title.clone());
        }
    }
    let icons = root().join("crates/pcdiag-gui/ui/icons/LICENSE");
    let icons = std::fs::read_to_string(icons).map_err(|e| e.to_string())?;
    users
        .entry(icons.replace("\r\n", "\n").trim().to_owned())
        .or_default()
        .push("Lucide (ISC)".into());

    let mut sections: Vec<(Vec<String>, String)> = users
        .into_iter()
        .map(|(text, users)| (users, text))
        .collect();
    sections.sort();
    let line = "=".repeat(78);
    let mut out = String::new();
    for (users, text) in sections {
        let _ = write!(out, "{line}\n{}\n{line}\n\n{text}\n\n", users.join("\n"));
    }
    let _ = writeln!(
        out,
        "{line}\nPackages published without a licence text; see their pages:\n{line}\n\n{}",
        without.join("\n")
    );
    Ok(out)
}

/// Licence files of a package. Where MIT is one of the choices, this
/// project takes it, and only its text is needed.
fn files(folder: &Path, license: &str) -> Result<Vec<PathBuf>, String> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(folder)
        .map_err(|e| format!("{}: {e}", folder.display()))?
        .filter_map(|file| Some(file.ok()?.path()))
        .filter(|path| {
            let name = name_of(path);
            path.is_file()
                && ["LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE"]
                    .iter()
                    .any(|start| name.starts_with(start))
        })
        .collect();
    found.sort();
    let mit: Vec<PathBuf> = found
        .iter()
        .filter(|path| name_of(path).contains("MIT"))
        .cloned()
        .collect();
    let choice = license.contains("MIT") && !license.contains("AND");
    Ok(if choice && !mit.is_empty() {
        mit
    } else {
        found
    })
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().to_uppercase())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After a change of the dependencies run `cargo xtask licenses`.
    #[test]
    fn the_committed_list_is_current() {
        let committed = std::fs::read_to_string(folder().join("packages.tsv")).unwrap();
        assert_eq!(
            committed.replace("\r\n", "\n"),
            table(&packages().unwrap()),
            "run `cargo xtask licenses`"
        );
    }

    #[test]
    fn lines_of_cargo_tree() {
        assert_eq!(package(""), None);
        assert_eq!(package("pcdiag-core v0.1.0 (E:\\x)|MIT|"), None);
        let png = package("png v0.18.1|MIT/Apache-2.0|https://x (*)").unwrap();
        assert_eq!(png.version, "0.18.1");
        assert_eq!(png.license, "MIT OR Apache-2.0");
        assert_eq!(png.repository, "https://x");
    }
}
