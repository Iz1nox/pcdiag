//! `cargo xtask package`: the files of a release in `target/package`:
//! both programs, a zip with them and the licences, and the checksums.
//!
//! It checks what it packs, because these files go to other people: they
//! must start on a clean Windows and must not say whose computer built
//! them.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use windows::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};

const TARGET: &str = "x86_64-pc-windows-msvc";
const PROGRAMS: [&str; 2] = ["pcdiag.exe", "pcdiag-cli.exe"];
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Libraries of the C runtime that a clean Windows does not have.
const RUNTIME: [&str; 2] = ["vcruntime140", "msvcp140"];

pub fn write() -> Result<(), String> {
    let root = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .map_err(|e| e.to_string())?;
    // Without the \\?\ that `canonicalize` adds.
    let root = PathBuf::from(root.to_string_lossy().trim_start_matches(r"\\?\"));
    let home = std::env::var("USERPROFILE").map_err(|e| format!("USERPROFILE: {e}"))?;
    let built = build(&root, &home)?;

    let out = root.join("target").join("package");
    if out.exists() {
        fs::remove_dir_all(&out).map_err(|e| at(&out, &e))?;
    }
    let folder = format!("pcdiag-{VERSION}");
    let inside = out.join(&folder);
    fs::create_dir_all(&inside).map_err(|e| at(&inside, &e))?;
    let project = root.to_string_lossy();
    for program in PROGRAMS {
        let exe = read(&built.join(program))?;
        let problems = problems(&exe, &[&home, &project]);
        if !problems.is_empty() {
            return Err(format!("{program} contains {}", problems.join(", ")));
        }
        save(&inside.join(program), &exe)?;
        save(&out.join(program), &exe)?;
    }
    let guide = text(&root.join("docs/CZYTAJ.txt"))?.replace("{version}", VERSION);
    save(&inside.join("CZYTAJ.txt"), guide.as_bytes())?;
    for (from, to) in [
        ("LICENSE-MIT", "LICENSE-MIT.txt"),
        ("LICENSE-APACHE", "LICENSE-APACHE.txt"),
    ] {
        save(&inside.join(to), text(&root.join(from))?.as_bytes())?;
    }
    // With the icons of Lucide.
    let libraries = text(&root.join("crates/pcdiag-gui/licenses/texts.txt"))?;
    save(&inside.join("LICENCJE-BIBLIOTEK.txt"), libraries.as_bytes())?;
    // Someone may take a single exe, without the zip.
    save(&out.join("LICENCJE-BIBLIOTEK.txt"), libraries.as_bytes())?;

    let zip = format!("{folder}-windows-x64.zip");
    compress(&out, &folder, &zip)?;
    fs::remove_dir_all(&inside).map_err(|e| at(&inside, &e))?;

    let mut sums = String::new();
    for file in [&zip, PROGRAMS[0], PROGRAMS[1]] {
        sums += &format!("{}  {file}\n", sha256(&read(&out.join(file))?)?);
    }
    save(&out.join("SHA256SUMS.txt"), sums.as_bytes())?;
    print!("{}\n{sums}", out.display());
    Ok(())
}

/// A build of its own: the compiler writes the paths of sources into the
/// programs, for messages of panics, so here they get neutral names.
fn build(root: &Path, home: &str) -> Result<PathBuf, String> {
    let target = root.join("target").join("package-build");
    let flags = [(home, "home"), (&*root.to_string_lossy(), "pcdiag")]
        .map(|(from, to)| format!("'--remap-path-prefix={from}={to}'"))
        .join(", ");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        // Added to the flags of `.cargo/config.toml`.
        .arg("--config")
        .arg(format!("target.{TARGET}.rustflags=[{flags}]"))
        .args(["build", "--release", "--locked", "--target", TARGET])
        .args(["-p", "pcdiag-gui", "-p", "pcdiag-cli"])
        .env("CARGO_TARGET_DIR", &target)
        // This one would replace the flags of both places.
        .env_remove("RUSTFLAGS")
        .current_dir(root)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("the build failed".into());
    }
    Ok(target.join(TARGET).join("release"))
}

/// What must not be in a program that goes to other people. Paths may be
/// written with either slash, and doubled in texts of the source.
fn problems(exe: &[u8], paths: &[&str]) -> Vec<String> {
    let plain: String = String::from_utf8_lossy(exe)
        .to_lowercase()
        .replace('/', "\\")
        .replace("\\\\", "\\");
    let wide: String = exe
        .iter()
        .filter(|b| **b != 0)
        .map(|b| char::from(*b).to_ascii_lowercase())
        .collect();
    paths
        .iter()
        .chain(&RUNTIME)
        .filter(|text| {
            let text = text.to_lowercase();
            plain.contains(&text) || wide.contains(&text)
        })
        .map(|text| (*text).to_owned())
        .collect()
}

/// `tar.exe` of Windows 10 and later writes zip files too. By its full
/// path: Git brings another `tar`, which does not.
fn compress(dir: &Path, folder: &str, zip: &str) -> Result<(), String> {
    let windows = std::env::var_os("SystemRoot").ok_or("no SystemRoot")?;
    let status = Command::new(PathBuf::from(windows).join(r"System32\tar.exe"))
        .args(["-a", "-c", "-f", zip, folder])
        .current_dir(dir)
        .status()
        .map_err(|e| e.to_string())?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| "tar.exe failed".into())
}

fn sha256(data: &[u8]) -> Result<String, String> {
    let mut hash = [0; 32];
    // SAFETY: a constant handle of Windows, and slices with their lengths.
    unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, data, &mut hash) }
        .ok()
        .map_err(|e| e.to_string())?;
    Ok(hash.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn at(path: &Path, err: &std::io::Error) -> String {
    format!("{}: {err}", path.display())
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| at(path, &e))
}

fn text(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| at(path, &e))?;
    Ok(text.replace("\r\n", "\n"))
}

fn save(path: &Path, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|e| at(path, &e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_with_a_path_or_a_foreign_library_is_refused() {
        let paths = [r"C:\Users\a.nowak", r"D:\pcdiag"];
        let wide: Vec<u8> = r"c:\users\A.Nowak\x".bytes().flat_map(|b| [b, 0]).collect();
        for bad in [
            br"..C:\Users\a.nowak\.cargo..".as_slice(),
            br"C:\\Users\\a.nowak\\x",
            b"C:/Users/a.nowak/x",
            &wide,
            br"D:\pcdiag\crates",
            b"VCRUNTIME140.dll",
        ] {
            assert_eq!(problems(bad, &paths).len(), 1, "{bad:?}");
        }
        assert!(problems(br"home\.cargo KERNEL32.dll C:\Users\Public", &paths).is_empty());
    }

    #[test]
    fn checksum() {
        assert_eq!(
            sha256(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
