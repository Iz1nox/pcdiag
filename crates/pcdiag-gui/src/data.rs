//! Where the program keeps its files (PLAN.md section 3.5): the folder
//! `%LOCALAPPDATA%\pcdiag`, or `pcdiag-data` next to the exe when the
//! file `pcdiag.portable` lies there.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDir(PathBuf);

impl DataDir {
    /// `None` when Windows does not say where the folder is; the program
    /// then works without remembering anything.
    pub fn find() -> Option<Self> {
        let exe = std::env::current_exe().ok();
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        Self::choose(exe.as_deref().and_then(Path::parent), local)
    }

    fn choose(exe_dir: Option<&Path>, local: Option<PathBuf>) -> Option<Self> {
        if let Some(dir) = exe_dir
            && dir.join("pcdiag.portable").is_file()
        {
            return Some(Self(dir.join("pcdiag-data")));
        }
        local
            .filter(|dir| dir.is_absolute())
            .map(|dir| Self(dir.join("pcdiag")))
    }

    #[cfg(test)]
    pub fn at(path: &Path) -> Self {
        Self(path.to_owned())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn settings(&self) -> PathBuf {
        self.0.join("settings.toml")
    }

    pub fn reports(&self) -> PathBuf {
        self.0.join("reports")
    }

    pub fn fixes_log(&self) -> PathBuf {
        self.0.join("fixes.log")
    }

    /// Shows the folder in File Explorer.
    pub fn open(&self) -> io::Result<()> {
        std::fs::create_dir_all(&self.0)?;
        explorer(&format!("\"{}\"", self.0.display()))
    }
}

/// Shows a file in File Explorer, selected in its folder.
pub fn reveal(file: &Path) -> io::Result<()> {
    if !file.is_file() {
        return Err(io::ErrorKind::NotFound.into());
    }
    explorer(&format!("/select,\"{}\"", file.display()))
}

/// Opens a file in the program that Windows has for it.
pub fn open_file(file: &Path) -> io::Result<()> {
    explorer(&format!("\"{}\"", file.display()))
}

/// Explorer reads its command line in its own way, so it gets the text
/// as it is. A path cannot contain a quotation mark.
#[cfg(windows)]
fn explorer(arguments: &str) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    let windows = std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?;
    std::process::Command::new(PathBuf::from(windows).join("explorer.exe"))
        .raw_arg(arguments)
        .spawn()
        .map(drop)
}

#[cfg(not(windows))]
fn explorer(_: &str) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Writes the whole file or nothing: a pendrive pulled out half-way must
/// not leave a broken one under the right name.
pub fn write_whole(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let temporary = path.with_extension("tmp");
    let written = std::fs::File::create(&temporary).and_then(|mut file| {
        file.write_all(content)?;
        file.sync_all()
    });
    written
        .and_then(|()| std::fs::rename(&temporary, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&temporary);
        })
}

/// A folder of its own for one test, removed at the end.
#[cfg(test)]
pub struct TestDir(pub PathBuf);

#[cfg(test)]
impl TestDir {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pcdiag-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marker_file_makes_the_program_portable() {
        let dir = TestDir::new("portable");
        let local = std::env::temp_dir();
        assert_eq!(
            DataDir::choose(Some(&dir.0), Some(local.clone())),
            Some(DataDir(local.join("pcdiag")))
        );
        std::fs::write(dir.0.join("pcdiag.portable"), "").unwrap();
        assert_eq!(
            DataDir::choose(Some(&dir.0), Some(local)),
            Some(DataDir(dir.0.join("pcdiag-data")))
        );
        assert_eq!(DataDir::choose(None, None), None);
        assert_eq!(DataDir::choose(None, Some("wzgledna".into())), None);
    }

    #[test]
    fn a_file_is_replaced_whole() {
        let dir = TestDir::new("write");
        let file = dir.0.join("a").join("b.json");
        write_whole(&file, b"1").unwrap();
        write_whole(&file, b"22").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"22");
        let left = std::fs::read_dir(file.parent().unwrap()).unwrap().count();
        assert_eq!(left, 1, "a temporary file stayed");
    }
}
