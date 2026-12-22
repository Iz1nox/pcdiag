//! Where the program keeps its files (PLAN.md section 3.5): the folder
//! `%LOCALAPPDATA%\pcdiag`, or `pcdiag-data` next to the exe when the
//! file `pcdiag.portable` lies there. The window and the CLI share it.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDir(PathBuf);

impl DataDir {
    /// `None` when Windows does not say where the folder is; the program
    /// then works without remembering anything.
    #[must_use]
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

    #[must_use]
    pub fn at(path: &Path) -> Self {
        Self(path.to_owned())
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    #[must_use]
    pub fn settings(&self) -> PathBuf {
        self.0.join("settings.toml")
    }

    #[must_use]
    pub fn reports(&self) -> PathBuf {
        self.0.join("reports")
    }

    #[must_use]
    pub fn fixes_log(&self) -> PathBuf {
        self.0.join("fixes.log")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marker_file_makes_the_program_portable() {
        let local = std::env::temp_dir();
        let dir = local.join(format!("pcdiag-test-{}-portable", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            DataDir::choose(Some(&dir), Some(local.clone())),
            Some(DataDir(local.join("pcdiag")))
        );
        std::fs::write(dir.join("pcdiag.portable"), "").unwrap();
        assert_eq!(
            DataDir::choose(Some(&dir), Some(local)),
            Some(DataDir(dir.join("pcdiag-data")))
        );
        assert_eq!(DataDir::choose(None, None), None);
        assert_eq!(DataDir::choose(None, Some("wzgledna".into())), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
