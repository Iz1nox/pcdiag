//! File system access (read only): known folders, directory listings and
//! the end of a log file.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ProbeResult;

/// Folders whose location Windows decides (`SHGetKnownFolderPath`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Folder {
    /// `C:\Windows`.
    Windows,
    /// The current user's Startup folder.
    Startup,
    /// The Startup folder of all users.
    CommonStartup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    #[serde(default)]
    pub is_dir: bool,
    #[serde(default)]
    pub size: u64,
    /// Last write, seconds since 1970 (UTC).
    #[serde(default)]
    pub modified: i64,
}

#[async_trait]
pub trait FsProbe: Send + Sync {
    async fn folder(&self, folder: Folder) -> ProbeResult<String>;

    /// Entries of a directory (not recursive, without `.` and `..`);
    /// `None` when it does not exist.
    async fn list_dir(&self, path: &str) -> ProbeResult<Option<Vec<FileEntry>>>;

    /// The last `max_bytes` bytes of a file (all of a smaller one); `None`
    /// when it does not exist. Opened with full sharing, so a log another
    /// process is writing can be read.
    async fn read_tail(&self, path: &str, max_bytes: u64) -> ProbeResult<Option<Vec<u8>>>;
}
