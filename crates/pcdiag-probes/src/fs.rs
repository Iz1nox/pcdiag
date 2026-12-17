//! `FsProbe` for Windows: known folders from the shell
//! (`SHGetKnownFolderPath`), directories and files through `std::fs`,
//! which on Windows opens files sharing read, write and delete, so a log
//! another process holds open can be read.

use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use pcdiag_core::probe::{FileEntry, Folder, FsProbe};
use pcdiag_core::{ProbeError, ProbeResult};

use crate::blocking::blocking;

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub struct WindowsFs;

fn io_error(err: &std::io::Error, what: &str) -> ProbeError {
    match err.kind() {
        ErrorKind::PermissionDenied => ProbeError::AccessDenied,
        _ => ProbeError::Other(format!("{what}: {err}")),
    }
}

#[async_trait]
impl FsProbe for WindowsFs {
    async fn folder(&self, folder: Folder) -> ProbeResult<String> {
        blocking(TIMEOUT, move || known_folder(folder)).await
    }

    async fn list_dir(&self, path: &str) -> ProbeResult<Option<Vec<FileEntry>>> {
        let path = path.to_owned();
        blocking(TIMEOUT, move || {
            let entries = match std::fs::read_dir(&path) {
                Ok(entries) => entries,
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(io_error(&err, &path)),
            };
            let mut out = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|e| io_error(&e, &path))?;
                // From the file, not the directory entry: NTFS updates the
                // entry's size only when a writer closes the file, so an
                // open log would be listed with a stale size. A file
                // deleted while listing has no metadata: skip it.
                let Ok(meta) = std::fs::metadata(entry.path()).or_else(|_| entry.metadata()) else {
                    continue;
                };
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .and_then(|d| i64::try_from(d.as_secs()).ok())
                    .unwrap_or(0);
                out.push(FileEntry {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    is_dir: meta.is_dir(),
                    size: meta.len(),
                    modified,
                });
            }
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(Some(out))
        })
        .await
    }

    async fn read_tail(&self, path: &str, max_bytes: u64) -> ProbeResult<Option<Vec<u8>>> {
        let path = path.to_owned();
        blocking(TIMEOUT, move || {
            let mut file = match std::fs::File::open(&path) {
                Ok(file) => file,
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(io_error(&err, &path)),
            };
            let len = file.metadata().map_err(|e| io_error(&e, &path))?.len();
            let start = len.saturating_sub(max_bytes);
            file.seek(SeekFrom::Start(start))
                .map_err(|e| io_error(&e, &path))?;
            let mut bytes = Vec::with_capacity(usize::try_from(len - start).unwrap_or(0));
            // `take`: the file may grow while it is read.
            file.take(max_bytes)
                .read_to_end(&mut bytes)
                .map_err(|e| io_error(&e, &path))?;
            Ok(Some(bytes))
        })
        .await
    }
}

#[cfg(windows)]
fn known_folder(folder: Folder) -> ProbeResult<String> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_CommonStartup, FOLDERID_Startup, FOLDERID_Windows, KF_FLAG_DEFAULT,
        SHGetKnownFolderPath,
    };

    let id = match folder {
        Folder::Windows => FOLDERID_Windows,
        Folder::Startup => FOLDERID_Startup,
        Folder::CommonStartup => FOLDERID_CommonStartup,
    };
    // SAFETY: `id` is a valid GUID; the returned string is freed below
    // with CoTaskMemFree, as the API requires, also after a failed read.
    unsafe {
        let path = SHGetKnownFolderPath(&raw const id, KF_FLAG_DEFAULT, None)
            .map_err(|e| ProbeError::Other(format!("SHGetKnownFolderPath: {e}")))?;
        let text = path.to_string();
        CoTaskMemFree(Some(path.0.cast()));
        text.map_err(|e| ProbeError::Other(format!("known folder path: {e}")))
    }
}

#[cfg(not(windows))]
fn known_folder(_: Folder) -> ProbeResult<String> {
    Err(ProbeError::Unavailable("known folders need Windows".into()))
}
