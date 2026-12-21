//! `RegistryProbe` for Windows: read-only access through the Win32
//! registry API, always in the 64-bit view.

use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::probe::{Hive, RegValue, RegistryProbe};
use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_PATH_NOT_FOUND, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_DWORD,
    REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::core::{HSTRING, PWSTR};

use crate::blocking::blocking;

/// Registry reads are local; this only guards against a hung call.
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub struct WindowsRegistry;

#[async_trait]
impl RegistryProbe for WindowsRegistry {
    async fn value(&self, hive: Hive, path: &str, name: &str) -> ProbeResult<Option<RegValue>> {
        let (path, name) = (path.to_owned(), name.to_owned());
        blocking(TIMEOUT, move || {
            let Some(key) = Key::open(hive, &path)? else {
                return Ok(None);
            };
            key.value(&name)
        })
        .await
    }

    async fn values(&self, hive: Hive, path: &str) -> ProbeResult<Option<Vec<(String, RegValue)>>> {
        let path = path.to_owned();
        blocking(TIMEOUT, move || match Key::open(hive, &path)? {
            Some(key) => key.values().map(Some),
            None => Ok(None),
        })
        .await
    }

    async fn subkeys(&self, hive: Hive, path: &str) -> ProbeResult<Vec<String>> {
        let path = path.to_owned();
        blocking(TIMEOUT, move || match Key::open(hive, &path)? {
            Some(key) => key.subkeys(),
            None => Ok(Vec::new()),
        })
        .await
    }

    async fn key_exists(&self, hive: Hive, path: &str) -> ProbeResult<bool> {
        let path = path.to_owned();
        blocking(TIMEOUT, move || match Key::open(hive, &path) {
            Ok(key) => Ok(key.is_some()),
            // The key is there, we just may not read it.
            Err(ProbeError::AccessDenied) => Ok(true),
            Err(err) => Err(err),
        })
        .await
    }
}

/// An open registry key, closed on drop.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened by RegOpenKeyExW and closed only here.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

impl Key {
    /// Opens `hive\path` for reading; `None` when it does not exist.
    fn open(hive: Hive, path: &str) -> ProbeResult<Option<Self>> {
        let root = match hive {
            Hive::LocalMachine => HKEY_LOCAL_MACHINE,
            Hive::CurrentUser => HKEY_CURRENT_USER,
        };
        let mut key = HKEY::default();
        // SAFETY: valid root, NUL-terminated path, valid out pointer.
        let code = unsafe {
            RegOpenKeyExW(
                root,
                &HSTRING::from(path),
                None,
                KEY_READ | KEY_WOW64_64KEY,
                &mut key,
            )
        };
        match code {
            c if c.is_ok() => Ok(Some(Self(key))),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            other => Err(reg_error(other, path)),
        }
    }

    fn value(&self, name: &str) -> ProbeResult<Option<RegValue>> {
        let name = HSTRING::from(name);
        let mut data: Vec<u8> = vec![0; 256];
        // The value can grow between calls; retry until it fits.
        loop {
            let mut kind = REG_VALUE_TYPE::default();
            let mut len = u32::try_from(data.len()).unwrap_or(u32::MAX);
            // SAFETY: buffer and its length match.
            let code = unsafe {
                RegQueryValueExW(
                    self.0,
                    &name,
                    None,
                    Some(&mut kind),
                    Some(data.as_mut_ptr()),
                    Some(&mut len),
                )
            };
            match code {
                c if c.is_ok() => {
                    data.truncate(len as usize);
                    return Ok(Some(decode(kind, &data)));
                }
                ERROR_MORE_DATA => data.resize(len as usize + 2, 0),
                ERROR_FILE_NOT_FOUND => return Ok(None),
                other => return Err(reg_error(other, &name.to_string())),
            }
        }
    }

    fn values(&self) -> ProbeResult<Vec<(String, RegValue)>> {
        let mut out = Vec::new();
        // Value names are at most 16 383 characters.
        let mut buffer = vec![0u16; 16_384];
        for index in 0.. {
            let mut len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            // SAFETY: buffer and its length match; the data is read below
            // by name, which handles values growing in between.
            let code = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    Some(PWSTR(buffer.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            match code {
                c if c.is_ok() => {
                    let name = String::from_utf16_lossy(&buffer[..len as usize]);
                    // Deleted between the two calls: skip it.
                    if let Some(value) = self.value(&name)? {
                        out.push((name, value));
                    }
                }
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(reg_error(other, "RegEnumValueW")),
            }
        }
        Ok(out)
    }

    fn subkeys(&self) -> ProbeResult<Vec<String>> {
        let mut names = Vec::new();
        // Key names are at most 255 characters.
        let mut buffer = [0u16; 256];
        for index in 0.. {
            let mut len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            // SAFETY: buffer and its length match; other outputs unused.
            let code = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    Some(PWSTR(buffer.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            match code {
                c if c.is_ok() => names.push(String::from_utf16_lossy(&buffer[..len as usize])),
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(reg_error(other, "RegEnumKeyExW")),
            }
        }
        Ok(names)
    }
}

/// Turns raw value bytes into a `RegValue`. Data that does not match its
/// declared type (too short, odd length) and rare types (REG_NONE,
/// REG_LINK, resource lists) come back as `Binary`.
fn decode(kind: REG_VALUE_TYPE, data: &[u8]) -> RegValue {
    match kind {
        REG_SZ => RegValue::Sz(utf16_string(data)),
        REG_EXPAND_SZ => RegValue::ExpandSz(utf16_string(data)),
        REG_MULTI_SZ => RegValue::MultiSz(multi_sz(data)),
        REG_DWORD if data.len() == 4 => {
            RegValue::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        }
        REG_DWORD_BIG_ENDIAN if data.len() == 4 => {
            RegValue::Dword(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
        }
        REG_QWORD if data.len() == 8 => {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(data);
            RegValue::Qword(u64::from_le_bytes(bytes))
        }
        _ => RegValue::Binary(data.to_vec()),
    }
}

fn utf16_units(data: &[u8]) -> Vec<u16> {
    // An odd last byte is dropped, as `chunks_exact(2)` did.
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect()
}

/// A string value; stops at the first NUL (the terminator may be missing,
/// or there may be junk after it).
fn utf16_string(data: &[u8]) -> String {
    let units = utf16_units(data);
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// A list ends at an empty string ("a\0b\0\0").
/// Strings separated by NUL, the list ended by an extra NUL. Empty
/// strings *inside* the list are kept: `PendingFileRenameOperations` uses
/// them for "delete". Only the string terminator and the list terminator
/// at the end are dropped (either may be missing in sloppy data).
fn multi_sz(data: &[u8]) -> Vec<String> {
    let units = utf16_units(data);
    let mut parts: Vec<&[u16]> = units.split(|&u| u == 0).collect();
    for _ in 0..2 {
        if parts.last().is_some_and(|p| p.is_empty()) {
            parts.pop();
        }
    }
    parts.into_iter().map(String::from_utf16_lossy).collect()
}

fn reg_error(code: WIN32_ERROR, what: &str) -> ProbeError {
    if code == ERROR_ACCESS_DENIED {
        ProbeError::AccessDenied
    } else {
        ProbeError::Other(format!(
            "registry {what}: {} ({})",
            code.0,
            windows::core::HRESULT::from_win32(code.0).message()
        ))
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::System::Registry::REG_BINARY;

    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn strings_stop_at_the_terminator() {
        assert_eq!(decode(REG_SZ, &wide("abc\0")), RegValue::Sz("abc".into()));
        // Missing terminator (written by a careless program).
        assert_eq!(decode(REG_SZ, &wide("abc")), RegValue::Sz("abc".into()));
        // Junk after the terminator.
        assert_eq!(
            decode(REG_SZ, &wide("abc\0xyz")),
            RegValue::Sz("abc".into())
        );
        assert_eq!(decode(REG_SZ, &[]), RegValue::Sz(String::new()));
        assert_eq!(
            decode(REG_EXPAND_SZ, &wide("%SystemRoot%\\x\0")),
            RegValue::ExpandSz("%SystemRoot%\\x".into())
        );
        assert_eq!(
            decode(REG_SZ, &wide("zażółć\0")),
            RegValue::Sz("zażółć".into())
        );
    }

    #[test]
    fn multi_sz_lists() {
        assert_eq!(
            decode(REG_MULTI_SZ, &wide("a\0bc\0\0")),
            RegValue::MultiSz(vec!["a".into(), "bc".into()])
        );
        // Without the final empty string.
        assert_eq!(
            decode(REG_MULTI_SZ, &wide("a\0bc")),
            RegValue::MultiSz(vec!["a".into(), "bc".into()])
        );
        assert_eq!(decode(REG_MULTI_SZ, &wide("\0")), RegValue::MultiSz(vec![]));
        assert_eq!(decode(REG_MULTI_SZ, &[]), RegValue::MultiSz(vec![]));
    }

    /// `PendingFileRenameOperations` holds empty strings inside the list
    /// (an empty target means "delete"): they must not end it.
    #[test]
    fn multi_sz_keeps_inner_empty_strings() {
        let list =
            |items: &[&str]| RegValue::MultiSz(items.iter().map(|s| (*s).to_owned()).collect());
        assert_eq!(
            decode(REG_MULTI_SZ, &wide("a\0\0b\0!c\0\0")),
            list(&["a", "", "b", "!c"])
        );
        assert_eq!(
            decode(REG_MULTI_SZ, &wide("a\0\0b\0\0\0")),
            list(&["a", "", "b", ""])
        );
        assert_eq!(decode(REG_MULTI_SZ, &wide("a\0bc\0")), list(&["a", "bc"]));
    }

    #[test]
    fn numbers() {
        assert_eq!(decode(REG_DWORD, &[1, 0, 0, 0]), RegValue::Dword(1));
        assert_eq!(
            decode(REG_DWORD_BIG_ENDIAN, &[0, 0, 0, 1]),
            RegValue::Dword(1)
        );
        assert_eq!(
            decode(REG_QWORD, &0x0102_0304_0506_0708u64.to_le_bytes()),
            RegValue::Qword(0x0102_0304_0506_0708)
        );
    }

    #[test]
    fn malformed_or_rare_data_is_binary() {
        assert_eq!(decode(REG_DWORD, &[1, 0]), RegValue::Binary(vec![1, 0]));
        assert_eq!(decode(REG_QWORD, &[1; 4]), RegValue::Binary(vec![1; 4]));
        assert_eq!(
            decode(REG_BINARY, &[0xde, 0xad]),
            RegValue::Binary(vec![0xde, 0xad])
        );
        assert_eq!(decode(REG_VALUE_TYPE(0), &[7]), RegValue::Binary(vec![7]));
    }
}
