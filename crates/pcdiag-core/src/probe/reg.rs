//! Registry access (read only).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ProbeResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Hive {
    #[serde(rename = "HKLM")]
    LocalMachine,
    #[serde(rename = "HKCU")]
    CurrentUser,
}

/// A registry value. In JSON fixtures: `{"dword": 1}`, `{"sz": "text"}`...
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegValue {
    Sz(String),
    ExpandSz(String),
    MultiSz(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
}

impl RegValue {
    /// Text of `REG_SZ` / `REG_EXPAND_SZ` (not expanded).
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Sz(s) | Self::ExpandSz(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Dword(v) => Some(u64::from(*v)),
            Self::Qword(v) => Some(*v),
            _ => None,
        }
    }
}

#[async_trait]
pub trait RegistryProbe: Send + Sync {
    /// Value `name` under `hive\path`; `Ok(None)` when the key or the value
    /// does not exist. An empty `name` reads the default value.
    async fn value(&self, hive: Hive, path: &str, name: &str) -> ProbeResult<Option<RegValue>>;

    /// Every value of `hive\path` with its name (the default value has an
    /// empty name), in registry order; `Ok(None)` when the key is missing.
    async fn values(&self, hive: Hive, path: &str) -> ProbeResult<Option<Vec<(String, RegValue)>>>;

    /// Names of the subkeys of `hive\path`; empty when the key is missing.
    async fn subkeys(&self, hive: Hive, path: &str) -> ProbeResult<Vec<String>>;

    /// Does `hive\path` exist?
    async fn key_exists(&self, hive: Hive, path: &str) -> ProbeResult<bool>;
}
