//! WMI access.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ProbeResult;

/// One WMI property value.
///
/// In JSON fixtures values are written naturally: `null`, `true`, `42`,
/// `"text"`, `[...]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WmiValue {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    String(String),
    Array(Vec<WmiValue>),
}

impl WmiValue {
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// Unsigned integer. WMI returns `uint64` properties (e.g.
    /// `Win32_LogicalDisk.Size`) as strings, so numeric strings count too.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(v) => Some(*v),
            Self::I64(v) => u64::try_from(*v).ok(),
            Self::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::I64(v) => Some(*v),
            Self::U64(v) => i64::try_from(*v).ok(),
            Self::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// One WMI object: property name → value.
pub type WmiRow = BTreeMap<String, WmiValue>;

#[async_trait]
pub trait WmiProbe: Send + Sync {
    /// Runs a WQL query in a namespace such as `root\cimv2`.
    async fn query(&self, namespace: &str, wql: &str) -> ProbeResult<Vec<WmiRow>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_may_come_as_strings() {
        assert_eq!(
            WmiValue::String("128034676736".into()).as_u64(),
            Some(128_034_676_736)
        );
        assert_eq!(WmiValue::U64(5).as_u64(), Some(5));
        assert_eq!(WmiValue::I64(-1).as_u64(), None);
        assert_eq!(WmiValue::String("abc".into()).as_u64(), None);
        assert_eq!(WmiValue::Null.as_u64(), None);
    }

    #[test]
    fn fixture_json_maps_to_natural_values() {
        let row: WmiRow = serde_json::from_str(
            r#"{"DeviceID":"C:","DriveType":3,"Size":"128034676736","Compressed":false,"X":null}"#,
        )
        .unwrap();
        assert_eq!(row["DeviceID"].as_str(), Some("C:"));
        assert_eq!(row["DriveType"].as_u64(), Some(3));
        assert_eq!(row["Size"].as_u64(), Some(128_034_676_736));
        assert_eq!(row["Compressed"].as_bool(), Some(false));
        assert_eq!(row["X"], WmiValue::Null);
    }
}
