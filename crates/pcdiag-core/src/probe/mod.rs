//! Probe traits: the only way checks reach the system (PLAN.md section 3.1).
//!
//! The traits live here, in `pcdiag-core`, because `Ctx` stores them.
//! Windows implementations are in `pcdiag-probes`; mocks fed from JSON
//! fixtures are in [`crate::mock`] (feature `test-support`), so check logic
//! is tested without Windows.
//!

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

pub mod domain;
pub mod events;
pub mod fs;
pub mod net;
pub mod offline;
pub mod reg;
pub mod system;
pub mod wmi;

pub use domain::{DcInfo, DomainProbe, KerberosTicket, LdapOutcome, LdapStage, SecureChannel};
pub use events::{Event, EventFilter, EventLogProbe};
pub use fs::{FileEntry, Folder, FsProbe};
pub use net::{
    Adapter, AdapterKind, DnsRecordType, HttpResponse, NetProbe, SntpReply, WifiInterface, WifiLink,
};
pub use offline::{OfflineGuard, is_local};
pub use reg::{Hive, RegValue, RegistryProbe};
pub use system::{JoinStatus, SystemProbe};
pub use wmi::{WmiProbe, WmiRow, WmiValue};

/// Why a probe could not answer. Checks turn this into an `Error` result
/// or into a finding, depending on what the failure means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum ProbeError {
    /// The process lacks rights for this call.
    AccessDenied,
    /// The call did not finish in time.
    Timeout,
    /// The service or component is not available (e.g. WMI broken).
    Unavailable(String),
    /// Blocked by offline mode before anything was sent.
    BlockedOffline,
    /// Any other failure, with the OS message or code.
    Other(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied => f.write_str("access denied"),
            Self::Timeout => f.write_str("timed out"),
            Self::Unavailable(what) => write!(f, "unavailable: {what}"),
            Self::BlockedOffline => f.write_str("blocked by offline mode"),
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ProbeError {}

pub type ProbeResult<T> = Result<T, ProbeError>;

/// All probes a check may use.
#[derive(Clone)]
pub struct Probes {
    pub wmi: Arc<dyn WmiProbe>,
    pub registry: Arc<dyn RegistryProbe>,
    pub net: Arc<dyn NetProbe>,
    pub system: Arc<dyn SystemProbe>,
    pub events: Arc<dyn EventLogProbe>,
    pub fs: Arc<dyn FsProbe>,
    pub domain: Arc<dyn DomainProbe>,
}
