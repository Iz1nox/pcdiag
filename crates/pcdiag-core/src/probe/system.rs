//! Basic facts about this Windows installation and the current process.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ProbeResult;

/// Result of `NetGetJoinInformation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "name", rename_all = "snake_case")]
pub enum JoinStatus {
    Unjoined,
    /// Member of a workgroup with this name.
    Workgroup(String),
    /// Member of a domain with this NetBIOS name.
    Domain(String),
}

#[async_trait]
pub trait SystemProbe: Send + Sync {
    /// NetBIOS name of the computer.
    async fn computer_name(&self) -> ProbeResult<String>;

    /// The process runs with an elevated (administrator) token.
    async fn is_elevated(&self) -> ProbeResult<bool>;

    async fn join_status(&self) -> ProbeResult<JoinStatus>;

    /// DNS name of the domain (`firma.local`), `None` outside a domain.
    async fn domain_dns_name(&self) -> ProbeResult<Option<String>>;

    /// Distinguished name of the computer object in AD (shows the OU).
    /// `None` outside a domain. Needs a reachable domain controller.
    async fn computer_object_dn(&self) -> ProbeResult<Option<String>>;

    /// SID of the account this process runs as (`S-1-5-21-...`), from
    /// its token. Group Policy keeps the user's state under this name.
    async fn user_sid(&self) -> ProbeResult<String>;

    /// Name of the same account, `DOMAIN\user`; for a local account the
    /// domain part is the computer name.
    async fn account_name(&self) -> ProbeResult<String>;

    /// Who is logged on to the desktop this process runs on, in the same
    /// form. Differs from `account_name` when the program was started as
    /// another user, e.g. with an administrator's password in UAC.
    /// `None` when nobody is logged on there (services).
    async fn session_user(&self) -> ProbeResult<Option<String>>;
}
