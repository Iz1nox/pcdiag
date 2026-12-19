//! Active Directory: domain controllers and the computer's trust with
//! the domain. Every call talks only to the domain, so offline mode lets
//! it through.

use std::net::IpAddr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ProbeResult;

/// A domain controller as the DC locator (`DsGetDcNameW`) returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcInfo {
    /// DNS name, `dc01.firma.local`.
    pub name: String,
    #[serde(default)]
    pub address: Option<IpAddr>,
    /// DNS name of the domain.
    pub domain: String,
    #[serde(default)]
    pub forest: Option<String>,
    /// Site of the controller and of this computer; they differ when the
    /// locator fell back to a controller in another site.
    #[serde(default)]
    pub dc_site: Option<String>,
    #[serde(default)]
    pub client_site: Option<String>,
    #[serde(default)]
    pub is_pdc: bool,
    #[serde(default)]
    pub is_gc: bool,
    #[serde(default)]
    pub is_time_server: bool,
    #[serde(default)]
    pub is_writable: bool,
    /// In the closest site to this computer.
    #[serde(default)]
    pub is_closest: bool,
    /// How long the locator took, milliseconds.
    pub elapsed_ms: u64,
}

/// The secure channel between this computer and its domain, as
/// `nltest /sc_query` (`NETLOGON_CONTROL_TC_QUERY`) or `nltest /sc_verify`
/// (`NETLOGON_CONTROL_TC_VERIFY`) reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureChannel {
    /// The controller the channel is set up with (`\\dc01.firma.local`
    /// without the backslashes); `None` when there is none.
    #[serde(default)]
    pub dc: Option<String>,
    /// Win32 status of the channel: 0 = working.
    pub status: u32,
    /// Win32 status of the verification ("Trust Verification Status"):
    /// 0 = the controller accepted the computer's password. `None` for a
    /// query, which verifies nothing: in the lab it said 0 while the
    /// verification said 86 (ERROR_INVALID_PASSWORD).
    #[serde(default)]
    pub verification: Option<u32>,
}

/// A ticket in the Kerberos cache of the current logon session, as
/// `klist` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerberosTicket {
    /// `krbtgt/FIRMA.LOCAL` for the ticket-granting ticket,
    /// `cifs/fs01.firma.local` and the like for services.
    pub server: String,
    /// Realm of the server, `FIRMA.LOCAL`.
    pub realm: String,
    /// Validity as Unix seconds (UTC); `renew_until` is when renewing
    /// stops, 0 if the ticket cannot be renewed.
    pub start: i64,
    pub end: i64,
    #[serde(default)]
    pub renew_until: i64,
    /// Kerberos encryption type number: 18 = AES256, 17 = AES128,
    /// 23 = RC4.
    pub encryption: i32,
}

impl KerberosTicket {
    /// The ticket-granting ticket (`krbtgt/<realm>`).
    #[must_use]
    pub fn is_tgt(&self) -> bool {
        self.server
            .split('/')
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("krbtgt"))
    }
}

/// The step of an LDAP session that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapStage {
    /// Opening the connection (TCP, and TLS for LDAPS).
    Connect,
    /// Reading the root DSE, which needs no logon.
    RootDse,
    /// Logging on with the user's own credentials (Negotiate).
    Bind,
}

/// What an LDAP session with a controller got to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapOutcome {
    /// The step that failed with its LDAP result code; `None` when every
    /// step asked for worked.
    #[serde(default)]
    pub failed: Option<(LdapStage, u32)>,
    /// `defaultNamingContext` of the root DSE, `DC=firma,DC=local`.
    #[serde(default)]
    pub naming_context: Option<String>,
    pub elapsed_ms: u64,
}

#[async_trait]
pub trait DomainProbe: Send + Sync {
    /// A domain controller of `domain` (DNS name); `None` when the locator
    /// finds none. `rediscover` bypasses the locator's cache.
    async fn find_dc(&self, domain: &str, rediscover: bool) -> ProbeResult<Option<DcInfo>>;

    /// State of the secure channel with `domain`. Asks the local Netlogon
    /// service, which keeps the channel; no admin rights needed.
    async fn secure_channel(&self, domain: &str) -> ProbeResult<SecureChannel>;

    /// Has Netlogon verify the secure channel with `domain`: the
    /// controller checks the computer's password. Needs admin rights:
    /// `AccessDenied` otherwise.
    async fn verify_secure_channel(&self, domain: &str) -> ProbeResult<SecureChannel>;

    /// The logged-on user as `DOMAIN\user` (`GetUserNameExW`,
    /// `NameSamCompatible`); for a local account the domain part is the
    /// computer name.
    async fn logon_user(&self) -> ProbeResult<String>;

    /// Kerberos tickets of the current logon session (the LSA Kerberos
    /// package, `KerbQueryTicketCacheExMessage`); no admin rights needed
    /// for one's own session.
    async fn kerberos_tickets(&self) -> ProbeResult<Vec<KerberosTicket>>;

    /// An LDAP session with `host` (a controller's DNS name): connect,
    /// read the root DSE and, with `bind`, log on as the current user.
    /// `ssl` uses LDAPS on port 636 instead of LDAP on 389. Read only.
    async fn ldap(&self, host: &str, ssl: bool, bind: bool) -> ProbeResult<LdapOutcome>;
}
