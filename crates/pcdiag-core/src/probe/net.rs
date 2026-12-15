//! Network access: adapter configuration and diagnostic traffic.
//!
//! Every packet the program sends goes through this trait, which is what
//! makes offline mode enforceable and testable.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ProbeResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    Ethernet,
    Wifi,
    Other,
}

/// One network adapter (from `GetAdaptersAddresses`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adapter {
    /// Friendly name, e.g. "Wi-Fi".
    pub name: String,
    pub description: String,
    pub kind: AdapterKind,
    /// Operational status is "up".
    pub up: bool,
    #[serde(default)]
    pub addresses: Vec<IpAddr>,
    #[serde(default)]
    pub gateways: Vec<IpAddr>,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    /// Connection-specific DNS suffix.
    #[serde(default)]
    pub dns_suffix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DnsRecordType {
    A,
    Aaaa,
    Srv,
}

/// Answer to an HTTP GET. Redirects are not followed: a redirect is itself
/// diagnostic information (captive portal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponse {
    pub status: u16,
    /// `Location` header of a redirect.
    #[serde(default)]
    pub location: Option<String>,
    /// Start of the body (implementations cap it at a few KiB).
    #[serde(default)]
    pub body: String,
}

#[async_trait]
pub trait NetProbe: Send + Sync {
    async fn adapters(&self) -> ProbeResult<Vec<Adapter>>;

    /// ICMP echo; `Ok(None)` = no reply within `timeout`.
    async fn ping(&self, addr: IpAddr, timeout: Duration) -> ProbeResult<Option<Duration>>;

    /// DNS query. `server: None` uses the system resolver path
    /// (`DnsQuery_W`: NRPT, suffixes, cache); `Some(ip)` asks that server
    /// only (`DnsQueryEx`). Answers as text: addresses for A/AAAA,
    /// `priority weight port target` for SRV. Empty = name does not exist.
    async fn dns_query(
        &self,
        name: &str,
        record: DnsRecordType,
        server: Option<IpAddr>,
    ) -> ProbeResult<Vec<String>>;

    /// TCP connect test; `Ok(false)` = refused or no answer within `timeout`.
    async fn tcp_connect(&self, addr: IpAddr, port: u16, timeout: Duration) -> ProbeResult<bool>;

    /// Plain HTTP GET without following redirects.
    async fn http_get(&self, url: &str, timeout: Duration) -> ProbeResult<HttpResponse>;
}
