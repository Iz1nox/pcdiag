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

/// A Wi-Fi adapter as the WLAN service sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiInterface {
    pub description: String,
    /// The current connection; `None` when not connected.
    #[serde(default)]
    pub link: Option<WifiLink>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiLink {
    /// `None` when Windows withholds it (no location permission, Windows
    /// 11 24H2 and later) or it is not text.
    #[serde(default)]
    pub ssid: Option<String>,
    /// 0-100; Windows maps -100 dBm to 0 and -50 dBm to 100.
    pub signal_quality: u8,
    #[serde(default)]
    pub rssi_dbm: Option<i32>,
    #[serde(default)]
    pub channel: Option<u32>,
    /// Center frequency of the access point's channel.
    #[serde(default)]
    pub frequency_mhz: Option<u32>,
    /// Wi-Fi generation: 4 (802.11n), 5 (ac), 6 (ax), 7 (be); `None` for
    /// older or unknown.
    #[serde(default)]
    pub generation: Option<u8>,
    pub rx_mbps: u32,
    pub tx_mbps: u32,
}

/// Answer of an SNTP server (RFC 4330).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SntpReply {
    /// Server clock minus local clock, milliseconds: positive when the
    /// local clock is behind.
    pub offset_ms: i64,
    /// Round trip, milliseconds.
    pub delay_ms: u64,
    /// 1 = reference clock, up to 15; 16 = unsynchronized.
    pub stratum: u8,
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

    /// Wi-Fi adapters and their connections (local state, no traffic);
    /// empty when there is no Wi-Fi adapter or WLAN service.
    async fn wifi(&self) -> ProbeResult<Vec<WifiInterface>>;

    /// One SNTP query to UDP port 123; `Ok(None)` = no valid answer within
    /// `timeout` (no reply, wrong reply, "kiss of death").
    async fn sntp(&self, addr: IpAddr, timeout: Duration) -> ProbeResult<Option<SntpReply>>;

    /// Plain HTTP GET without following redirects.
    async fn http_get(&self, url: &str, timeout: Duration) -> ProbeResult<HttpResponse>;
}
