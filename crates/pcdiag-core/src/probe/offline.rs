//! Offline mode (PLAN.md section 2, rule 3): a `NetProbe` wrapper that
//! lets through only traffic to the local network and the AD domain.
//!
//! Every request is checked before it reaches the real probe, so a check
//! that forgets about offline mode still cannot send anything outside.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;

use super::net::{Adapter, DnsRecordType, HttpResponse, NetProbe, SntpReply, WifiInterface};
use super::{ProbeError, ProbeResult};

pub struct OfflineGuard {
    inner: Arc<dyn NetProbe>,
    /// DNS name of the AD domain (lower case), if joined.
    domain: Option<String>,
    /// Addresses from DNS answers for names in the domain: domain
    /// controllers and servers, whatever range they are numbered from.
    domain_addrs: Mutex<HashSet<IpAddr>>,
}

impl OfflineGuard {
    #[must_use]
    pub fn new(inner: Arc<dyn NetProbe>, domain: Option<&str>) -> Self {
        Self {
            inner,
            domain: domain.map(|d| d.trim_end_matches('.').to_ascii_lowercase()),
            domain_addrs: Mutex::new(HashSet::new()),
        }
    }

    fn allow_ip(&self, addr: IpAddr) -> ProbeResult<()> {
        let learned = || {
            self.domain_addrs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&addr)
        };
        if is_local(addr) || learned() {
            Ok(())
        } else {
            Err(ProbeError::BlockedOffline)
        }
    }

    fn is_in_domain(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.domain
            .as_ref()
            .is_some_and(|d| name == *d || name.ends_with(&format!(".{d}")))
    }

    /// Names that stay inside: the domain and its subdomains, single-label
    /// names (resolved by suffix search in the local network) and
    /// `localhost`.
    fn allow_name(&self, name: &str) -> ProbeResult<()> {
        let in_domain = self.is_in_domain(name);
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if in_domain || !name.contains('.') || name == "localhost" {
            Ok(())
        } else {
            Err(ProbeError::BlockedOffline)
        }
    }

    fn allow_host(&self, host: &str) -> ProbeResult<()> {
        match host.parse::<IpAddr>() {
            Ok(ip) => self.allow_ip(ip),
            Err(_) => self.allow_name(host),
        }
    }
}

#[async_trait]
impl NetProbe for OfflineGuard {
    async fn adapters(&self) -> ProbeResult<Vec<Adapter>> {
        // Local configuration, no traffic.
        self.inner.adapters().await
    }

    async fn ping(&self, addr: IpAddr, timeout: Duration) -> ProbeResult<Option<Duration>> {
        self.allow_ip(addr)?;
        self.inner.ping(addr, timeout).await
    }

    async fn dns_query(
        &self,
        name: &str,
        record: DnsRecordType,
        server: Option<IpAddr>,
    ) -> ProbeResult<Vec<String>> {
        self.allow_name(name)?;
        if let Some(server) = server {
            self.allow_ip(server)?;
        }
        let answers = self.inner.dns_query(name, record, server).await?;
        if self.is_in_domain(name) {
            let mut learned = self
                .domain_addrs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            learned.extend(answers.iter().filter_map(|a| a.parse::<IpAddr>().ok()));
        }
        Ok(answers)
    }

    async fn tcp_connect(&self, addr: IpAddr, port: u16, timeout: Duration) -> ProbeResult<bool> {
        self.allow_ip(addr)?;
        self.inner.tcp_connect(addr, port, timeout).await
    }

    async fn wifi(&self) -> ProbeResult<Vec<WifiInterface>> {
        // Local state, no traffic.
        self.inner.wifi().await
    }

    async fn sntp(&self, addr: IpAddr, timeout: Duration) -> ProbeResult<Option<SntpReply>> {
        self.allow_ip(addr)?;
        self.inner.sntp(addr, timeout).await
    }

    async fn http_get(&self, url: &str, timeout: Duration) -> ProbeResult<HttpResponse> {
        // Anything that does not parse is blocked: better a skipped test
        // than a leak.
        let host = url_host(url).ok_or(ProbeError::BlockedOffline)?;
        self.allow_host(&host)?;
        self.inner.http_get(url, timeout).await
    }
}

/// Host part of an `http://` or `https://` URL.
fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_owned())
}

/// Addresses that do not leave the local network: loopback, private
/// ranges (RFC 1918, unique local IPv6) and link-local. Carrier-grade NAT
/// (100.64.0.0/10) is outside: it belongs to the provider.
#[must_use]
pub fn is_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || is_unique_local(v6)
                || is_unicast_link_local(v6)
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_local(IpAddr::V4(v4)))
        }
    }
}

// The std methods for these are not stable on our minimum Rust version.
fn is_unique_local(v6: Ipv6Addr) -> bool {
    v6.segments()[0] & 0xfe00 == 0xfc00
}

fn is_unicast_link_local(v6: Ipv6Addr) -> bool {
    v6.segments()[0] & 0xffc0 == 0xfe80
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockMachine;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn local_addresses() {
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.100.1",
            "169.254.83.91",
            "::1",
            "fd3e:4f5a:5b81::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_local(ip(local)), "{local}");
        }
        for outside in [
            "8.8.8.8",
            "131.107.255.255",
            "172.32.0.1",
            "100.64.0.1",
            "192.0.2.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_local(ip(outside)), "{outside}");
        }
    }

    #[test]
    fn hosts_of_urls() {
        assert_eq!(
            url_host("http://www.msftconnecttest.com/connecttest.txt").as_deref(),
            Some("www.msftconnecttest.com")
        );
        assert_eq!(
            url_host("http://192.168.1.1:8080/x").as_deref(),
            Some("192.168.1.1")
        );
        assert_eq!(
            url_host("https://[fe80::1]:443/").as_deref(),
            Some("fe80::1")
        );
        assert_eq!(
            url_host("http://user@fs01.firma.local/").as_deref(),
            Some("fs01.firma.local")
        );
        assert_eq!(url_host("ftp://x/"), None);
        assert_eq!(url_host("http:///x"), None);
    }

    /// PLAN.md M1: with offline on, the network mock gets no request
    /// beyond the local network and the domain.
    #[tokio::test]
    async fn blocks_everything_outside_and_lets_local_through() {
        let mock = MockMachine::from_json(
            r#"{ "net": {
                "ping": [ { "addr": "192.168.1.1", "reply_ms": 1 } ],
                "dns": [ { "name": "dc01.firma.local", "type": "A", "answers": ["192.168.1.10"] } ],
                "tcp": [ { "addr": "192.168.1.10", "port": 389, "open": true } ],
                "http": [ { "url": "http://192.168.1.1/", "status": 200 } ]
            } }"#,
        )
        .unwrap();
        let guard = OfflineGuard::new(mock.probes().net, Some("FIRMA.local"));
        let t = Duration::from_millis(100);

        // Outside: blocked, never reaches the mock.
        assert_eq!(
            guard.ping(ip("8.8.8.8"), t).await,
            Err(ProbeError::BlockedOffline)
        );
        assert_eq!(
            guard
                .dns_query("dns.msftncsi.com", DnsRecordType::A, None)
                .await,
            Err(ProbeError::BlockedOffline)
        );
        assert_eq!(
            guard
                .dns_query("dc01.firma.local", DnsRecordType::A, Some(ip("8.8.8.8")))
                .await,
            Err(ProbeError::BlockedOffline)
        );
        assert_eq!(
            guard.tcp_connect(ip("131.107.255.255"), 80, t).await,
            Err(ProbeError::BlockedOffline)
        );
        assert_eq!(
            guard
                .http_get("http://www.msftconnecttest.com/connecttest.txt", t)
                .await,
            Err(ProbeError::BlockedOffline)
        );
        assert_eq!(
            guard.http_get("not a url", t).await,
            Err(ProbeError::BlockedOffline)
        );
        // A name that only ends like the domain is not in it.
        assert_eq!(
            guard
                .dns_query("evilfirma.local", DnsRecordType::A, None)
                .await,
            Err(ProbeError::BlockedOffline)
        );
        assert!(mock.calls().is_empty(), "{:?}", mock.calls());

        // Local and domain: passed through.
        assert!(guard.ping(ip("192.168.1.1"), t).await.unwrap().is_some());
        assert_eq!(
            guard
                .dns_query("dc01.firma.local", DnsRecordType::A, None)
                .await,
            Ok(vec!["192.168.1.10".to_owned()])
        );
        // Case and a final dot do not matter for the domain check (the
        // mock itself has no entry for this spelling).
        assert_ne!(
            guard
                .dns_query("DC01.FIRMA.local.", DnsRecordType::A, None)
                .await,
            Err(ProbeError::BlockedOffline)
        );
        assert_eq!(
            guard.tcp_connect(ip("192.168.1.10"), 389, t).await,
            Ok(true)
        );
        assert_eq!(
            guard
                .http_get("http://192.168.1.1/", t)
                .await
                .unwrap()
                .status,
            200
        );
        assert_eq!(mock.calls().len(), 5, "{:?}", mock.calls());
    }

    /// A domain controller with a public address (the lab uses
    /// 192.0.2.0/24, some companies number their LAN from public ranges):
    /// learned from a DNS answer for a name in the domain, it is domain
    /// traffic. An address nobody resolved stays blocked.
    #[tokio::test]
    async fn lets_through_addresses_of_domain_names() {
        let mock = MockMachine::from_json(
            r#"{ "net": {
                "dns": [
                    { "name": "dc01.firma.local", "type": "A", "answers": ["192.0.2.10"] },
                    { "name": "_ldap._tcp.dc._msdcs.firma.local", "type": "Srv", "answers": ["0 100 389 dc01.firma.local"] }
                ],
                "tcp": [ { "addr": "192.0.2.10", "port": 389, "open": true } ]
            } }"#,
        )
        .unwrap();
        let guard = OfflineGuard::new(mock.probes().net, Some("firma.local"));
        let t = Duration::from_millis(100);
        assert_eq!(
            guard.tcp_connect(ip("192.0.2.10"), 389, t).await,
            Err(ProbeError::BlockedOffline)
        );
        // Non-address answers are ignored.
        guard
            .dns_query("_ldap._tcp.dc._msdcs.firma.local", DnsRecordType::Srv, None)
            .await
            .unwrap();
        guard
            .dns_query("dc01.firma.local", DnsRecordType::A, None)
            .await
            .unwrap();
        assert_eq!(guard.tcp_connect(ip("192.0.2.10"), 389, t).await, Ok(true));
        assert_eq!(
            guard.tcp_connect(ip("192.0.2.11"), 389, t).await,
            Err(ProbeError::BlockedOffline)
        );
    }
}
