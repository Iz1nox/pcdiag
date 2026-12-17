//! `net.basics`: active adapter, address, gateway, DNS, internet and
//! captive portal (PLAN.md section 4).
//!
//! Order: adapter and address → gateway (ping) → DNS (system path) →
//! HTTP to the Windows NCSI address. When DNS fails, HTTP is not tried: it
//! would fail for the same reason and only repeat the finding.
//!
//! Time budget (the check has 10 s): ping 2 × 1 s, DNS 3 s, HTTP 4 s.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::probe::{Adapter, AdapterKind, DnsRecordType, Hive, RegValue};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, FixId, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::probe_failed;

pub const NCSI_URL: &str = "http://www.msftconnecttest.com/connecttest.txt";
pub const NCSI_BODY: &str = "Microsoft Connect Test";
pub const NCSI_DNS_NAME: &str = "dns.msftncsi.com";
pub const NCSI_DNS_ANSWER: &str = "131.107.255.255";

const PING_TIMEOUT: Duration = Duration::from_secs(1);
const PING_ATTEMPTS: usize = 2;
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const HTTP_TIMEOUT: Duration = Duration::from_secs(4);

const USER_PROXY_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const WINHTTP_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

pub struct NetBasics;

/// An address that can reach beyond the link: not APIPA (169.254/16),
/// not IPv6 link-local, not loopback, not unspecified.
fn is_usable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_loopback() && !v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.segments()[0] & 0xffc0 != 0xfe80 && !v6.is_loopback() && !v6.is_unspecified()
        }
    }
}

/// A real next hop. VPN tunnels report an on-link default route as
/// gateway 0.0.0.0, which nobody answers for.
fn real_gateways(adapter: &Adapter) -> Vec<IpAddr> {
    adapter
        .gateways
        .iter()
        .copied()
        .filter(|g| !g.is_unspecified())
        .collect()
}

/// The adapter carrying the default route: up, usable address, real
/// gateway. Physical adapters win over virtual ones and tunnels.
fn primary(adapters: &[Adapter]) -> Option<&Adapter> {
    let candidates = adapters
        .iter()
        .filter(|a| a.up && a.addresses.iter().any(is_usable) && !real_gateways(a).is_empty());
    let physical = |a: &&Adapter| matches!(a.kind, AdapterKind::Ethernet | AdapterKind::Wifi);
    candidates
        .clone()
        .find(physical)
        .or_else(|| candidates.clone().next())
}

fn key(suffix: &str) -> Text {
    Text::new(format!("net.basics.{suffix}"))
}

/// Why there is no usable connection.
fn no_connection(adapters: &[Adapter]) -> Finding {
    let up: Vec<&Adapter> = adapters
        .iter()
        .filter(|a| a.up && matches!(a.kind, AdapterKind::Ethernet | AdapterKind::Wifi))
        .collect();
    let apipa = up.iter().find(|a| {
        !a.addresses.iter().any(is_usable)
            && a.addresses
                .iter()
                .any(|ip| matches!(ip, IpAddr::V4(v4) if v4.is_link_local()))
    });
    if let Some(a) = apipa {
        return Finding::new(
            Severity::Fail,
            key("apipa.title"),
            key("apipa.what").arg("adapter", &a.name),
        )
        .cause(key("apipa.cause"))
        .step(key("step.restart_router"))
        .step(key("step.cable_or_wifi"))
        .tech(Text::new("tech.adapter"), a.description.clone());
    }
    if let Some(a) = up.iter().find(|a| a.addresses.iter().any(is_usable)) {
        return Finding::new(
            Severity::Fail,
            key("no_gateway.title"),
            key("no_gateway.what").arg("adapter", &a.name),
        )
        .cause(key("no_gateway.cause"))
        .step(key("step.restart_router"))
        .step(key("step.ip_settings"))
        .tech(Text::new("tech.adapter"), a.description.clone());
    }
    Finding::new(Severity::Fail, key("no_link.title"), key("no_link.what"))
        .cause(key("no_link.cause"))
        .step(key("step.cable_or_wifi"))
        .step(key("step.airplane_mode"))
        .step(key("step.restart_router"))
}

/// Proxy configured for the user (ProxyEnable + ProxyServer, or a PAC
/// script) or for WinHTTP. Unreadable settings count as "no proxy".
async fn proxy_configured(ctx: &Ctx) -> Option<String> {
    let reg = &ctx.probes.registry;
    let value = |hive, path, name| async move { reg.value(hive, path, name).await.ok().flatten() };

    let enabled = value(Hive::CurrentUser, USER_PROXY_KEY, "ProxyEnable")
        .await
        .and_then(|v| v.as_u64())
        == Some(1);
    let server = value(Hive::CurrentUser, USER_PROXY_KEY, "ProxyServer")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .filter(|s| !s.trim().is_empty());
    if let (true, Some(server)) = (enabled, server) {
        return Some(server);
    }
    if let Some(pac) = value(Hive::CurrentUser, USER_PROXY_KEY, "AutoConfigURL")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .filter(|s| !s.trim().is_empty())
    {
        return Some(pac);
    }
    match value(Hive::LocalMachine, WINHTTP_KEY, "WinHttpSettings").await {
        Some(RegValue::Binary(data)) => winhttp_proxy(&data),
        _ => None,
    }
}

/// `WinHttpSettings`: u32 size, u32 counter, u32 flags (2 = proxy), u32
/// length, then the proxy string (ANSI).
fn winhttp_proxy(data: &[u8]) -> Option<String> {
    let u32_at = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
    };
    if u32_at(8)? & 2 == 0 {
        return None;
    }
    let len = usize::try_from(u32_at(12)?).ok()?;
    let proxy = String::from_utf8_lossy(data.get(16..16 + len)?).into_owned();
    (!proxy.is_empty()).then_some(proxy)
}

#[async_trait]
impl Check for NetBasics {
    fn id(&self) -> CheckId {
        CheckId::new("net.basics")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Network
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    #[allow(clippy::too_many_lines)] // one linear story, easier to read whole
    async fn run(&self, ctx: &Ctx) -> CheckResult {
        if ctx.env.offline {
            return CheckResult::skipped(self.id(), self.category(), Text::new("skip.offline"));
        }
        let net = &ctx.probes.net;
        let adapters = match net.adapters().await {
            Ok(a) => a,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let Some(adapter) = primary(&adapters) else {
            return CheckResult::evaluated(
                self.id(),
                self.category(),
                key("summary_offline"),
                vec![no_connection(&adapters)],
            );
        };

        let address = adapter
            .addresses
            .iter()
            .find(|ip| ip.is_ipv4() && is_usable(ip))
            .or_else(|| adapter.addresses.iter().find(|ip| is_usable(ip)))
            .copied();
        let gateway = real_gateways(adapter)[0];
        let mut findings = Vec::new();
        let mut adapter_label = Text::new("detail.adapter").arg("adapter", &adapter.name);
        if let Some(address) = address {
            adapter_label = adapter_label.arg("address", address);
        }
        let mut details = vec![(
            adapter_label,
            address.map(|a| a.to_string()).unwrap_or_default(),
        )];

        // Gateway: two attempts, a single lost packet is not a problem.
        let mut rtt = None;
        for _ in 0..PING_ATTEMPTS {
            if let Ok(Some(t)) = net.ping(gateway, PING_TIMEOUT).await {
                rtt = Some(t);
                break;
            }
        }
        match rtt {
            Some(t) => details.push((
                Text::new("detail.gateway")
                    .arg("gateway", gateway)
                    .arg("ms", t.as_millis()),
                gateway.to_string(),
            )),
            None => findings.push(
                Finding::new(
                    Severity::Warning,
                    key("gateway_silent.title"),
                    key("gateway_silent.what").arg("gateway", gateway),
                )
                .cause(key("gateway_silent.cause"))
                .step(key("step.restart_router"))
                .tech(Text::new("tech.gateway"), gateway.to_string()),
            ),
        }

        // DNS through the system path, as every program resolves names.
        let dns = tokio::time::timeout(
            DNS_TIMEOUT,
            net.dns_query(NCSI_DNS_NAME, DnsRecordType::A, None),
        )
        .await;
        let servers = adapter
            .dns_servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let dns_ok = match &dns {
            Ok(Ok(answers)) if !answers.is_empty() => {
                details.push((
                    Text::new("detail.dns").arg("servers", &servers),
                    servers.clone(),
                ));
                if !answers.iter().any(|a| a == NCSI_DNS_ANSWER) {
                    // Resolves, but not to Microsoft's address: a filtering
                    // DNS or a portal answering every name.
                    findings.push(
                        Finding::new(
                            Severity::Warning,
                            key("dns_rewritten.title"),
                            key("dns_rewritten.what").arg("answer", answers.join(", ")),
                        )
                        .cause(key("dns_rewritten.cause"))
                        .tech(Text::new("tech.expected"), NCSI_DNS_ANSWER.to_owned()),
                    );
                }
                true
            }
            other => {
                let error = match other {
                    Ok(Ok(_)) => "no answer (NXDOMAIN)".to_owned(),
                    Ok(Err(err)) => err.to_string(),
                    Err(_) => format!("no answer within {} s", DNS_TIMEOUT.as_secs()),
                };
                findings.push(
                    Finding::new(
                        Severity::Fail,
                        key("dns_failed.title"),
                        key("dns_failed.what").arg("servers", &servers),
                    )
                    .cause(key("dns_failed.cause"))
                    .step(key("step.restart_router"))
                    .step(key("step.dns_settings"))
                    .tech(Text::new("tech.dns_servers"), servers.clone())
                    .tech(Text::new("tech.error"), error)
                    .fix(FixId::new("net.flush_dns")),
                );
                false
            }
        };

        if dns_ok {
            match net.http_get(NCSI_URL, HTTP_TIMEOUT).await {
                Ok(r) if r.status == 200 && r.body.trim_start().starts_with(NCSI_BODY) => {
                    details.push((key("detail.internet_ok"), String::new()));
                }
                Ok(r) => {
                    let mut f =
                        Finding::new(Severity::Warning, key("portal.title"), key("portal.what"))
                            .cause(key("portal.cause"))
                            .step(key("step.open_browser"))
                            .tech(Text::new("tech.http_status"), r.status.to_string());
                    if let Some(location) = r.location {
                        f = f.tech(Text::new("tech.redirect"), location);
                    }
                    findings.push(f);
                }
                Err(err) => {
                    let f = match proxy_configured(ctx).await {
                        Some(proxy) => Finding::new(
                            Severity::Warning,
                            key("proxy_only.title"),
                            key("proxy_only.what").arg("proxy", &proxy),
                        )
                        .cause(key("proxy_only.cause"))
                        .tech(Text::new("tech.proxy"), proxy),
                        None => Finding::new(
                            Severity::Fail,
                            key("no_internet.title"),
                            key("no_internet.what"),
                        )
                        .cause(key("no_internet.cause"))
                        .step(key("step.restart_router"))
                        .step(key("step.provider")),
                    };
                    findings.push(f.tech(Text::new("tech.error"), err.to_string()));
                }
            }
        }

        let summary = key("summary").arg("adapter", &adapter.name).arg(
            "address",
            address.map(|a| a.to_string()).unwrap_or_default(),
        );
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (label, value) in details {
            result = result.detail(label, value);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::run_on;

    fn keys(r: &CheckResult) -> Vec<String> {
        r.findings().iter().map(|f| f.title.key.clone()).collect()
    }

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!("../../../../fixtures/net/", $name, ".json"))
        };
    }

    #[tokio::test]
    async fn everything_works() {
        let r = run_on(&NetBasics, fixture!("healthy")).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().get("adapter"), Some("Ethernet"));
        assert_eq!(r.summary().get("address"), Some("192.0.2.10"));
        assert_eq!(r.details()[0].label.get("address"), Some("192.0.2.10"));
        let labels: Vec<&str> = r.details().iter().map(|d| d.label.key.as_str()).collect();
        assert_eq!(
            labels,
            [
                "detail.adapter",
                "detail.gateway",
                "detail.dns",
                "net.basics.detail.internet_ok"
            ]
        );
    }

    #[tokio::test]
    async fn physical_adapter_wins_over_vpn_with_on_link_route() {
        // VPN listed first with gateway 0.0.0.0, then Wi-Fi.
        let r = run_on(&NetBasics, fixture!("vpn_and_wifi")).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().get("adapter"), Some("Wi-Fi"));
        assert_eq!(r.details()[1].value, "192.0.2.1");
    }

    #[tokio::test]
    async fn no_dhcp_address() {
        let r = run_on(&NetBasics, fixture!("apipa")).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(keys(&r), ["net.basics.apipa.title"]);
        assert_eq!(r.findings()[0].what.get("adapter"), Some("Wi-Fi"));
    }

    #[tokio::test]
    async fn no_adapter_up() {
        let r = run_on(&NetBasics, fixture!("no_link")).await;
        assert_eq!(keys(&r), ["net.basics.no_link.title"]);
    }

    #[tokio::test]
    async fn silent_gateway_is_only_a_warning() {
        let r = run_on(&NetBasics, fixture!("gateway_silent")).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(keys(&r), ["net.basics.gateway_silent.title"]);
    }

    #[tokio::test]
    async fn dns_failure_stops_before_http() {
        let r = run_on(&NetBasics, fixture!("dns_failed")).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(keys(&r), ["net.basics.dns_failed.title"]);
        assert_eq!(r.findings()[0].fixes, [FixId::new("net.flush_dns")]);
        // The fixture has no HTTP entry: a request would fail the mock.
    }

    #[tokio::test]
    async fn captive_portal() {
        let r = run_on(&NetBasics, fixture!("portal")).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(keys(&r), ["net.basics.portal.title"]);
        let tech: Vec<&str> = r.findings()[0]
            .tech
            .iter()
            .map(|t| t.value.as_str())
            .collect();
        assert_eq!(tech, ["302", "http://login.example.net/portal"]);
    }

    #[tokio::test]
    async fn no_internet_without_proxy_fails() {
        let r = run_on(&NetBasics, fixture!("no_internet")).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(keys(&r), ["net.basics.no_internet.title"]);
    }

    #[tokio::test]
    async fn no_direct_internet_with_proxy_is_a_warning() {
        let r = run_on(&NetBasics, fixture!("proxy_only")).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(keys(&r), ["net.basics.proxy_only.title"]);
        assert_eq!(
            r.findings()[0].what.get("proxy"),
            Some("proxy.example.net:8080")
        );
    }

    #[test]
    fn on_link_vpn_route_is_not_a_gateway() {
        let vpn = Adapter {
            name: "VPN".into(),
            description: "Example VPN Tunnel".into(),
            kind: AdapterKind::Other,
            up: true,
            addresses: vec!["198.51.100.2".parse().unwrap()],
            gateways: vec!["0.0.0.0".parse().unwrap()],
            dns_servers: vec![],
            dns_suffix: String::new(),
        };
        assert!(primary(std::slice::from_ref(&vpn)).is_none());
        // A tunnel with a real gateway is used when nothing else is.
        let routed = Adapter {
            gateways: vec!["198.51.100.1".parse().unwrap()],
            ..vpn
        };
        assert_eq!(
            primary(std::slice::from_ref(&routed)).map(|a| a.name.as_str()),
            Some("VPN")
        );
    }

    #[test]
    fn winhttp_settings() {
        // Direct access: flags = 1.
        let direct = [0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(winhttp_proxy(&direct), None);
        let mut proxy = vec![0x28, 0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0, 13, 0, 0, 0];
        proxy.extend_from_slice(b"10.0.0.1:3128");
        proxy.extend_from_slice(&[0; 8]);
        assert_eq!(winhttp_proxy(&proxy).as_deref(), Some("10.0.0.1:3128"));
        assert_eq!(winhttp_proxy(&[1, 2, 3]), None);
    }

    #[tokio::test]
    async fn skipped_in_offline_mode_without_any_request() {
        let machine = pcdiag_core::mock::MockMachine::empty();
        let env = Environment {
            offline: true,
            ..Environment::default()
        };
        let r = NetBasics.run(&Ctx::new(env, machine.probes())).await;
        assert_eq!(r.status(), Status::Skipped);
        assert!(machine.calls().is_empty());
    }
}
