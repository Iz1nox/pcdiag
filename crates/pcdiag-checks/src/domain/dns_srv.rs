//! `domain.dns_srv`: can DNS find the domain controllers (PLAN.md section
//! 5.1). Logon, group policy and the DC locator all start with the SRV
//! records `_ldap._tcp.dc._msdcs.<domain>`.
//!
//! 1. The system resolver path (`DnsQuery_W`: NRPT, suffixes, cache), as
//!    logon uses it. No records is a failure.
//! 2. At the same time, every DNS server of every connected adapter on
//!    its own: a server that answers "no such name" does not know the
//!    domain's zone (a home router, a public resolver, an IPv6 server
//!    from the provider). Windows sends a query to one server and takes its "no
//!    such name" as final, so such a server breaks domain lookups now
//!    and then: failure. A server that does not answer is a warning.
//!    Recognized by behavior, not by a list of public resolvers.
//!
//! NRPT rules (VPN clients, DirectAccess) apply to queries sent to one
//! server too: a rule covering the queried name sends them to the rule's
//! servers whatever server was asked. Then step 2 would test the rule's
//! servers under other names, so it is skipped and the rule is named.
//! The rules are read from the registry, local ones and group policy
//! ones, as `Get-DnsClientNrptPolicy` lists them.

use std::net::IpAddr;

use async_trait::async_trait;
use pcdiag_core::probe::{DnsRecordType, Hive, RegValue};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};
use tokio::task::JoinSet;

use super::joined_domain;
use crate::common::probe_failed;

const NRPT_KEYS: [&str; 2] = [
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
];

pub struct DnsSrv;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.dns_srv.{suffix}"))
}

/// An NRPT rule that redirects queries: its namespace and DNS servers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NrptRule {
    namespace: String,
    servers: String,
    /// `DisplayName`, set by the program that added the rule.
    label: Option<String>,
}

impl NrptRule {
    fn describe(&self, text: Text) -> Text {
        let text = text
            .arg("namespace", &self.namespace)
            .arg("servers", &self.servers);
        match &self.label {
            Some(label) => text.arg("label", label),
            None => text,
        }
    }

    /// `.` covers every name, `.firma.local` the names under it, anything
    /// else that exact name.
    fn covers(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let ns = self.namespace.to_ascii_lowercase();
        if ns == "." {
            true
        } else if let Some(suffix) = ns.strip_prefix('.') {
            name == suffix || name.ends_with(&format!(".{suffix}"))
        } else {
            name == ns.trim_end_matches('.')
        }
    }
}

/// Rules that name DNS servers; rules that only set DNSSEC or proxy
/// options do not redirect anything.
async fn nrpt_rules(ctx: &Ctx) -> Vec<NrptRule> {
    let registry = &ctx.probes.registry;
    let mut rules = Vec::new();
    for base in NRPT_KEYS {
        let Ok(names) = registry.subkeys(Hive::LocalMachine, base).await else {
            continue;
        };
        for rule in names {
            let path = format!(r"{base}\{rule}");
            let Ok(Some(values)) = registry.values(Hive::LocalMachine, &path).await else {
                continue;
            };
            let get = |wanted: &str| {
                values
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(wanted))
                    .map(|(_, v)| v)
            };
            let servers = match get("GenericDNSServers") {
                Some(RegValue::Sz(s) | RegValue::ExpandSz(s)) => s.trim().to_owned(),
                Some(RegValue::MultiSz(list)) => list.join(";"),
                _ => String::new(),
            };
            if servers.is_empty() {
                continue;
            }
            let namespaces = match get("Name") {
                Some(RegValue::MultiSz(list)) => list.clone(),
                Some(RegValue::Sz(s)) => vec![s.clone()],
                _ => Vec::new(),
            };
            let label = match get("DisplayName") {
                Some(RegValue::Sz(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                _ => None,
            };
            rules.extend(namespaces.into_iter().map(|namespace| NrptRule {
                namespace,
                servers: servers.clone(),
                label: label.clone(),
            }));
        }
    }
    rules
}

/// What one DNS server said about the domain's SRV records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerAnswer {
    Knows,
    Unknown,
    Silent,
    Offline,
}

impl ServerAnswer {
    fn key(self) -> &'static str {
        match self {
            Self::Knows => "domain.dns_srv.state.knows",
            Self::Unknown => "domain.dns_srv.state.unknown",
            Self::Silent => "domain.dns_srv.state.silent",
            Self::Offline => "domain.dns_srv.state.offline",
        }
    }
}

#[async_trait]
impl Check for DnsSrv {
    fn id(&self) -> CheckId {
        CheckId::new("domain.dns_srv")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Domain
    }

    fn modes(&self) -> &'static [Mode] {
        DESK_ONLY
    }

    fn requires_domain(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let domain = match joined_domain(ctx, self.id(), self.category()).await {
            Ok(domain) => domain,
            Err(result) => return *result,
        };
        let name = format!("_ldap._tcp.dc._msdcs.{domain}");
        let rule = nrpt_rules(ctx).await.into_iter().find(|r| r.covers(&name));
        let net = &ctx.probes.net;

        // Every DNS server of every connected adapter, once each.
        let mut servers: Vec<(IpAddr, String)> = Vec::new();
        if rule.is_none() {
            let adapters = match net.adapters().await {
                Ok(adapters) => adapters,
                Err(err) => return probe_failed(self.id(), self.category(), &err),
            };
            for adapter in adapters.iter().filter(|a| a.up) {
                for server in &adapter.dns_servers {
                    if !servers.iter().any(|(s, _)| s == server) {
                        servers.push((*server, adapter.name.clone()));
                    }
                }
            }
        }
        // Sent before the system query and answered while it runs: with a
        // silent server both wait out their timeout, one after the other
        // they took 16 s against the check's 10 s (lab, DC01 off).
        let mut asks = JoinSet::new();
        for (index, (server, _)) in servers.iter().enumerate() {
            let net = net.clone();
            let (server, name) = (*server, name.clone());
            asks.spawn(async move {
                let answer = match net.dns_query(&name, DnsRecordType::Srv, Some(server)).await {
                    Ok(found) if found.is_empty() => ServerAnswer::Unknown,
                    Ok(_) => ServerAnswer::Knows,
                    Err(ProbeError::BlockedOffline) => ServerAnswer::Offline,
                    Err(_) => ServerAnswer::Silent,
                };
                (index, answer)
            });
        }
        let mut findings = Vec::new();
        let (records, system_error) = match net.dns_query(&name, DnsRecordType::Srv, None).await {
            Ok(records) => (records, None),
            Err(err @ (ProbeError::AccessDenied | ProbeError::BlockedOffline)) => {
                return probe_failed(self.id(), self.category(), &err);
            }
            Err(err) => (Vec::new(), Some(err)),
        };
        if records.is_empty() {
            let mut finding = Finding::new(
                Severity::Fail,
                key("none.title"),
                key("none.what").arg("domain", &domain),
            );
            finding = match &rule {
                Some(r) => finding.cause(r.describe(key("none.cause_nrpt"))),
                None => finding.cause(key("none.cause")),
            };
            finding = finding
                .step(Text::new("domain.step.network"))
                .step(Text::new("domain.step.vpn"))
                .step(Text::new("domain.step.dns"))
                .tech(key("tech.name"), name.clone());
            if let Some(err) = &system_error {
                finding = finding.tech(Text::new("tech.error"), err.to_string());
            }
            findings.push(finding);
        }

        let mut answers = vec![ServerAnswer::Silent; servers.len()];
        while let Some(joined) = asks.join_next().await {
            if let Ok((index, answer)) = joined {
                answers[index] = answer;
            }
        }
        let listed = |wanted: ServerAnswer| -> Vec<String> {
            servers
                .iter()
                .zip(&answers)
                .filter(|(_, a)| **a == wanted)
                .map(|((server, adapter), _)| format!("{server} ({adapter})"))
                .collect()
        };
        let unknown = listed(ServerAnswer::Unknown);
        if !unknown.is_empty() {
            findings.push(
                Finding::new(
                    Severity::Fail,
                    key("unknown.title"),
                    key("unknown.what")
                        .arg("servers", unknown.join(", "))
                        .arg("domain", &domain),
                )
                .cause(key("unknown.cause"))
                .step(key("step.adapter_dns"))
                .step(Text::new("domain.step.vpn")),
            );
        }
        let silent = listed(ServerAnswer::Silent);
        if !silent.is_empty() {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("silent.title"),
                    key("silent.what").arg("servers", silent.join(", ")),
                )
                .cause(key("silent.cause"))
                .step(key("step.adapter_dns")),
            );
        }

        let summary = if records.is_empty() {
            key("summary_none").arg("domain", &domain)
        } else if !unknown.is_empty() {
            key("summary_unknown").arg("count", unknown.len())
        } else if !servers.is_empty() && silent.len() == servers.len() {
            // No configured server answered, so the system path's records
            // came from Windows' DNS cache: true now, gone when it expires.
            key("summary_cached").arg("count", records.len())
        } else {
            key("summary").arg("count", records.len())
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for record in &records {
            let mut parts = record.split_whitespace();
            let (Some(priority), Some(weight), Some(port), Some(target)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            result = result.detail(
                key("detail.record")
                    .arg("target", target.trim_end_matches('.'))
                    .arg("port", port)
                    .arg("priority", priority)
                    .arg("weight", weight),
                record.clone(),
            );
        }
        if let Some(r) = &rule {
            result = result.detail(r.describe(key("detail.nrpt")), r.namespace.clone());
        }
        for ((server, adapter), answer) in servers.iter().zip(&answers) {
            result = result.detail(
                key("detail.server")
                    .arg("server", server.to_string())
                    .arg("adapter", adapter)
                    .arg("state", answer.key()),
                answer
                    .key()
                    .rsplit('.')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::mock::MockMachine;
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::run_with;

    const NAME: &str = "_ldap._tcp.dc._msdcs.firma.local";

    fn in_domain() -> Environment {
        Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        }
    }

    /// The lab fixture with these SRV answers: `system` for the resolver
    /// path, then `(server, answers)` per DNS server of the adapter
    /// (`None` = the server does not answer); `nrpt` adds a local rule.
    fn machine(
        system: &[&str],
        servers: &[(&str, Option<&[&str]>)],
        nrpt: Option<(&str, &str)>,
    ) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        let mut dns = vec![serde_json::json!({"name": NAME, "type": "Srv", "answers": system})];
        for (server, answers) in servers {
            dns.push(match answers {
                Some(a) => serde_json::json!({"name": NAME, "type": "Srv", "server": server, "answers": a}),
                None => serde_json::json!({"name": NAME, "type": "Srv", "server": server, "error": {"kind": "timeout"}}),
            });
        }
        json["net"]["dns"] = dns.into();
        json["net"]["adapters"] = serde_json::json!([
            {"name": "Ethernet", "description": "Intel Ethernet", "kind": "ethernet", "up": true,
             "dns_servers": servers.iter().map(|(s, _)| *s).collect::<Vec<_>>()},
            {"name": "Wi-Fi", "description": "Intel Wi-Fi", "kind": "wifi", "up": false,
             "dns_servers": ["192.0.2.99"]}
        ]);
        if let Some((namespace, servers)) = nrpt {
            json["registry"] = serde_json::json!([
                {"hive": "HKLM", "path": NRPT_KEYS[0], "subkeys": ["{RULE}"]},
                {"hive": "HKLM", "path": format!(r"{}\{{RULE}}", NRPT_KEYS[0]),
                 "values": {"Name": {"multi_sz": [namespace]},
                            "GenericDNSServers": {"sz": servers},
                            "DisplayName": {"sz": "Example VPN"},
                            "ConfigOptions": {"dword": 8}}}
            ]);
        }
        json.to_string()
    }

    const RECORD: &str = "0 100 389 dc01.firma.local";

    fn titles(r: &CheckResult) -> Vec<(&str, Severity)> {
        r.findings()
            .iter()
            .map(|f| (f.title.key.as_str(), f.severity))
            .collect()
    }

    #[test]
    fn nrpt_namespaces() {
        let rule = |ns: &str| NrptRule {
            namespace: ns.into(),
            servers: "192.0.2.53".into(),
            label: None,
        };
        assert!(rule(".").covers(NAME));
        assert!(rule(".firma.local").covers(NAME));
        assert!(rule(".FIRMA.local").covers("firma.local."));
        assert!(!rule(".firma.local").covers("evilfirma.local"));
        assert!(rule("_ldap._tcp.dc._msdcs.firma.local").covers(NAME));
        assert!(!rule("firma.local").covers(NAME));
    }

    #[tokio::test]
    async fn every_server_knows_the_domain() {
        let fixture = machine(
            &[RECORD],
            &[
                ("192.0.2.10", Some(&[RECORD])),
                ("192.0.2.11", Some(&[RECORD])),
            ],
            None,
        );
        let r = run_with(&DnsSrv, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        // The adapter that is down is not asked.
        assert_eq!(values, [RECORD, "knows", "knows"]);
        assert_eq!(r.details()[0].label.get("target"), Some("dc01.firma.local"));
    }

    #[tokio::test]
    async fn a_server_without_the_zone_fails_even_when_logon_works() {
        let fixture = machine(
            &[RECORD],
            &[
                ("192.0.2.10", Some(&[RECORD])),
                ("fd00::1", Some(&[])),
                ("192.0.2.12", None),
            ],
            None,
        );
        let r = run_with(&DnsSrv, &fixture, in_domain()).await;
        assert_eq!(
            titles(&r),
            [
                ("domain.dns_srv.unknown.title", Severity::Fail),
                ("domain.dns_srv.silent.title", Severity::Warning)
            ]
        );
        assert_eq!(
            r.findings()[0].what.get("servers"),
            Some("fd00::1 (Ethernet)")
        );
        assert_eq!(r.summary().key, "domain.dns_srv.summary_unknown");
    }

    /// The lab with DC01, the only DNS server, off: the system path still
    /// had the record (Windows' cache) and the summary said DNS knows the
    /// controllers.
    #[tokio::test]
    async fn every_server_silent_says_the_records_are_cached() {
        let fixture = machine(&[RECORD], &[("192.0.2.10", None)], None);
        let r = run_with(&DnsSrv, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.summary().key, "domain.dns_srv.summary_cached");
        assert_eq!(r.summary().get("count"), Some("1"));
    }

    /// The lab with DC01, the only DNS server, off and Windows' cache
    /// expired: the system path waited out the probe's 8 s, then the
    /// server was asked on its own for 8 s more, and the check ran past
    /// its 10 s limit. Both questions now go out at once.
    #[tokio::test(start_paused = true)]
    async fn silent_dns_server_is_asked_in_parallel() {
        let mut json: serde_json::Value =
            serde_json::from_str(&machine(&[], &[("192.0.2.10", None)], None)).unwrap();
        for entry in json["net"]["dns"].as_array_mut().unwrap() {
            if entry["name"] == NAME {
                entry["delay_ms"] = 8000.into();
                entry["error"] = serde_json::json!({"kind": "timeout"});
                entry.as_object_mut().unwrap().remove("answers");
            }
        }
        let start = tokio::time::Instant::now();
        let r = run_with(&DnsSrv, &json.to_string(), in_domain()).await;
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(9), "{took:?}");
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.summary().key, "domain.dns_srv.summary_none");
    }

    #[tokio::test]
    async fn no_records_on_the_system_path_fails() {
        let fixture = machine(&[], &[("192.0.2.99", Some(&[]))], None);
        let r = run_with(&DnsSrv, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.summary().key, "domain.dns_srv.summary_none");
        assert_eq!(
            r.findings()[0].cause.as_ref().unwrap().key,
            "domain.dns_srv.none.cause"
        );
    }

    #[tokio::test]
    async fn an_nrpt_rule_replaces_the_per_server_queries() {
        let fixture = machine(
            &[],
            &[("192.0.2.10", Some(&[RECORD]))],
            Some((".", "10.2.0.1")),
        );
        let mock = MockMachine::from_json(&fixture).unwrap();
        let r = DnsSrv.run(&Ctx::new(in_domain(), mock.probes())).await;
        // The system path failed and the rule is named as the cause.
        assert_eq!(titles(&r), [("domain.dns_srv.none.title", Severity::Fail)]);
        let cause = r.findings()[0].cause.as_ref().unwrap();
        assert_eq!(cause.key, "domain.dns_srv.none.cause_nrpt");
        assert_eq!(cause.get("servers"), Some("10.2.0.1"));
        assert_eq!(cause.get("label"), Some("Example VPN"));
        assert_eq!(r.details()[0].value, ".");
        // No server was asked on its own.
        let asked: Vec<String> = mock
            .calls()
            .into_iter()
            .filter(|c| c.contains("192.0.2.10"))
            .collect();
        assert!(asked.is_empty(), "{asked:?}");
    }

    #[tokio::test]
    async fn offline_does_not_ask_servers_outside() {
        let fixture = machine(
            &[RECORD],
            &[("192.168.1.10", Some(&[RECORD])), ("8.8.8.8", Some(&[]))],
            None,
        );
        let env = Environment {
            offline: true,
            ..in_domain()
        };
        let r = run_with(&DnsSrv, &fixture, env).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(values, [RECORD, "knows", "offline"]);
    }
}
