//! `time.sync`: is the clock right, compared with the time server
//! Windows is set to use (PLAN.md section 4).
//!
//! `w32tm /query /status` only answers while the Windows Time service
//! runs, and on home computers it is usually stopped between its weekly
//! syncs. So the check reads the service configuration from the registry
//! (`W32Time\Parameters`: `Type`, `NtpServer`) and asks that server itself
//! with one SNTP query (UDP 123):
//! - `NTP`: the first `NtpServer` entry (`time.windows.com,0x9` → the
//!   name before the comma);
//! - `NT5DS` / `AllSync` in a domain: the domain name, which resolves to
//!   its domain controllers;
//! - `NoSync`: synchronization is off (warning, nothing is asked).
//!
//! An offset of 1 minute is a warning; 5 minutes is a failure, the
//! Kerberos limit beyond which domain logons fail. Offline mode skips a
//! server outside the local network and the domain.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::probe::{DnsRecordType, Hive};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, FixId, HOME_AND_DESK, Mode, ProbeError,
    Severity, Text,
};

use crate::common::probe_failed;

const PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters";
const SERVICE_QUERY: &str = "SELECT State, StartMode FROM Win32_Service WHERE Name = 'W32Time'";

const WARN_MS: u64 = 60_000;
const FAIL_MS: u64 = 300_000;
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
/// Addresses of one name to try.
const MAX_ADDRESSES: usize = 2;

pub struct TimeSync;

fn key(suffix: &str) -> Text {
    Text::new(format!("time.sync.{suffix}"))
}

/// `time.windows.com,0x9 pool.ntp.org,0x1` → `time.windows.com`.
fn first_server(list: &str) -> Option<String> {
    let first = list.split_whitespace().next()?;
    let name = first.split(',').next()?.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// `+38.1 s` / `-0.4 s`: server minus local, so negative = clock ahead.
pub(crate) fn seconds_text(ms: i64) -> String {
    let tenths = ms / 100;
    let sign = if ms < 0 { "-" } else { "+" };
    format!(
        "{sign}{}.{}",
        tenths.unsigned_abs() / 10,
        tenths.unsigned_abs() % 10
    )
}

#[async_trait]
impl Check for TimeSync {
    fn id(&self) -> CheckId {
        CheckId::new("time.sync")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Time
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let registry = &ctx.probes.registry;
        let text = |name: &'static str| async move {
            registry
                .value(Hive::LocalMachine, PARAMETERS, name)
                .await
                .map(|v| {
                    v.and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default()
                })
        };
        let (kind, servers) = match (text("Type").await, text("NtpServer").await) {
            (Ok(kind), Ok(servers)) => (kind, servers),
            (Err(err), _) | (_, Err(err)) => return probe_failed(self.id(), self.category(), &err),
        };
        let service = ctx
            .probes
            .wmi
            .query(r"root\cimv2", SERVICE_QUERY)
            .await
            .ok()
            .and_then(|rows| rows.into_iter().next());
        let start_mode = service
            .as_ref()
            .and_then(|r| r.get("StartMode")?.as_str().map(str::to_owned))
            .unwrap_or_default();
        let service_detail = |result: CheckResult| match &service {
            Some(row) => {
                let state = row
                    .get("State")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                result.detail(
                    key("detail.service")
                        .arg(
                            "state",
                            format!("service.state.{}", state.to_ascii_lowercase()),
                        )
                        .arg(
                            "start_mode",
                            format!("service.start.{}", start_mode.to_ascii_lowercase()),
                        ),
                    state.to_owned(),
                )
            }
            None => result,
        };

        let mut findings = Vec::new();
        if start_mode.eq_ignore_ascii_case("Disabled") {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("service_off.title"),
                    key("service_off.what"),
                )
                .cause(key("service_off.cause"))
                .step(key("step.services")),
            );
        }
        let kind_upper = kind.trim().to_ascii_uppercase();
        if kind_upper == "NOSYNC" {
            findings.push(
                Finding::new(Severity::Warning, key("nosync.title"), key("nosync.what"))
                    .cause(key("nosync.cause"))
                    .step(key("step.settings"))
                    .tech(key("tech.type"), kind.clone()),
            );
            let result =
                CheckResult::evaluated(self.id(), self.category(), key("summary_nosync"), findings);
            return service_detail(result);
        }
        let server = match (&ctx.env.domain, kind_upper.as_str()) {
            (Some(domain), "NT5DS" | "ALLSYNC") => Some(domain.clone()),
            _ => first_server(&servers),
        };
        let Some(server) = server else {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("no_server.title"),
                    key("no_server.what"),
                )
                .cause(key("nosync.cause"))
                .step(key("step.settings"))
                .tech(key("tech.type"), kind.clone()),
            );
            let result = CheckResult::evaluated(
                self.id(),
                self.category(),
                key("summary_no_server"),
                findings,
            );
            return service_detail(result);
        };

        // A DNS error is an answer about the network, not a failed check:
        // with the domain's DNS server down the lookup times out (lab).
        let (addresses, dns_error): (Vec<IpAddr>, Option<String>) = match server.parse::<IpAddr>() {
            Ok(ip) => (vec![ip], None),
            Err(_) => match ctx
                .probes
                .net
                .dns_query(&server, DnsRecordType::A, None)
                .await
            {
                Ok(answers) => (
                    answers
                        .iter()
                        .filter_map(|a| a.parse().ok())
                        .take(MAX_ADDRESSES)
                        .collect(),
                    None,
                ),
                Err(ProbeError::BlockedOffline) => {
                    return CheckResult::skipped(
                        self.id(),
                        self.category(),
                        Text::new("skip.offline"),
                    );
                }
                Err(err @ ProbeError::AccessDenied) => {
                    return probe_failed(self.id(), self.category(), &err);
                }
                Err(err) => (Vec::new(), Some(err.to_string())),
            },
        };
        if addresses.is_empty() {
            let mut finding = Finding::new(
                Severity::Warning,
                key("unresolved.title"),
                key("unresolved.what").arg("server", &server),
            )
            .cause(key("unresolved.cause"))
            .step(key("step.settings"))
            .tech(key("tech.server"), server.clone());
            if let Some(err) = dns_error {
                finding = finding.tech(Text::new("tech.error"), err);
            }
            findings.push(finding);
            let result = CheckResult::evaluated(
                self.id(),
                self.category(),
                key("summary_unresolved").arg("server", &server),
                findings,
            );
            return service_detail(result);
        }
        let mut reply = None;
        for addr in &addresses {
            match ctx.probes.net.sntp(*addr, QUERY_TIMEOUT).await {
                Ok(Some(r)) => {
                    reply = Some((*addr, r));
                    break;
                }
                Ok(None) => {}
                Err(ProbeError::BlockedOffline) => {
                    return CheckResult::skipped(
                        self.id(),
                        self.category(),
                        Text::new("skip.offline"),
                    );
                }
                Err(err) => return probe_failed(self.id(), self.category(), &err),
            }
        }

        let summary = match reply {
            None => {
                findings.push(
                    Finding::new(
                        Severity::Warning,
                        key("no_answer.title"),
                        key("no_answer.what").arg("server", &server),
                    )
                    .cause(key("no_answer.cause"))
                    .step(key("step.firewall"))
                    .step(key("step.settings"))
                    .tech(key("tech.server"), server.clone()),
                );
                key("summary_no_answer").arg("server", &server)
            }
            Some((addr, r)) => {
                let off = r.offset_ms.unsigned_abs();
                if off >= WARN_MS {
                    let severity = if off >= FAIL_MS {
                        Severity::Fail
                    } else {
                        Severity::Warning
                    };
                    let what = if r.offset_ms < 0 {
                        "off.what_ahead"
                    } else {
                        "off.what_behind"
                    };
                    findings.push(
                        Finding::new(
                            severity,
                            key("off.title"),
                            key(what).arg("seconds", off / 1000).arg("server", &server),
                        )
                        .cause(key("off.cause"))
                        .step(key("step.settings"))
                        .step(key("step.battery"))
                        .fix(FixId::new("time.resync"))
                        .tech(key("tech.server"), format!("{server} ({addr})"))
                        .tech(key("tech.offset"), seconds_text(r.offset_ms)),
                    );
                }
                key("summary")
                    .arg("offset", seconds_text(r.offset_ms))
                    .arg("server", &server)
            }
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        result = result.detail(
            key("detail.source")
                .arg("type", kind.trim())
                .arg("server", &server),
            servers.trim().to_owned(),
        );
        if let Some((addr, r)) = reply {
            result = result.detail(
                key("detail.reply")
                    .arg("delay_ms", r.delay_ms)
                    .arg("stratum", r.stratum),
                addr.to_string(),
            );
        }
        service_detail(result)
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::{run_on, run_with};

    fn machine(kind: &str, servers: &str, offset_ms: Option<i64>) -> String {
        let reply = offset_ms.map_or("null".to_owned(), |ms| {
            format!(r#"{{"offset_ms": {ms}, "delay_ms": 12, "stratum": 3}}"#)
        });
        format!(
            r#"{{"registry": [{{"hive": "HKLM", "path": "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
                  "values": {{"Type": {{"sz": "{kind}"}}, "NtpServer": {{"sz": "{servers}"}}}}}}],
                "wmi": [{{"namespace": "root\\cimv2", "query": "{SERVICE_QUERY}",
                          "rows": [{{"State": "Stopped", "StartMode": "Manual"}}]}}],
                "net": {{"dns": [{{"name": "time.example.org", "type": "A", "answers": ["203.0.113.5", "203.0.113.6"]}},
                                {{"name": "firma.local", "type": "A", "answers": ["192.168.1.10"]}}],
                         "sntp": [{{"addr": "203.0.113.5", "reply": null}},
                                  {{"addr": "203.0.113.6", "reply": {reply}}},
                                  {{"addr": "192.168.1.10", "reply": {reply}}}]}}}}"#
        )
    }

    #[test]
    fn server_lists_and_offsets() {
        assert_eq!(
            first_server("time.windows.com,0x9").as_deref(),
            Some("time.windows.com")
        );
        assert_eq!(
            first_server("  a.pool,0x1 b.pool,0x1").as_deref(),
            Some("a.pool")
        );
        assert_eq!(first_server(" "), None);
        assert_eq!(seconds_text(-38_106), "-38.1");
        assert_eq!(seconds_text(420), "+0.4");
        assert_eq!(seconds_text(-50), "-0.0");
    }

    #[tokio::test]
    async fn developer_pc_clock_38_seconds_ahead() {
        let r = run_on(
            &TimeSync,
            include_str!("../../../../fixtures/time/ntp_38s_ahead.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().get("offset"), Some("-38.1"));
        assert_eq!(r.summary().get("server"), Some("time.windows.com"));
    }

    #[tokio::test]
    async fn thresholds_and_second_address() {
        let status = |ms| async move {
            run_on(&TimeSync, &machine("NTP", "time.example.org,0x9", Some(ms)))
                .await
                .status()
        };
        assert_eq!(status(59_999).await, Status::Ok);
        assert_eq!(status(-60_000).await, Status::Warning);
        assert_eq!(status(300_000).await, Status::Fail);
        let r = run_on(
            &TimeSync,
            &machine("NTP", "time.example.org,0x9", Some(-90_000)),
        )
        .await;
        assert_eq!(r.findings()[0].what.key, "time.sync.off.what_ahead");
        assert_eq!(r.details()[1].value, "203.0.113.6");
    }

    /// The lab client with DC01 (its DNS server and time source) off: the
    /// lookup of `firma.local` timed out in DNS and the check reported an
    /// error after 1.4 s. A name that does not resolve is a finding.
    #[tokio::test]
    async fn time_server_name_not_resolving_is_a_warning() {
        let domain = Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        };
        let mut json: serde_json::Value =
            serde_json::from_str(&machine("NT5DS", "", Some(0))).unwrap();
        json["net"]["dns"][1] = serde_json::json!(
            {"name": "firma.local", "type": "A", "error": {"kind": "timeout"}});
        let r = run_with(&TimeSync, &json.to_string(), domain.clone()).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.summary().key, "time.sync.summary_unresolved");
        assert_eq!(r.findings()[0].title.key, "time.sync.unresolved.title");
        assert_eq!(r.findings()[0].tech[1].value, "timed out");
        // No address at all is the same finding.
        json["net"]["dns"][1] =
            serde_json::json!({"name": "firma.local", "type": "A", "answers": []});
        let r = run_with(&TimeSync, &json.to_string(), domain).await;
        assert_eq!(r.summary().key, "time.sync.summary_unresolved");
    }

    #[tokio::test]
    async fn no_answer_nosync_and_domain() {
        let r = run_on(&TimeSync, &machine("NTP", "time.example.org,0x9", None)).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings()[0].title.key, "time.sync.no_answer.title");

        let r = run_on(&TimeSync, &machine("NoSync", "", None)).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.summary().key, "time.sync.summary_nosync");

        let domain = Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        };
        let r = run_with(
            &TimeSync,
            &machine("NT5DS", "time.windows.com,0x9", Some(1_200)),
            domain.clone(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().get("server"), Some("firma.local"));
        // Offline: the domain is still asked, an internet server is not.
        let offline = Environment {
            offline: true,
            ..domain
        };
        let r = run_with(
            &TimeSync,
            &machine("NT5DS", "", Some(1_200)),
            offline.clone(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        let r = run_with(
            &TimeSync,
            &machine("NTP", "time.example.org,0x9", Some(1_200)),
            offline,
        )
        .await;
        assert_eq!(r.status(), Status::Skipped);
    }
}
