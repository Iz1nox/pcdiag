//! `security.defender`: antivirus on, real-time protection on, current
//! definitions (PLAN.md section 4).
//!
//! Sources: `MSFT_MpComputerStatus` (Microsoft Defender) and Security
//! Center's `AntiVirusProduct`, which also lists other vendors. When
//! another antivirus is active, Defender steps back (passive or off) by
//! design: then that product is checked through Security Center instead.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{SecurityProduct, security_products};

const NAMESPACE: &str = r"root\Microsoft\Windows\Defender";
const QUERY: &str = "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge, AMRunningMode FROM MSFT_MpComputerStatus";

/// Definitions are updated several times a day; a week means updates
/// stopped, a month that the protection is badly out of date.
const SIGNATURES_WARN_DAYS: u64 = 7;
const SIGNATURES_FAIL_DAYS: u64 = 30;

pub struct SecurityDefender;

fn key(suffix: &str) -> Text {
    Text::new(format!("security.defender.{suffix}"))
}

fn finding(severity: Severity, name: &str, cause: &str) -> Finding {
    Finding::new(
        severity,
        key(&format!("{name}.title")),
        key(&format!("{name}.what")),
    )
    .cause(key(cause))
    .step(key("step.security_app"))
    .step(key("step.ask_admin"))
}

#[async_trait]
impl Check for SecurityDefender {
    fn id(&self) -> CheckId {
        CheckId::new("security.defender")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Security
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let products = security_products(ctx, "AntiVirusProduct").await;
        let others: Vec<&SecurityProduct> = products
            .iter()
            .filter(|p| p.enabled && !p.is_windows_defender())
            .collect();
        let defender = ctx
            .probes
            .wmi
            .query(NAMESPACE, QUERY)
            .await
            .ok()
            .and_then(|r| r.into_iter().next());

        let mut findings = Vec::new();
        let mut details = Vec::new();
        let summary;
        if let Some(other) = others.first() {
            summary = key("summary_other").arg("product", &other.name);
            for p in &others {
                details.push((
                    key("detail.product").arg("product", &p.name),
                    p.name.clone(),
                ));
                if !p.up_to_date {
                    findings.push(
                        finding(Severity::Warning, "other_outdated", "other_outdated.cause")
                            .tech(key("tech.product"), p.name.clone()),
                    );
                }
            }
        } else if let Some(status) = defender {
            let flag = |name: &str| status.get(name).and_then(|v| v.as_bool()).unwrap_or(false);
            let mode = status
                .get("AMRunningMode")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let age = status.get("AntivirusSignatureAge").and_then(|v| v.as_u64());
            if !flag("AMServiceEnabled") || !flag("AntivirusEnabled") {
                findings.push(
                    finding(Severity::Fail, "off", "off.cause")
                        .tech(key("tech.mode"), mode.clone()),
                );
            } else if !flag("RealTimeProtectionEnabled") {
                findings.push(finding(
                    Severity::Fail,
                    "realtime_off",
                    "realtime_off.cause",
                ));
            }
            // 4294967295 (u32::MAX) means "never updated".
            match age {
                Some(days) if days >= SIGNATURES_WARN_DAYS => {
                    let severity = if days >= SIGNATURES_FAIL_DAYS {
                        Severity::Fail
                    } else {
                        Severity::Warning
                    };
                    let what = if days >= u64::from(u32::MAX) {
                        key("outdated.what_never")
                    } else {
                        key("outdated.what").arg("days", days)
                    };
                    findings.push(
                        Finding::new(severity, key("outdated.title"), what)
                            .cause(key("outdated.cause"))
                            .step(key("step.update"))
                            .step(key("step.windows_update"))
                            .tech(key("tech.age"), days.to_string()),
                    );
                }
                Some(days) => details.push((key("detail.age").arg("days", days), days.to_string())),
                None => {}
            }
            details.insert(0, (key("detail.mode").arg("mode", &mode), mode.clone()));
            summary = if findings.is_empty() {
                key("summary_on")
            } else {
                key("summary_problem")
            };
        } else {
            summary = key("summary_none");
            findings.push(finding(Severity::Fail, "none", "none.cause"));
        }

        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (label, value) in details {
            result = result.detail(label, value);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_on;

    fn machine(defender: Option<&str>, products: &str) -> String {
        let defender = match defender {
            Some(row) => format!(r#""rows": [{row}]"#),
            None => {
                r#""error": {"kind": "unavailable", "message": "invalid namespace"}"#.to_owned()
            }
        };
        format!(
            r#"{{"wmi": [
                {{"namespace": "root\\Microsoft\\Windows\\Defender", "query": "{QUERY}", {defender}}},
                {{"namespace": "root\\SecurityCenter2",
                  "query": "SELECT displayName, productState FROM AntiVirusProduct", "rows": {products}}}]}}"#
        )
    }

    const DEFENDER_ONLY: &str = r#"[{"displayName": "Windows Defender", "productState": 397568}]"#;

    fn status(realtime: bool, age: u64) -> String {
        format!(
            r#"{{"AMServiceEnabled": true, "AntivirusEnabled": true, "RealTimeProtectionEnabled": {realtime},
                "AntivirusSignatureAge": {age}, "AMRunningMode": "Normal"}}"#
        )
    }

    fn keys(r: &CheckResult) -> Vec<&str> {
        r.findings().iter().map(|f| f.title.key.as_str()).collect()
    }

    #[tokio::test]
    async fn defender_on_and_current() {
        let r = run_on(
            &SecurityDefender,
            include_str!("../../../../fixtures/security/defender_on.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().key, "security.defender.summary_on");
        assert_eq!(r.details()[0].value, "Normal");
    }

    #[tokio::test]
    async fn real_time_protection_off() {
        let r = run_on(
            &SecurityDefender,
            &machine(Some(&status(false, 0)), DEFENDER_ONLY),
        )
        .await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(keys(&r), ["security.defender.realtime_off.title"]);
    }

    #[tokio::test]
    async fn old_definitions() {
        let r = run_on(
            &SecurityDefender,
            &machine(Some(&status(true, 6)), DEFENDER_ONLY),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        let r = run_on(
            &SecurityDefender,
            &machine(Some(&status(true, 7)), DEFENDER_ONLY),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        let r = run_on(
            &SecurityDefender,
            &machine(Some(&status(true, 4_294_967_295)), DEFENDER_ONLY),
        )
        .await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(
            r.findings()[0].what.key,
            "security.defender.outdated.what_never"
        );
    }

    #[tokio::test]
    async fn another_antivirus_takes_over() {
        let passive = r#"{"AMServiceEnabled": true, "AntivirusEnabled": false, "RealTimeProtectionEnabled": false,
                          "AntivirusSignatureAge": 90, "AMRunningMode": "Passive Mode"}"#;
        let products = r#"[{"displayName": "Windows Defender", "productState": 393472},
                           {"displayName": "Example Antivirus", "productState": 266240}]"#;
        let r = run_on(&SecurityDefender, &machine(Some(passive), products)).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().get("product"), Some("Example Antivirus"));
        // The other product out of date (0x41010).
        let products = r#"[{"displayName": "Example Antivirus", "productState": 266256}]"#;
        let r = run_on(&SecurityDefender, &machine(None, products)).await;
        assert_eq!(keys(&r), ["security.defender.other_outdated.title"]);
    }

    #[tokio::test]
    async fn no_antivirus_at_all() {
        let r = run_on(&SecurityDefender, &machine(None, "[]")).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(keys(&r), ["security.defender.none.title"]);
    }
}
