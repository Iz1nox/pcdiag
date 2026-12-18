//! `domain.secure_channel`: the secure channel between this computer and
//! its domain, as `nltest /sc_query:<domain>` (and the read-only part of
//! `Test-ComputerSecureChannel`) shows it (PLAN.md section 5.1).
//!
//! The local Netlogon service keeps the channel and reports its last
//! state; the query sets nothing up. Status codes:
//! - 0: working;
//! - no controller reachable (1311, 1355, 1722): warning, a network
//!   problem that `domain.dc_discovery` explains, not a broken trust;
//! - the controller refuses the computer (5, 1786–1789, 1807): failure,
//!   the "trust relationship between this workstation and the primary
//!   domain failed" logon error;
//! - Netlogon not running: failure;
//! - anything else: failure with the code.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};

use super::joined_domain;
use crate::common::probe_failed;

const NETLOGON_QUERY: &str = "SELECT State FROM Win32_Service WHERE Name = 'Netlogon'";

/// ERROR_NO_LOGON_SERVERS, ERROR_NO_SUCH_DOMAIN, RPC_S_SERVER_UNAVAILABLE.
const NO_CONTACT: [u32; 3] = [1311, 1355, 1722];
/// ERROR_ACCESS_DENIED, ERROR_NO_TRUST_LSA_SECRET,
/// ERROR_NO_TRUST_SAM_ACCOUNT, ERROR_TRUSTED_DOMAIN_FAILURE,
/// ERROR_TRUSTED_RELATIONSHIP_FAILURE,
/// ERROR_NOLOGON_WORKSTATION_TRUST_ACCOUNT.
const BROKEN_TRUST: [u32; 6] = [5, 1786, 1787, 1788, 1789, 1807];

pub struct SecureChannelCheck;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.secure_channel.{suffix}"))
}

#[async_trait]
impl Check for SecureChannelCheck {
    fn id(&self) -> CheckId {
        CheckId::new("domain.secure_channel")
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
        let channel = match ctx.probes.domain.secure_channel(&domain).await {
            Ok(channel) => channel,
            Err(ProbeError::AccessDenied) => {
                return CheckResult::skipped(
                    self.id(),
                    self.category(),
                    Text::new("skip.requires_admin"),
                );
            }
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let code = channel.status.to_string();
        let with_dc = |text: Text| match &channel.dc {
            Some(dc) => text.arg("dc", dc),
            None => text,
        };

        if channel.status == 0 {
            let result = CheckResult::evaluated(
                self.id(),
                self.category(),
                with_dc(key("summary").arg("domain", &domain)),
                Vec::new(),
            );
            return match &channel.dc {
                Some(dc) => result.detail(key("detail.dc").arg("dc", dc), dc.clone()),
                None => result,
            };
        }

        let netlogon_stopped = ctx
            .probes
            .wmi
            .query(r"root\cimv2", NETLOGON_QUERY)
            .await
            .ok()
            .and_then(|rows| rows.into_iter().next())
            .and_then(|row| row.get("State")?.as_str().map(str::to_owned))
            .is_some_and(|state| !state.eq_ignore_ascii_case("Running"));

        let (summary, finding) = if netlogon_stopped {
            (
                key("summary_netlogon"),
                Finding::new(Severity::Fail, key("netlogon.title"), key("netlogon.what"))
                    .cause(key("netlogon.cause"))
                    .step(key("step.netlogon")),
            )
        } else if NO_CONTACT.contains(&channel.status) {
            (
                key("summary_no_contact"),
                Finding::new(
                    Severity::Warning,
                    key("no_contact.title"),
                    key("no_contact.what").arg("domain", &domain),
                )
                .cause(key("no_contact.cause"))
                .step(Text::new("domain.step.network"))
                .step(Text::new("domain.step.vpn")),
            )
        } else if BROKEN_TRUST.contains(&channel.status) {
            (
                key("summary_broken"),
                Finding::new(
                    Severity::Fail,
                    key("broken.title"),
                    with_dc(key("broken.what").arg("domain", &domain)),
                )
                .cause(key("broken.cause"))
                .step(key("step.repair"))
                .step(key("step.rejoin")),
            )
        } else {
            (
                key("summary_other").arg("code", &code),
                Finding::new(
                    Severity::Fail,
                    key("other.title"),
                    key("other.what").arg("domain", &domain).arg("code", &code),
                )
                .step(key("step.nltest").arg("domain", &domain)),
            )
        };
        let finding = finding.tech(key("tech.status"), code.clone());
        CheckResult::evaluated(self.id(), self.category(), summary, vec![finding])
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::run_with;

    fn in_domain() -> Environment {
        Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        }
    }

    /// The lab fixture with another channel status and Netlogon state.
    fn machine(channel: &str, netlogon: &str) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        json["domain"]["secure_channel"] = serde_json::from_str(channel).unwrap();
        json["wmi"] = serde_json::json!([{
            "namespace": r"root\cimv2",
            "query": NETLOGON_QUERY,
            "rows": [{"State": netlogon}]
        }]);
        json.to_string()
    }

    async fn run(channel: &str, netlogon: &str) -> CheckResult {
        run_with(
            &SecureChannelCheck,
            &machine(channel, netlogon),
            in_domain(),
        )
        .await
    }

    fn finding(r: &CheckResult) -> (&str, Severity) {
        assert_eq!(r.findings().len(), 1, "{:?}", r.findings());
        (r.findings()[0].title.key.as_str(), r.findings()[0].severity)
    }

    #[tokio::test]
    async fn working_channel() {
        let r = run_with(
            &SecureChannelCheck,
            include_str!("../../../../fixtures/domain/dc_ok.json"),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().get("dc"), Some("dc01.firma.local"));
        assert_eq!(r.details()[0].value, "dc01.firma.local");
    }

    #[tokio::test]
    async fn broken_trust_is_a_failure() {
        for status in BROKEN_TRUST {
            let r = run(
                &format!(r#"{{"dc": "dc01.firma.local", "status": {status}}}"#),
                "Running",
            )
            .await;
            assert_eq!(
                finding(&r),
                ("domain.secure_channel.broken.title", Severity::Fail),
                "{status}"
            );
            assert_eq!(r.findings()[0].tech[0].value, status.to_string());
        }
    }

    #[tokio::test]
    async fn no_controller_is_a_warning() {
        let r = run(r#"{"status": 1311}"#, "Running").await;
        assert_eq!(
            finding(&r),
            ("domain.secure_channel.no_contact.title", Severity::Warning)
        );
        assert_eq!(r.summary().key, "domain.secure_channel.summary_no_contact");
    }

    #[tokio::test]
    async fn stopped_netlogon_explains_the_status() {
        let r = run(r#"{"status": 1722}"#, "Stopped").await;
        assert_eq!(
            finding(&r),
            ("domain.secure_channel.netlogon.title", Severity::Fail)
        );
    }

    #[tokio::test]
    async fn unknown_status_is_a_failure_with_its_code() {
        let r = run(r#"{"status": 1234}"#, "Running").await;
        assert_eq!(
            finding(&r),
            ("domain.secure_channel.other.title", Severity::Fail)
        );
        assert_eq!(r.summary().get("code"), Some("1234"));
    }

    #[tokio::test]
    async fn refused_query_is_skipped() {
        let r = run(r#"{"error": {"kind": "access_denied"}}"#, "Running").await;
        assert_eq!(r.status(), Status::Skipped);
    }
}
