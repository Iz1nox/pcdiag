//! `domain.secure_channel`: the secure channel between this computer and
//! its domain, as `nltest /sc_query:<domain>` (and the read-only part of
//! `Test-ComputerSecureChannel`) shows it (PLAN.md section 5.1).
//!
//! The local Netlogon service keeps the channel and reports its last
//! state; the query sets nothing up and verifies nothing. In the lab it
//! said "working" while the controller rejected the computer's password,
//! which only the verification (`nltest /sc_verify`) showed. So the check
//! verifies first; Netlogon allows that to admins only, and without admin
//! rights the check falls back to the query and says the password was not
//! checked. Status codes:
//! - 0: working;
//! - no controller reachable (1311, 1355, 1722): warning, a network
//!   problem that `domain.dc_discovery` explains, not a broken trust;
//! - the controller refuses the computer (5, 86, 1786–1789, 1807): failure,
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
/// ERROR_ACCESS_DENIED, ERROR_INVALID_PASSWORD, ERROR_NO_TRUST_LSA_SECRET,
/// ERROR_NO_TRUST_SAM_ACCOUNT, ERROR_TRUSTED_DOMAIN_FAILURE,
/// ERROR_TRUSTED_RELATIONSHIP_FAILURE,
/// ERROR_NOLOGON_WORKSTATION_TRUST_ACCOUNT.
const BROKEN_TRUST: [u32; 7] = [5, 86, 1786, 1787, 1788, 1789, 1807];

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
        let probe = &ctx.probes.domain;
        let channel = match probe.verify_secure_channel(&domain).await {
            Err(ProbeError::AccessDenied) => probe.secure_channel(&domain).await,
            verified => verified,
        };
        let channel = match channel {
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
        // A working connection with a failed verification is the
        // verification's failure.
        let status = match channel.verification {
            Some(verification) if channel.status == 0 => verification,
            _ => channel.status,
        };
        let code = status.to_string();
        let with_dc = |text: Text| match &channel.dc {
            Some(dc) => text.arg("dc", dc),
            None => text,
        };

        if status == 0 {
            let (summary, password) = match channel.verification {
                Some(_) => ("summary", "verified"),
                None => ("summary_unverified", "not_verified"),
            };
            let mut result = CheckResult::evaluated(
                self.id(),
                self.category(),
                with_dc(key(summary).arg("domain", &domain)),
                Vec::new(),
            );
            if let Some(dc) = &channel.dc {
                result = result.detail(key("detail.dc").arg("dc", dc), dc.clone());
            }
            return result.detail(
                key("detail.password").arg(
                    "state",
                    format!("domain.secure_channel.password.{password}"),
                ),
                password.to_owned(),
            );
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
        } else if NO_CONTACT.contains(&status) {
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
        } else if BROKEN_TRUST.contains(&status) {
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

    /// The lab fixture with another channel status and Netlogon state, run
    /// without admin rights (verification refused).
    fn machine(channel: &str, netlogon: &str) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        json["domain"]["secure_channel"] = serde_json::from_str(channel).unwrap();
        json["domain"]["secure_channel_verify"] =
            serde_json::json!({"error": {"kind": "access_denied"}});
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
        assert_eq!(r.summary().key, "domain.secure_channel.summary_unverified");
        assert_eq!(r.summary().get("dc"), Some("dc01.firma.local"));
        assert_eq!(r.details()[0].value, "dc01.firma.local");
        assert_eq!(r.details()[1].value, "not_verified");
    }

    #[tokio::test]
    async fn verified_channel_says_so() {
        let mut json: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/domain/dc_ok.json")).unwrap();
        json["domain"]["secure_channel_verify"] =
            serde_json::json!({"dc": "dc01.firma.local", "status": 0, "verification": 0});
        let mock = pcdiag_core::mock::MockMachine::from_json(&json.to_string()).unwrap();
        let r = SecureChannelCheck
            .run(&Ctx::new(in_domain(), mock.probes()))
            .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "domain.secure_channel.summary");
        assert_eq!(r.details()[1].value, "verified");
        // Verified: no need to query as well.
        assert!(
            !mock
                .calls()
                .contains(&"domain.secure_channel firma.local".to_owned()),
            "{:?}",
            mock.calls()
        );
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

    /// The lab client after the computer account's password was reset
    /// twice in AD: `nltest /sc_query` said NERR_Success, `/sc_verify`
    /// (admin) said Trust Verification Status 86 ERROR_INVALID_PASSWORD.
    #[tokio::test]
    async fn password_rejected_on_verification_is_a_broken_trust() {
        let mut json: serde_json::Value = serde_json::from_str(&machine(
            r#"{"dc": "dc01.firma.local", "status": 0}"#,
            "Running",
        ))
        .unwrap();
        json["domain"]["secure_channel_verify"] =
            serde_json::json!({"dc": "dc01.firma.local", "status": 0, "verification": 86});
        let r = run_with(&SecureChannelCheck, &json.to_string(), in_domain()).await;
        assert_eq!(
            finding(&r),
            ("domain.secure_channel.broken.title", Severity::Fail)
        );
        assert_eq!(r.findings()[0].tech[0].value, "86");
    }

    #[tokio::test]
    async fn refused_query_is_skipped() {
        let r = run(r#"{"error": {"kind": "access_denied"}}"#, "Running").await;
        assert_eq!(r.status(), Status::Skipped);
        assert_eq!(r.summary().key, "skip.requires_admin");
    }
}
