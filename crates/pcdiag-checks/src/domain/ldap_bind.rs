//! `domain.ldap_bind`: does LDAP on the domain controller work (PLAN.md
//! section 5.1): connect to port 389, read the root DSE, log on as the
//! current user (Negotiate, as group policy does). Any failing step is a
//! failure; a local account skips the logon. LDAPS (636) is reported in
//! the details only: many domains have no certificate for it. No answer
//! before the probe's timeout is a failure too: with a dead DNS server
//! wldap32 cannot even resolve the controller's name (lab).

use async_trait::async_trait;
use pcdiag_core::probe::{LdapOutcome, LdapStage};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};

use super::domain_controller;
use crate::common::probe_failed;

/// LDAP_INVALID_CREDENTIALS.
const INVALID_CREDENTIALS: u32 = 49;

pub struct LdapBind;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.ldap_bind.{suffix}"))
}

#[async_trait]
impl Check for LdapBind {
    fn id(&self) -> CheckId {
        CheckId::new("domain.ldap_bind")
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
        let (_, dc) = match domain_controller(ctx, self.id(), self.category()).await {
            Ok(found) => found,
            Err(result) => return *result,
        };
        let probe = &ctx.probes.domain;
        let computer = ctx.probes.system.computer_name().await.unwrap_or_default();
        let user = probe.logon_user().await.unwrap_or_default();
        let local_account = !computer.is_empty()
            && user
                .split('\\')
                .next()
                .is_some_and(|d| d.eq_ignore_ascii_case(&computer));

        // At once: each may take its own timeout.
        let (plain, ldaps) = tokio::join!(
            probe.ldap(&dc.name, false, !local_account),
            probe.ldap(&dc.name, true, false)
        );
        // `None`: no answer in time.
        let plain = match plain {
            Ok(outcome) => Some(outcome),
            Err(ProbeError::Timeout) => None,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let ldaps: Option<LdapOutcome> = ldaps.ok();
        // For the summary and the logon line, no answer is a failed connect.
        let failed = match &plain {
            Some(outcome) => outcome.failed,
            None => Some((LdapStage::Connect, 0)),
        };

        let finding = match &plain {
            None => Some(
                Finding::new(
                    Severity::Fail,
                    key("timeout.title"),
                    key("timeout.what").arg("dc", &dc.name),
                )
                .cause(key("timeout.cause"))
                .step(Text::new("domain.step.dns"))
                .step(Text::new("domain.ports.step.vpn"))
                // No LDAP code to pass on: there was no answer.
                .step(Text::new("domain.ports.step.admin_silent").arg("dc", &dc.name))
                .tech(key("tech.dc"), dc.name.clone()),
            ),
            Some(outcome) => outcome.failed.map(|(stage, code)| {
                let (name, cause) = match stage {
                    LdapStage::Connect => ("connect", "connect.cause"),
                    LdapStage::RootDse => ("root_dse", "root_dse.cause"),
                    LdapStage::Bind if code == INVALID_CREDENTIALS => ("refused", "refused.cause"),
                    LdapStage::Bind => ("bind", "bind.cause"),
                };
                let mut finding = Finding::new(
                    Severity::Fail,
                    key(&format!("{name}.title")),
                    key(&format!("{name}.what"))
                        .arg("dc", &dc.name)
                        .arg("user", &user),
                )
                .cause(key(cause));
                finding = match stage {
                    LdapStage::Bind => finding
                        .step(Text::new("domain.kerberos.step.relock"))
                        .step(key("step.admin")),
                    _ => finding
                        .step(Text::new("domain.ports.step.vpn"))
                        .step(key("step.admin")),
                };
                finding
                    .tech(key("tech.dc"), dc.name.clone())
                    .tech(key("tech.code"), code.to_string())
            }),
        };

        let summary = match failed {
            None => key("summary")
                .arg("dc", &dc.name)
                .arg("ms", plain.as_ref().map_or(0, |o| o.elapsed_ms)),
            Some((LdapStage::Bind, _)) => key("summary_bind").arg("dc", &dc.name),
            Some(_) => key("summary_failed").arg("dc", &dc.name),
        };
        let mut result = CheckResult::evaluated(
            self.id(),
            self.category(),
            summary,
            finding.into_iter().collect(),
        );
        if let Some(context) = plain.as_ref().and_then(|o| o.naming_context.as_ref()) {
            result = result.detail(
                key("detail.context").arg("context", context),
                context.clone(),
            );
        }
        let logon = if local_account {
            "domain.ldap_bind.logon.skipped"
        } else {
            match failed {
                None => "domain.ldap_bind.logon.ok",
                Some((LdapStage::Bind, _)) => "domain.ldap_bind.logon.failed",
                Some(_) => "domain.ldap_bind.logon.not_reached",
            }
        };
        result = result.detail(
            key("detail.logon").arg("state", logon),
            logon.rsplit('.').next().unwrap_or_default().to_owned(),
        );
        let (state, value) = match &ldaps {
            Some(LdapOutcome { failed: None, .. }) => {
                ("domain.ldap_bind.ldaps.ok", "ok".to_owned())
            }
            Some(LdapOutcome {
                failed: Some((_, code)),
                ..
            }) => ("domain.ldap_bind.ldaps.failed", code.to_string()),
            None => ("domain.ldap_bind.ldaps.unknown", String::new()),
        };
        let mut line = key("detail.ldaps").arg("state", state);
        if let Some(LdapOutcome {
            failed: Some((_, code)),
            ..
        }) = &ldaps
        {
            line = line.arg("code", *code);
        }
        result.detail(line, value)
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::mock::MockMachine;
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::run_with;

    fn in_domain() -> Environment {
        Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        }
    }

    /// The lab fixture with these LDAP and LDAPS outcomes.
    fn machine(plain: &str, ssl: &str, user: &str) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        json["domain"]["user"] = user.into();
        json["domain"]["ldap"] = serde_json::json!([
            {"host": "dc01.firma.local", "ssl": false, "outcome": serde_json::from_str::<serde_json::Value>(plain).unwrap()},
            {"host": "dc01.firma.local", "ssl": true, "outcome": serde_json::from_str::<serde_json::Value>(ssl).unwrap()}
        ]);
        json.to_string()
    }

    const WORKS: &str = r#"{"naming_context": "DC=firma,DC=local", "elapsed_ms": 9}"#;
    const USER: &str = r"FIRMA\a.nowak";

    #[tokio::test]
    async fn working_ldap_with_logon() {
        let r = run_with(
            &LdapBind,
            include_str!("../../../../fixtures/domain/dc_ok.json"),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(values, ["DC=firma,DC=local", "ok", "81"]);
        assert_eq!(r.details()[2].label.get("code"), Some("81"));
    }

    #[tokio::test]
    async fn each_failing_step_is_named() {
        for (failed, title) in [
            (r#"["connect", 81]"#, "domain.ldap_bind.connect.title"),
            (r#"["root_dse", 85]"#, "domain.ldap_bind.root_dse.title"),
            (r#"["bind", 49]"#, "domain.ldap_bind.refused.title"),
            (r#"["bind", 82]"#, "domain.ldap_bind.bind.title"),
        ] {
            let plain = format!(r#"{{"failed": {failed}, "elapsed_ms": 3000}}"#);
            let r = run_with(&LdapBind, &machine(&plain, WORKS, USER), in_domain()).await;
            assert_eq!(r.status(), Status::Fail, "{failed}");
            assert_eq!(r.findings()[0].title.key, title);
        }
    }

    /// The lab client with DNS pointed at a dead server: wldap32 could not
    /// resolve the controller's name and the probe timed out after 8 s;
    /// the check reported an error. No LDAP answer in time is a failure.
    #[tokio::test]
    async fn no_ldap_answer_in_time_fails() {
        let mut json: serde_json::Value =
            serde_json::from_str(&machine(WORKS, WORKS, USER)).unwrap();
        json["domain"]["ldap"][0] = serde_json::json!(
            {"host": "dc01.firma.local", "ssl": false, "error": {"kind": "timeout"}});
        let r = run_with(&LdapBind, &json.to_string(), in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.findings()[0].title.key, "domain.ldap_bind.timeout.title");
        assert_eq!(r.summary().key, "domain.ldap_bind.summary_failed");
        assert_eq!(r.details()[0].value, "not_reached");
        assert_eq!(
            r.findings()[0].steps[2].key,
            "domain.ports.step.admin_silent"
        );
    }

    #[tokio::test]
    async fn local_account_does_not_log_on() {
        let mock = MockMachine::from_json(&machine(WORKS, WORKS, r"PC-KSIEGOWA-07\admin")).unwrap();
        let r = LdapBind.run(&Ctx::new(in_domain(), mock.probes())).await;
        assert_eq!(r.status(), Status::Ok);
        assert!(
            mock.calls()
                .contains(&"domain.ldap dc01.firma.local ssl=false bind=false".to_owned()),
            "{:?}",
            mock.calls()
        );
        assert_eq!(r.details()[1].value, "skipped");
        assert_eq!(r.details()[2].value, "ok");
    }
}
