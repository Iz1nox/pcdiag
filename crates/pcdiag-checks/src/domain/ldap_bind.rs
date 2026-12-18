//! `domain.ldap_bind`: does LDAP on the domain controller work (PLAN.md
//! section 5.1): connect to port 389, read the root DSE, log on as the
//! current user (Negotiate, as group policy does). Any failing step is a
//! failure; a local account skips the logon. LDAPS (636) is reported in
//! the details only: many domains have no certificate for it.

use async_trait::async_trait;
use pcdiag_core::probe::{LdapOutcome, LdapStage};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, Severity, Text,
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
        let plain = match plain {
            Ok(outcome) => outcome,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let ldaps: Option<LdapOutcome> = ldaps.ok();

        let finding = plain.failed.map(|(stage, code)| {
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
        });

        let summary = match plain.failed {
            None => key("summary")
                .arg("dc", &dc.name)
                .arg("ms", plain.elapsed_ms),
            Some((LdapStage::Bind, _)) => key("summary_bind").arg("dc", &dc.name),
            Some(_) => key("summary_failed").arg("dc", &dc.name),
        };
        let mut result = CheckResult::evaluated(
            self.id(),
            self.category(),
            summary,
            finding.into_iter().collect(),
        );
        if let Some(context) = &plain.naming_context {
            result = result.detail(
                key("detail.context").arg("context", context),
                context.clone(),
            );
        }
        let logon = if local_account {
            "domain.ldap_bind.logon.skipped"
        } else {
            match plain.failed {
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

    #[tokio::test]
    async fn local_account_does_not_log_on() {
        let mock =
            MockMachine::from_json(&machine(WORKS, WORKS, r"PC-KSIEGOWOSC-07\admin")).unwrap();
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
