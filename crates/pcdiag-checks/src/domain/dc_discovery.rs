//! `domain.dc_discovery`: the domain controller Windows finds for this
//! computer, its site and how long finding it took (PLAN.md section 5.1).
//!
//! The DC locator (`DsGetDcNameW`) is asked to skip its cache, as
//! `nltest /dsgetdc:<domain> /force` does: a cached answer takes no time
//! and may name a controller that is down. The locator only refreshes its
//! cache; nothing is configured.
//!
//! - no controller: failure (logons with cached credentials only, no
//!   group policy, no file shares); also when the locator gives no answer
//!   before the probe's timeout: with every controller down Windows itself
//!   needs about 12 s to give up (lab), and no answer in that time is the
//!   same news for the user;
//! - the computer is in no AD site: warning (its subnet is missing from
//!   "Active Directory Sites and Services", so any controller may be
//!   picked, also one across a slow link);
//! - the controller is from another site than the computer: warning;
//! - finding it took 1 s or more: warning.

use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::probe::{DcInfo, ProbeError};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, Severity, Text,
};

use super::joined_domain;
use crate::common::probe_failed;

const SLOW: Duration = Duration::from_secs(1);

pub struct DcDiscovery;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.dc_discovery.{suffix}"))
}

/// Roles worth knowing on a ticket, in the usual abbreviations.
fn roles(dc: &DcInfo) -> String {
    let mut roles = Vec::new();
    if dc.is_pdc {
        roles.push("PDC");
    }
    if dc.is_gc {
        roles.push("GC");
    }
    if !dc.is_writable {
        roles.push("RODC");
    }
    roles.join(", ")
}

#[async_trait]
impl Check for DcDiscovery {
    fn id(&self) -> CheckId {
        CheckId::new("domain.dc_discovery")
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
        let dc = match ctx.probes.domain.find_dc(&domain, true).await {
            Ok(Some(dc)) => dc,
            Ok(None) => {
                let finding = Finding::new(
                    Severity::Fail,
                    key("none.title"),
                    key("none.what").arg("domain", &domain),
                )
                .cause(key("none.cause"))
                .step(Text::new("domain.step.network"))
                .step(Text::new("domain.step.vpn"))
                .step(Text::new("domain.step.dns"));
                return CheckResult::evaluated(
                    self.id(),
                    self.category(),
                    key("summary_none").arg("domain", &domain),
                    vec![finding],
                );
            }
            Err(ProbeError::Timeout) => {
                let finding = Finding::new(
                    Severity::Fail,
                    key("timeout.title"),
                    key("timeout.what").arg("domain", &domain),
                )
                .cause(key("none.cause"))
                .step(Text::new("domain.step.network"))
                .step(Text::new("domain.step.vpn"))
                .step(Text::new("domain.step.dns"));
                return CheckResult::evaluated(
                    self.id(),
                    self.category(),
                    key("summary_timeout").arg("domain", &domain),
                    vec![finding],
                );
            }
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };

        let mut findings = Vec::new();
        match (&dc.client_site, &dc.dc_site) {
            (None, _) => findings.push(
                Finding::new(Severity::Warning, key("no_site.title"), key("no_site.what"))
                    .cause(key("no_site.cause"))
                    .step(key("step.subnet")),
            ),
            (Some(client), Some(server)) if !client.eq_ignore_ascii_case(server) => findings.push(
                Finding::new(
                    Severity::Warning,
                    key("other_site.title"),
                    key("other_site.what")
                        .arg("client_site", client)
                        .arg("dc", &dc.name)
                        .arg("dc_site", server),
                )
                .cause(key("other_site.cause"))
                .step(key("step.site_dcs").arg("site", client)),
            ),
            _ => {}
        }
        if dc.elapsed_ms >= u64::try_from(SLOW.as_millis()).unwrap_or(u64::MAX) {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("slow.title"),
                    key("slow.what").arg("ms", dc.elapsed_ms),
                )
                .cause(key("slow.cause"))
                .step(Text::new("domain.step.dns")),
            );
        }

        let mut summary = key("summary").arg("dc", &dc.name);
        if let Some(site) = &dc.dc_site {
            summary = summary.arg("site", site);
        }
        let mut dc_line = key("detail.dc").arg("dc", &dc.name);
        if let Some(address) = dc.address {
            dc_line = dc_line.arg("address", address.to_string());
        }
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings)
            .detail(dc_line, dc.name.clone());
        for (label, site) in [
            ("detail.dc_site", &dc.dc_site),
            ("detail.client_site", &dc.client_site),
        ] {
            if let Some(site) = site {
                result = result.detail(key(label).arg("site", site), site.clone());
            }
        }
        let roles = roles(&dc);
        if !roles.is_empty() {
            result = result.detail(key("detail.roles").arg("roles", &roles), roles);
        }
        if let Some(forest) = &dc.forest {
            result = result.detail(key("detail.forest").arg("forest", forest), forest.clone());
        }
        result.detail(
            key("detail.lookup").arg("ms", dc.elapsed_ms),
            dc.elapsed_ms.to_string(),
        )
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

    /// The lab fixture with the locator's answer changed.
    fn machine(dc: &str) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        json["domain"]["dc"] = serde_json::from_str(dc).unwrap();
        json.to_string()
    }

    fn statuses(r: &CheckResult) -> Vec<(&str, Severity)> {
        r.findings()
            .iter()
            .map(|f| (f.title.key.as_str(), f.severity))
            .collect()
    }

    /// The lab with DC01 off: `nltest /dsgetdc:firma.local /force` needed
    /// 12 s to give up (1355), longer than the probe waits. A locator
    /// that found no controller in that time is the answer this check is
    /// for, not a failure to run.
    #[tokio::test]
    async fn locator_giving_no_answer_in_time_is_no_controller() {
        let r = run_with(
            &DcDiscovery,
            &machine(r#"{"error": {"kind": "timeout"}}"#),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(
            statuses(&r),
            [("domain.dc_discovery.timeout.title", Severity::Fail)]
        );
        assert_eq!(r.summary().key, "domain.dc_discovery.summary_timeout");
    }

    #[tokio::test]
    async fn controller_in_the_computers_site() {
        let r = run_with(
            &DcDiscovery,
            include_str!("../../../../fixtures/domain/dc_ok.json"),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().key, "domain.dc_discovery.summary");
        assert_eq!(r.summary().get("dc"), Some("dc01.firma.local"));
        assert_eq!(r.summary().get("site"), Some("Warszawa"));
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(
            values,
            [
                "dc01.firma.local",
                "Warszawa",
                "Warszawa",
                "PDC, GC",
                "firma.local",
                "12"
            ]
        );
    }

    #[tokio::test]
    async fn no_controller_is_a_failure() {
        let r = run_with(&DcDiscovery, &machine("null"), in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.summary().key, "domain.dc_discovery.summary_none");
        assert_eq!(
            statuses(&r),
            [("domain.dc_discovery.none.title", Severity::Fail)]
        );
    }

    #[tokio::test]
    async fn site_problems_and_a_slow_lookup_are_warnings() {
        let other = machine(
            r#"{"name": "dc02.firma.local", "domain": "firma.local", "dc_site": "Krakow",
                "client_site": "Warszawa", "is_writable": true, "elapsed_ms": 1500}"#,
        );
        let r = run_with(&DcDiscovery, &other, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(
            statuses(&r),
            [
                ("domain.dc_discovery.other_site.title", Severity::Warning),
                ("domain.dc_discovery.slow.title", Severity::Warning)
            ]
        );
        assert_eq!(r.findings()[0].what.get("dc_site"), Some("Krakow"));

        let no_site = machine(
            r#"{"name": "dc02.firma.local", "domain": "firma.local", "dc_site": "Krakow",
                "is_writable": true, "elapsed_ms": 30}"#,
        );
        let r = run_with(&DcDiscovery, &no_site, in_domain()).await;
        assert_eq!(
            statuses(&r),
            [("domain.dc_discovery.no_site.title", Severity::Warning)]
        );
        // A writable controller is not called read-only.
        assert!(r.details().iter().all(|d| d.value != "RODC"));
    }

    #[tokio::test]
    async fn rediscovers_instead_of_trusting_the_cache() {
        let mock = pcdiag_core::mock::MockMachine::from_json(include_str!(
            "../../../../fixtures/domain/dc_ok.json"
        ))
        .unwrap();
        let ctx = Ctx::new(in_domain(), mock.probes());
        DcDiscovery.run(&ctx).await;
        assert!(
            mock.calls()
                .contains(&"domain.find_dc firma.local rediscover=true".to_owned()),
            "{:?}",
            mock.calls()
        );
    }
}
