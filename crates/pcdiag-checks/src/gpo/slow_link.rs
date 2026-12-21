//! `gpo.slow_link`: did Group Policy see a slow link (PLAN.md section
//! 5.2). Over a slow link Windows skips some client side extensions
//! (software installation, folder redirection, scripts...), so their
//! settings do not arrive.
//!
//! Sources: `SlowLink` in `State\<Machine|SID>` (the last processing,
//! lab: 0) and the newest Operational 5314 of each scope for the numbers
//! (estimated bandwidth, threshold; lab: 1410065 kbps against 500). Its
//! `Security/@UserID` names the scope, as in the System log.

use async_trait::async_trait;
use pcdiag_core::probe::{EventFilter, Hive};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, Severity, Text,
};

use super::errors::{OPERATIONAL, PROVIDER, scope_of};
use super::{STATE, Scope, state_key};
use crate::common::{Clock, probe_failed};

const DAYS: i64 = 7;

pub struct SlowLink;

fn key(suffix: &str) -> Text {
    Text::new(format!("gpo.slow_link.{suffix}"))
}

#[async_trait]
impl Check for SlowLink {
    fn id(&self) -> CheckId {
        CheckId::new("gpo.slow_link")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Gpo
    }

    fn modes(&self) -> &'static [Mode] {
        DESK_ONLY
    }

    fn requires_domain(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let Some(clock) = Clock::read(ctx).await else {
            return CheckResult::error(self.id(), self.category(), Text::new("error.no_clock"));
        };
        let user_sid = ctx.probes.system.user_sid().await.ok();
        let filter = EventFilter {
            ids: vec![5314],
            providers: vec![PROVIDER.into()],
            since: clock.now - DAYS * 86_400,
            max_events: 50,
            max_level: None,
        };
        let estimates = ctx.probes.events.read(OPERATIONAL, &filter).await;
        let note = super::operational_note(&estimates);
        let estimates = estimates.unwrap_or_default();

        let mut findings = Vec::new();
        let mut result_details = Vec::new();
        let mut known = 0;
        for scope in [Scope::Computer, Scope::User] {
            let Ok(name) = state_key(ctx, scope).await else {
                continue;
            };
            let slow = match ctx
                .probes
                .registry
                .value(Hive::LocalMachine, &format!(r"{STATE}\{name}"), "SlowLink")
                .await
            {
                Ok(value) => value.and_then(|v| v.as_u64()),
                Err(err) if scope == Scope::Computer => {
                    return probe_failed(self.id(), self.category(), &err);
                }
                Err(_) => None,
            };
            let Some(slow) = slow else {
                continue;
            };
            known += 1;
            let estimate = estimates
                .iter()
                .find(|e| scope_of(e, user_sid.as_deref()) == Some(Some(scope)));
            let number = |name: &str| estimate.and_then(|e| e.data.get(name)).cloned();
            let mut detail = key(if slow == 0 {
                "detail.fast"
            } else {
                "detail.slow"
            })
            .arg("scope", scope.text_key());
            if let (Some(kbps), Some(threshold)) =
                (number("BandwidthInkbps"), number("ThresholdInkbps"))
            {
                detail = detail.arg("kbps", kbps).arg("threshold", threshold);
            }
            if slow != 0 {
                let mut finding = Finding::new(
                    Severity::Warning,
                    key("slow.title").arg("scope", scope.text_key()),
                    key("slow.what").arg("scope", scope.text_key()),
                )
                .cause(key("slow.cause"))
                .step(key("step.vpn"))
                .step(key("step.office"));
                if let Some(e) = estimate {
                    finding = finding
                        .meta(key("meta").arg("when", clock.local_text(e.time)))
                        .tech(
                            key("tech.kbps"),
                            number("BandwidthInkbps").unwrap_or_default(),
                        )
                        .tech(
                            key("tech.threshold"),
                            number("ThresholdInkbps").unwrap_or_default(),
                        );
                }
                findings.push(finding);
            }
            result_details.push((detail, slow.to_string()));
        }

        let summary = if !findings.is_empty() {
            key("summary_slow")
        } else if known == 0 {
            key("summary_unknown")
        } else {
            key("summary")
        };
        result_details.extend(note);
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (label, value) in result_details {
            result = result.detail(label, value);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_with;
    use crate::gpo::testing::{
        LAB_OK, as_plain_user, in_domain, key as reg_key, lab_with, last_detail,
    };

    #[tokio::test]
    async fn lab_link_is_fast() {
        let r = run_with(&SlowLink, LAB_OK, in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        let d = &r.details()[1];
        assert_eq!(d.label.get("scope"), Some("gpo.scope.user"));
        assert_eq!(d.label.get("kbps"), Some("1410065"));
        assert_eq!(d.label.get("threshold"), Some("500"));
    }

    #[tokio::test]
    async fn plain_user_is_told_the_speed_needs_an_administrator() {
        let r = run_with(&SlowLink, &lab_with(as_plain_user), in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(last_detail(&r), "gpo.operational.denied");
    }

    #[tokio::test]
    async fn slow_link_for_the_user() {
        let fixture = lab_with(|json| {
            let path = format!(r"{STATE}\S-1-5-21-1000-1000-1000-1101");
            reg_key(json, &path)["values"]["SlowLink"] = serde_json::json!({"dword": 1});
            for e in json["events"].as_array_mut().unwrap() {
                if e["id"] == 5314 && e["user"] == "S-1-5-21-1000-1000-1000-1101" {
                    e["data"]["BandwidthInkbps"] = "320".into();
                    e["data"]["IsSlowLink"] = "true".into();
                }
            }
        });
        let r = run_with(&SlowLink, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        let f = &r.findings()[0];
        assert_eq!(f.title.get("scope"), Some("gpo.scope.user"));
        assert_eq!(f.tech[0].value, "320");
        assert_eq!(
            f.meta.as_ref().unwrap().get("when"),
            Some("2026-12-19 19:17")
        );
    }
}
