//! `gpo.last_apply`: when Group Policy of the computer and of the user
//! was last processed, and whether that worked (PLAN.md section 5.2).
//!
//! Source: `State\<Machine|SID>\Extension-List\{00000000-...}` (start,
//! end and Win32 result of the whole processing), the same moment
//! `gpresult` shows as "Last time Group Policy was applied" (lab).
//!
//! - A result other than 0 is a failure; `gpo.errors` says why.
//! - Windows refreshes policy in the background every 90 minutes plus up
//!   to 30 at random, so a last run older than [`STALE_SECONDS`] on a
//!   computer running at least as long means the refresh stopped. A
//!   computer that was asleep does not refresh either, so the text says
//!   that too.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};

use super::{Processing, Scope, last_processing, state_key};
use crate::common::{Clock, cim_datetime_seconds, probe_failed};

/// Three hours: the longest background refresh interval (2 h) plus an
/// hour of slack.
pub(crate) const STALE_SECONDS: i64 = 3 * 3600;

pub(crate) const BOOT_QUERY: &str = "SELECT LastBootUpTime FROM Win32_OperatingSystem";

pub struct LastApply;

fn key(suffix: &str) -> Text {
    Text::new(format!("gpo.last_apply.{suffix}"))
}

/// What is known about one scope.
enum Outcome {
    Done(Processing),
    /// No record: this account (or computer) was never processed.
    Never,
    /// The SID or the registry could not be read.
    Unknown(ProbeError),
}

#[async_trait]
impl Check for LastApply {
    fn id(&self) -> CheckId {
        CheckId::new("gpo.last_apply")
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
        let boot = ctx
            .probes
            .wmi
            .query(r"root\cimv2", BOOT_QUERY)
            .await
            .ok()
            .and_then(|rows| cim_datetime_seconds(rows.first()?.get("LastBootUpTime")?.as_str()?));

        let mut outcomes = Vec::new();
        for scope in [Scope::Computer, Scope::User] {
            let outcome = match state_key(ctx, scope).await {
                Ok(name) => match last_processing(ctx, &name).await {
                    Ok(Some(p)) => Outcome::Done(p),
                    Ok(None) => Outcome::Never,
                    Err(err) => Outcome::Unknown(err),
                },
                Err(err) => Outcome::Unknown(err),
            };
            // Without the computer's record nothing useful is left to say.
            if let (Scope::Computer, Outcome::Unknown(err)) = (scope, &outcome) {
                return probe_failed(self.id(), self.category(), err);
            }
            outcomes.push((scope, outcome));
        }

        let mut findings = Vec::new();
        let mut result_details = Vec::new();
        let mut times = Vec::new();
        for (scope, outcome) in &outcomes {
            let scope_key = scope.text_key();
            match outcome {
                Outcome::Done(p) => {
                    let when = clock.local_text(p.end_seconds());
                    times.push((scope_key, when.clone()));
                    let age = clock.now - p.end_seconds();
                    if p.status != 0 {
                        findings.push(
                            Finding::new(
                                Severity::Fail,
                                key("failed.title").arg("scope", scope_key),
                                key("failed.what")
                                    .arg("scope", scope_key)
                                    .arg("when", &when)
                                    .arg("code", p.status),
                            )
                            .cause(key("failed.cause"))
                            .step(key("step.errors"))
                            .step(key("step.gpupdate"))
                            .tech(key("tech.status"), p.status.to_string()),
                        );
                    } else if age > STALE_SECONDS
                        && boot.is_some_and(|b| clock.now - b > STALE_SECONDS)
                    {
                        findings.push(
                            Finding::new(
                                Severity::Warning,
                                key("stale.title").arg("scope", scope_key),
                                key("stale.what")
                                    .arg("scope", scope_key)
                                    .arg("when", &when)
                                    .arg("seconds", age),
                            )
                            .cause(key("stale.cause"))
                            .step(key("step.gpupdate"))
                            .step(key("step.errors")),
                        );
                    }
                    result_details.push((
                        key(if p.status == 0 {
                            "detail.done"
                        } else {
                            "detail.failed"
                        })
                        .arg("scope", scope_key)
                        .arg("when", &when)
                        .arg("ms", p.duration_ms())
                        .arg("code", p.status),
                        when,
                    ));
                }
                Outcome::Never => {
                    findings.push(
                        Finding::new(
                            Severity::Warning,
                            key("never.title").arg("scope", scope_key),
                            key("never.what").arg("scope", scope_key),
                        )
                        .cause(key("never.cause"))
                        .step(key("step.gpupdate")),
                    );
                    result_details
                        .push((key("detail.never").arg("scope", scope_key), String::new()));
                }
                Outcome::Unknown(err) => {
                    result_details.push((
                        key("detail.unknown").arg("scope", scope_key),
                        err.to_string(),
                    ));
                }
            }
        }

        let summary = if findings.iter().any(|f| f.severity == Severity::Fail) {
            key("summary_failed")
        } else {
            let mut summary = key("summary");
            for (scope, when) in &times {
                summary = summary.arg(
                    if *scope == Scope::Computer.text_key() {
                        "computer"
                    } else {
                        "user"
                    },
                    when,
                );
            }
            summary
        };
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
    use crate::gpo::STATE;
    use crate::gpo::testing::{LAB_OK, in_domain, key as reg_key, lab_with};

    const MACHINE_CORE: &str = r"\Machine\Extension-List\{00000000-0000-0000-0000-000000000000}";

    #[tokio::test]
    async fn lab_after_gpupdate() {
        let r = run_with(&LastApply, LAB_OK, in_domain()).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        // gpresult: computer 7:17:43 PM, user a.nowak 7:17:56 PM.
        assert_eq!(r.summary().get("computer"), Some("2026-12-19 19:17"));
        assert_eq!(r.summary().get("user"), Some("2026-12-19 19:17"));
        let ms: Vec<&str> = r
            .details()
            .iter()
            .filter_map(|d| d.label.get("ms"))
            .collect();
        assert_eq!(ms, ["287", "74"]);
    }

    #[tokio::test]
    async fn failed_processing_fails_with_its_code() {
        let fixture = lab_with(|json| {
            let core = reg_key(json, &format!("{STATE}{MACHINE_CORE}"));
            core["values"]["Status"] = serde_json::json!({"dword": 1355});
        });
        let r = run_with(&LastApply, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.summary().key, "gpo.last_apply.summary_failed");
        let f = &r.findings()[0];
        assert_eq!(f.title.get("scope"), Some("gpo.scope.computer"));
        assert_eq!(f.what.get("code"), Some("1355"));
    }

    /// Same data four hours later: the refresh should have run twice.
    fn later(json: &mut serde_json::Value, now: &str, boot: &str) {
        for w in json["wmi"].as_array_mut().unwrap() {
            if w["query"] == "SELECT LocalDateTime FROM Win32_OperatingSystem" {
                w["rows"][0]["LocalDateTime"] = now.into();
            }
            if w["query"] == BOOT_QUERY {
                w["rows"][0]["LastBootUpTime"] = boot.into();
            }
        }
    }

    #[tokio::test]
    async fn no_refresh_for_hours_is_a_warning() {
        let fixture = lab_with(|json| {
            later(
                json,
                "20261219232000.000000+060",
                "20261219184000.000000+060",
            );
        });
        let r = run_with(&LastApply, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        let titles: Vec<&str> = r.findings().iter().map(|f| f.title.key.as_str()).collect();
        assert_eq!(
            titles,
            ["gpo.last_apply.stale.title", "gpo.last_apply.stale.title"]
        );
    }

    #[tokio::test]
    async fn fresh_start_is_not_stale() {
        // Started twenty minutes ago after a weekend off: the old record
        // is expected until the first refresh.
        let fixture = lab_with(|json| {
            later(
                json,
                "20261221090000.000000+060",
                "20261221084000.000000+060",
            );
        });
        let r = run_with(&LastApply, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
    }

    #[tokio::test]
    async fn user_never_processed() {
        let fixture = lab_with(|json| {
            json["system"]["user_sid"] = "S-1-5-21-1000-1000-1000-1102".into();
        });
        let r = run_with(&LastApply, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings()[0].title.key, "gpo.last_apply.never.title");
        assert_eq!(r.findings()[0].title.get("scope"), Some("gpo.scope.user"));
        assert_eq!(r.summary().get("user"), None);
    }

    #[tokio::test]
    async fn unreadable_state_is_an_error() {
        let fixture = lab_with(|json| {
            json["registry"] = serde_json::json!([]);
        });
        // No key at all reads as "never processed" (a fresh computer);
        // only the SID failing leaves the user unknown.
        let r = run_with(&LastApply, &fixture, in_domain()).await;
        assert_eq!(r.findings().len(), 2);
        let fixture = lab_with(|json| {
            json["system"]["user_sid"] = serde_json::json!({"error": {"kind": "timeout"}});
        });
        let r = run_with(&LastApply, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert!(
            r.details()
                .iter()
                .any(|d| d.label.key == "gpo.last_apply.detail.unknown")
        );
    }
}
