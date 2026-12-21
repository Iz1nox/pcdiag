//! `gpo.last_apply`: when Group Policy of the computer and of the user
//! was last processed, and whether that worked (PLAN.md section 5.2).
//!
//! Source: `State\<Machine|SID>\Extension-List\{00000000-...}` (start,
//! end and Win32 result of the whole processing), the same moment
//! `gpresult` shows as "Last time Group Policy was applied" (lab).
//!
//! - A result other than 0 is a failure; `gpo.errors` says why.
//! - So is a System error of the same scope written while it ran: in the
//!   lab Windows kept 0 here after 1058 (a GPO file it could not read)
//!   and after 1053 (no domain controller at logon).
//! - Windows refreshes policy in the background every 90 minutes plus up
//!   to 30 at random, so a last run older than [`STALE_SECONDS`] on a
//!   computer running at least as long means the refresh stopped. A
//!   computer that was asleep does not refresh either, so the text says
//!   that too.

use async_trait::async_trait;
use pcdiag_core::probe::{Event, EventFilter};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};

use super::errors::{PROVIDER, scope_of};
use super::{Processing, Scope, filetime_seconds, last_processing, state_key};
use crate::common::{Clock, cim_datetime_seconds, probe_failed};

/// Three hours: the longest background refresh interval (2 h) plus an
/// hour of slack.
pub(crate) const STALE_SECONDS: i64 = 3 * 3600;

pub(crate) const BOOT_QUERY: &str = "SELECT LastBootUpTime FROM Win32_OperatingSystem";

/// The System error is written right after the end recorded in the
/// registry (lab: the same second); a little slack for rounding.
const ERROR_SLACK_SECONDS: i64 = 5;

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

        // The System log is readable without admin rights; without it the
        // registry alone still says most of it.
        let since = outcomes
            .iter()
            .filter_map(|(_, o)| match o {
                Outcome::Done(p) => Some(filetime_seconds(p.start)),
                _ => None,
            })
            .min()
            .unwrap_or(clock.now);
        let errors = ctx
            .probes
            .events
            .read(
                "System",
                &EventFilter {
                    ids: vec![],
                    providers: vec![PROVIDER.into()],
                    since: since - 1,
                    max_events: 100,
                    max_level: Some(2),
                },
            )
            .await
            .unwrap_or_default();
        let user_sid = ctx.probes.system.user_sid().await.ok();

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
                    let error = (p.status == 0)
                        .then(|| error_during(&errors, *scope, p, user_sid.as_deref()))
                        .flatten();
                    if let Some(event) = error {
                        let code = event.data.get("ErrorCode").map(String::as_str);
                        let mut what = key("failed_event.what")
                            .arg("scope", scope_key)
                            .arg("when", &when)
                            .arg("id", event.id);
                        if let Some(code) = code {
                            what = what.arg("code", code);
                        }
                        findings.push(
                            Finding::new(
                                Severity::Fail,
                                key("failed.title").arg("scope", scope_key),
                                what,
                            )
                            .cause(key("failed.cause"))
                            .step(key("step.errors"))
                            .step(key("step.gpupdate"))
                            .tech(key("tech.status"), p.status.to_string())
                            .tech(key("tech.event"), format!("System {}", event.id)),
                        );
                        result_details.push((
                            key("detail.failed_event")
                                .arg("scope", scope_key)
                                .arg("when", &when)
                                .arg("id", event.id),
                            when,
                        ));
                        continue;
                    }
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

/// The newest Group Policy error of `scope` written between the start
/// of `p` and a few seconds after its end.
fn error_during<'a>(
    errors: &'a [Event],
    scope: Scope,
    p: &Processing,
    user_sid: Option<&str>,
) -> Option<&'a Event> {
    let from = filetime_seconds(p.start) - 1;
    let to = p.end_seconds() + ERROR_SLACK_SECONDS;
    errors
        .iter()
        .filter(|e| e.level <= 2 && (from..=to).contains(&e.time))
        .filter(|e| scope_of(e, user_sid) == Some(Some(scope)))
        .max_by_key(|e| e.time)
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_with;
    use crate::gpo::STATE;
    use crate::gpo::testing::{LAB_NO_DC, LAB_NO_GPT, LAB_OK, in_domain, key as reg_key, lab_with};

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

    /// The registry says 0 for a processing that wrote an error to the
    /// System log (lab: 1058 and 1053): the error wins.
    async fn failed_despite_status_0(fixture: &str, id: &str, code: &str) {
        let r = run_with(&LastApply, fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Fail, "{:?}", r.details());
        assert_eq!(r.summary().key, "gpo.last_apply.summary_failed");
        assert_eq!(r.findings().len(), 1);
        let f = &r.findings()[0];
        assert_eq!(f.title.get("scope"), Some("gpo.scope.user"));
        assert_eq!(f.what.key, "gpo.last_apply.failed_event.what");
        assert_eq!(f.what.get("id"), Some(id));
        assert_eq!(f.what.get("code"), Some(code));
        let keys: Vec<&str> = r.details().iter().map(|d| d.label.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "gpo.last_apply.detail.done",
                "gpo.last_apply.detail.failed_event"
            ]
        );
    }

    #[tokio::test]
    async fn lab_gpt_ini_denied_is_a_failure() {
        failed_despite_status_0(LAB_NO_GPT, "1058", "5").await;
    }

    #[tokio::test]
    async fn lab_logon_without_a_dc_is_a_failure() {
        failed_despite_status_0(LAB_NO_DC, "1053", "1355").await;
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
