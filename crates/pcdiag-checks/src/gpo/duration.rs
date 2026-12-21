//! `gpo.duration`: how long Group Policy processing takes (PLAN.md
//! section 5.2). A long processing at startup or logon is a common
//! "logging on takes forever" ticket.
//!
//! Source: the System events Group Policy writes after every processing
//! (1500-1503 on success, errors such as 1129 too), which carry
//! `ProcessingTimeInMilliseconds` and `ProcessingMode`: 0 background,
//! 1 foreground synchronous, 2 foreground asynchronous (lab, matched with
//! Operational 5340 "The Group Policy processing mode is ..."). Only
//! synchronous foreground processing makes the user wait (the startup
//! screen or the logon spinner stays until it ends), so only that is
//! judged; the slowest run of each scope over seven days is shown too.

use async_trait::async_trait;
use pcdiag_core::probe::{Event, EventFilter};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, Severity, Text,
};

use super::Scope;
use super::errors::{PROVIDER, scope_of};
use crate::common::{Clock, probe_failed};

const DAYS: i64 = 7;
const MAX_EVENTS: usize = 500;
/// A synchronous foreground run this long is felt at startup or logon.
pub(crate) const SLOW_MS: u64 = 30_000;
const FOREGROUND_SYNC: &str = "1";

pub struct Duration;

fn key(suffix: &str) -> Text {
    Text::new(format!("gpo.duration.{suffix}"))
}

fn ms(event: &Event) -> Option<u64> {
    event.data.get("ProcessingTimeInMilliseconds")?.parse().ok()
}

#[async_trait]
impl Check for Duration {
    fn id(&self) -> CheckId {
        CheckId::new("gpo.duration")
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
            ids: vec![],
            providers: vec![PROVIDER.into()],
            since: clock.now - DAYS * 86_400,
            max_events: MAX_EVENTS,
            max_level: None,
        };
        let events = match ctx.probes.events.read("System", &filter).await {
            Ok(events) => events,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };

        let mut findings = Vec::new();
        let mut result_details = Vec::new();
        let mut longest_sync: Option<u64> = None;
        for scope in [Scope::Computer, Scope::User] {
            let runs: Vec<(&Event, u64)> = events
                .iter()
                .filter(|e| scope_of(e, user_sid.as_deref()) == Some(Some(scope)))
                .filter_map(|e| Some((e, ms(e)?)))
                .collect();
            let Some(&(newest, newest_ms)) = runs.first() else {
                continue;
            };
            result_details.push((
                key("detail.last")
                    .arg("scope", scope.text_key())
                    .arg("when", clock.local_text(newest.time))
                    .arg("seconds", newest_ms / 1000)
                    .arg("ms", newest_ms),
                newest_ms.to_string(),
            ));
            if let Some(&(slowest, slowest_ms)) = runs.iter().max_by_key(|(_, ms)| *ms) {
                if !std::ptr::eq(slowest, newest) {
                    let label = if slowest_ms < 1000 {
                        key("detail.slowest_ms").arg("ms", slowest_ms)
                    } else {
                        key("detail.slowest").arg("seconds", slowest_ms / 1000)
                    };
                    result_details.push((
                        label
                            .arg("scope", scope.text_key())
                            .arg("when", clock.local_text(slowest.time)),
                        slowest_ms.to_string(),
                    ));
                }
            }
            // The slowest synchronous foreground run: startup for the
            // computer, logon for the user.
            let sync = runs
                .iter()
                .filter(|(e, _)| {
                    e.data.get("ProcessingMode").map(String::as_str) == Some(FOREGROUND_SYNC)
                })
                .max_by_key(|(_, ms)| *ms);
            if let Some(&(event, run_ms)) = sync {
                longest_sync = longest_sync.max(Some(run_ms));
                if run_ms >= SLOW_MS {
                    let moment = match scope {
                        Scope::Computer => "moment.startup",
                        Scope::User => "moment.logon",
                    };
                    findings.push(
                        Finding::new(
                            Severity::Warning,
                            key("slow.title").arg("moment", format!("gpo.duration.{moment}")),
                            key("slow.what")
                                .arg("moment", format!("gpo.duration.{moment}"))
                                .arg("seconds", run_ms / 1000)
                                .arg("when", clock.local_text(event.time)),
                        )
                        .cause(key("slow.cause"))
                        .step(key("step.other_tests"))
                        .step(key("step.operational"))
                        .tech(key("tech.event"), format!("System {}", event.id))
                        .tech(key("tech.ms"), run_ms.to_string()),
                    );
                }
            }
        }

        let summary = if !findings.is_empty() {
            key("summary_slow")
        } else if result_details.is_empty() {
            key("summary_none").arg("days", DAYS)
        } else {
            match longest_sync {
                Some(ms) if ms < 1000 => key("summary_quick"),
                Some(ms) => key("summary").arg("seconds", ms / 1000),
                None => key("summary_background"),
            }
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
    use crate::gpo::testing::{LAB_OK, in_domain, lab_with};

    #[tokio::test]
    async fn lab_runs_were_background() {
        // gpupdate and the background refresh: nobody waited for them.
        let r = run_with(&Duration, LAB_OK, in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "gpo.duration.summary_background");
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        // Computer: last 281 ms (1502 at 19:17), slowest 42 s (the 1129
        // of the blocked port); user: last 62 ms, slowest the same 42 s.
        assert_eq!(values, ["281", "42219", "62", "42219"]);
    }

    fn logon(json: &mut serde_json::Value, ms: &str) {
        json["events"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "log": "System", "provider": PROVIDER, "id": 1501, "level": 4,
                "time": "2026-12-19T07:58:00Z", "user": "S-1-5-21-1000-1000-1000-1101",
                "data": {"SupportInfo1": "1", "SupportInfo2": "4528", "ProcessingMode": "1",
                         "ProcessingTimeInMilliseconds": ms, "DCName": "\\\\DC01.firma.local"}
            }));
    }

    #[tokio::test]
    async fn slow_logon_is_a_warning() {
        let r = run_with(&Duration, &lab_with(|j| logon(j, "47500")), in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        let f = &r.findings()[0];
        assert_eq!(f.title.get("moment"), Some("gpo.duration.moment.logon"));
        assert_eq!(f.what.get("seconds"), Some("47"));
        assert_eq!(f.what.get("when"), Some("2026-12-19 08:58"));
    }

    #[tokio::test]
    async fn logon_under_a_second_is_not_zero_seconds() {
        // Lab, 2026-12-21: a 281 ms logon was summed up as "trwają do 0 s".
        let r = run_with(&Duration, &lab_with(|j| logon(j, "281")), in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        let catalog = pcdiag_core::locale::Catalog::polish();
        let text = catalog.render(r.summary());
        assert!(!text.contains(" 0 s"), "{text}");
        // Only the runs under a second: the slowest of each scope is
        // under a second too, and is not "najdłużej 0 s" either.
        let fixture = lab_with(|j| {
            logon(j, "281");
            j["events"].as_array_mut().unwrap().retain(|e| {
                e["data"]["ProcessingTimeInMilliseconds"]
                    .as_str()
                    .is_none_or(|ms| ms.parse::<u64>().unwrap() < 1000)
            });
        });
        let r = run_with(&Duration, &fixture, in_domain()).await;
        for d in r.details() {
            let line = catalog.render(&d.label);
            assert!(!line.contains(" 0 s"), "{line}");
        }
    }

    #[tokio::test]
    async fn quick_logon_is_fine() {
        let r = run_with(&Duration, &lab_with(|j| logon(j, "1750")), in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().get("seconds"), Some("1"));
    }
}
