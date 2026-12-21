//! `gpo.duration`: how long Group Policy processing takes (PLAN.md
//! section 5.2). A long processing at startup or logon is a common
//! "logging on takes forever" ticket.
//!
//! Sources, as the lab showed them (2026-12-19 and 12-21):
//! - Startup and logon: only the Operational log has them. 4000/4001
//!   start them, 5340 right after gives the mode (`PolicyApplicationMode`
//!   1 synchronous: Windows waits with the desktop until it ends; 2
//!   asynchronous: the desktop comes first; a.nowak's logon was 2), and
//!   8000/8001 (success) or 7000/7001 (error) end them with
//!   `PolicyElaspedTimeInSeconds` (manifest; 4001/5340/8001 seen in the
//!   lab). Only administrators may read this log.
//! - The last processing of each scope, of any kind: `State\...\
//!   Extension-List\{00000000-...}`, readable by everyone.
//! - The System events 1500-1503 (and errors such as 1129) carry
//!   `ProcessingTimeInMilliseconds`, but in the lab they came only from
//!   manual and background runs (paired with Operational 8004/8005): no
//!   System event at all for the logon. They give the slowest run of
//!   each scope, whatever its kind.
//!
//! Only a synchronous startup or logon makes the user wait, so only that
//! is judged (`SLOW_MS`, an assumption: the lab had no synchronous run).

use async_trait::async_trait;
use pcdiag_core::probe::{Event, EventFilter};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};

use super::errors::{OPERATIONAL, PROVIDER, scope_of};
use super::{Scope, last_processing, state_key};
use crate::common::{Clock, probe_failed};

const DAYS: i64 = 7;
const MAX_EVENTS: usize = 500;
/// A synchronous startup or logon this long is felt.
pub(crate) const SLOW_MS: u64 = 30_000;
/// 5340 follows the start event in the same second (lab); allow a little.
const MODE_WINDOW: i64 = 5;

pub struct Duration;

fn key(suffix: &str) -> Text {
    Text::new(format!("gpo.duration.{suffix}"))
}

/// `text` with how long something took: whole seconds from one second
/// on, milliseconds below it when they are known, otherwise "under a
/// second" (the Operational log counts whole seconds).
fn took(text: Text, ms: u64, exact: bool) -> Text {
    if ms >= 1000 {
        text.arg("seconds", ms / 1000)
    } else if exact && ms > 0 {
        text.arg("ms", ms)
    } else {
        text.arg("under", "gpo.duration.under_second")
    }
}

fn system_ms(event: &Event) -> Option<u64> {
    event.data.get("ProcessingTimeInMilliseconds")?.parse().ok()
}

/// How a startup or logon ran (5340 `PolicyApplicationMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunMode {
    Sync,
    Async,
    Unknown,
}

impl RunMode {
    fn text_key(self) -> &'static str {
        match self {
            Self::Sync => "gpo.duration.mode.sync",
            Self::Async => "gpo.duration.mode.async",
            Self::Unknown => "gpo.duration.mode.unknown",
        }
    }
}

/// One startup (computer) or logon (user) from the Operational log.
struct Run<'a> {
    scope: Scope,
    end: &'a Event,
    ms: u64,
    mode: RunMode,
    account: String,
}

impl Run<'_> {
    fn moment(&self) -> &'static str {
        match self.scope {
            Scope::Computer => "gpo.duration.moment.startup",
            Scope::User => "gpo.duration.moment.logon",
        }
    }
}

/// Startups and logons in `events` (Operational, newest first).
fn runs(events: &[Event]) -> Vec<Run<'_>> {
    let mut runs = Vec::new();
    for (i, end) in events.iter().enumerate() {
        let (scope, start_id) = match end.id {
            8000 | 7000 => (Scope::Computer, 4000),
            8001 | 7001 => (Scope::User, 4001),
            _ => continue,
        };
        let Some(seconds) = end
            .data
            .get("PolicyElaspedTimeInSeconds")
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        // Older events come after this one: its start is the first 4000
        // or 4001 there, and its mode the 5340 written with it. Both have
        // the same second, so their order is not relied on.
        let older = &events[i + 1..];
        let mode = older
            .iter()
            .find(|e| e.id == start_id)
            .and_then(|start| {
                older
                    .iter()
                    .filter(|e| e.id == 5340)
                    .filter(|e| (start.time..=start.time + MODE_WINDOW).contains(&e.time))
                    .min_by_key(|e| e.time - start.time)
            })
            .and_then(|e| e.data.get("PolicyApplicationMode"))
            .map_or(RunMode::Unknown, |m| match m.as_str() {
                "1" => RunMode::Sync,
                "2" => RunMode::Async,
                _ => RunMode::Unknown,
            });
        runs.push(Run {
            scope,
            end,
            ms: seconds * 1000,
            mode,
            account: end
                .data
                .get("PrincipalSamName")
                .cloned()
                .unwrap_or_default(),
        });
    }
    runs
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
        let since = clock.now - DAYS * 86_400;
        let system_filter = EventFilter {
            ids: vec![],
            providers: vec![PROVIDER.into()],
            since,
            max_events: MAX_EVENTS,
            max_level: None,
        };
        let operational_filter = EventFilter {
            ids: vec![4000, 4001, 5340, 7000, 7001, 8000, 8001],
            providers: vec![PROVIDER.into()],
            since,
            max_events: MAX_EVENTS,
            max_level: None,
        };
        let (system, operational) = tokio::join!(
            ctx.probes.events.read("System", &system_filter),
            ctx.probes.events.read(OPERATIONAL, &operational_filter),
        );
        let system = system.unwrap_or_default();

        let mut result_details = Vec::new();
        let mut known = false;
        for scope in [Scope::Computer, Scope::User] {
            let last = match state_key(ctx, scope).await {
                Ok(name) => match last_processing(ctx, &name).await {
                    Ok(last) => last,
                    Err(err) if scope == Scope::Computer => {
                        return probe_failed(self.id(), self.category(), &err);
                    }
                    Err(_) => None,
                },
                Err(_) => None,
            };
            if let Some(p) = last {
                known = true;
                result_details.push((
                    took(
                        key("detail.last")
                            .arg("scope", scope.text_key())
                            .arg("when", clock.local_text(p.end_seconds())),
                        p.duration_ms(),
                        true,
                    ),
                    p.duration_ms().to_string(),
                ));
            }
            let slowest = system
                .iter()
                .filter(|e| scope_of(e, user_sid.as_deref()) == Some(Some(scope)))
                .filter_map(|e| Some((e, system_ms(e)?)))
                .max_by_key(|(_, ms)| *ms);
            if let Some((event, ms)) = slowest {
                known = true;
                if last.is_none_or(|p| ms > p.duration_ms()) {
                    result_details.push((
                        took(
                            key("detail.slowest")
                                .arg("scope", scope.text_key())
                                .arg("when", clock.local_text(event.time)),
                            ms,
                            true,
                        ),
                        ms.to_string(),
                    ));
                }
            }
        }

        let mut findings = Vec::new();
        let longest_foreground = match &operational {
            Ok(events) => {
                let runs = runs(events);
                // The newest of each moment as a detail, the slowest
                // synchronous one judged.
                for scope in [Scope::Computer, Scope::User] {
                    let of_scope = || runs.iter().filter(move |r| r.scope == scope);
                    if let Some(newest) = of_scope().next() {
                        result_details.push((
                            took(
                                key("detail.foreground")
                                    .arg("moment", newest.moment())
                                    .arg("account", &newest.account)
                                    .arg("when", clock.local_text(newest.end.time))
                                    .arg("mode", newest.mode.text_key()),
                                newest.ms,
                                false,
                            ),
                            newest.ms.to_string(),
                        ));
                    }
                    let slow = of_scope()
                        .filter(|r| r.mode == RunMode::Sync && r.ms >= SLOW_MS)
                        .max_by_key(|r| r.ms);
                    if let Some(run) = slow {
                        findings.push(
                            Finding::new(
                                Severity::Warning,
                                key("slow.title").arg("moment", run.moment()),
                                key("slow.what")
                                    .arg("moment", run.moment())
                                    .arg("account", &run.account)
                                    .arg("seconds", run.ms / 1000)
                                    .arg("when", clock.local_text(run.end.time)),
                            )
                            .cause(key("slow.cause"))
                            .step(key("step.other_tests"))
                            .step(key("step.operational"))
                            .tech(key("tech.event"), format!("{OPERATIONAL} {}", run.end.id))
                            .tech(key("tech.ms"), run.ms.to_string()),
                        );
                    }
                }
                Some(runs.iter().map(|r| r.ms).max())
            }
            Err(ProbeError::AccessDenied) => {
                result_details.push((key("detail.needs_admin"), String::new()));
                None
            }
            Err(err) => {
                result_details.push((Text::new("gpo.operational.failed"), err.to_string()));
                None
            }
        };

        let summary = if !findings.is_empty() {
            key("summary_slow")
        } else {
            match longest_foreground {
                Some(Some(ms)) => took(key("summary"), ms, false),
                Some(None) => key("summary_no_logon").arg("days", DAYS),
                None if known => key("summary_needs_admin"),
                None => key("summary_none").arg("days", DAYS),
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
    use pcdiag_core::locale::Catalog;

    use super::*;
    use crate::common::testing::run_with;
    use crate::gpo::testing::{LAB_NO_FS01, LAB_OK, as_plain_user, in_domain, lab_with};

    fn lines(r: &CheckResult) -> Vec<String> {
        let catalog = Catalog::polish();
        r.details()
            .iter()
            .map(|d| catalog.render(&d.label))
            .collect()
    }

    fn summary(r: &CheckResult) -> String {
        Catalog::polish().render(r.summary())
    }

    fn no_fs01_with(edit: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut json: serde_json::Value = serde_json::from_str(LAB_NO_FS01).unwrap();
        edit(&mut json);
        json.to_string()
    }

    #[tokio::test]
    async fn lab_without_logons() {
        // 2026-12-19: only gpupdate and background runs, no startup or
        // logon in the Operational log.
        let r = run_with(&Duration, LAB_OK, in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "gpo.duration.summary_no_logon");
        assert_eq!(
            lines(&r),
            [
                "komputer: ostatnio 2026-12-19 19:17, trwało 287 ms",
                "komputer: najdłużej 42 s (2026-12-19 18:59)",
                "użytkownik: ostatnio 2026-12-19 19:17, trwało 74 ms",
                "użytkownik: najdłużej 42 s (2026-12-19 18:59)",
            ]
        );
    }

    #[tokio::test]
    async fn lab_logon_of_a_nowak() {
        // 2026-12-21 17:28: asynchronous logon, 10 s (Drive Maps waited
        // for the missing fs01), written only to the Operational log.
        let r = run_with(&Duration, LAB_NO_FS01, in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(
            summary(&r),
            "Uruchamianie i logowanie: zasady grupy trwały najdłużej 10 s"
        );
        let lines = lines(&r);
        for line in [
            "użytkownik: ostatnio 2026-12-21 17:29, trwało 10 s",
            "logowanie (FIRMA\\a.nowak): 2026-12-21 17:29, trwało 10 s, asynchronicznie: pulpit pojawił się wcześniej",
        ] {
            assert!(lines.contains(&line.to_owned()), "{lines:#?}");
        }
    }

    #[tokio::test]
    async fn plain_user_is_told_logons_need_an_administrator() {
        let r = run_with(&Duration, &no_fs01_with(as_plain_user), in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "gpo.duration.summary_needs_admin");
        assert_eq!(
            r.details().last().unwrap().label.key,
            "gpo.duration.detail.needs_admin"
        );
        // The registry still gives the last run.
        let lines = lines(&r);
        assert!(
            lines.contains(&"użytkownik: ostatnio 2026-12-21 17:29, trwało 10 s".to_owned()),
            "{lines:#?}"
        );
    }

    /// A logon of a.nowak as Windows logs it (4001, 5340, 8001 or 7001).
    fn logon(json: &mut serde_json::Value, mode: &str, end_id: u32, seconds: &str) {
        let op = |id: u32, time: &str, data: serde_json::Value| {
            serde_json::json!({"log": OPERATIONAL, "provider": PROVIDER, "id": id, "level": 4,
                               "time": time, "user": "S-1-5-18", "data": data})
        };
        let events = json["events"].as_array_mut().unwrap();
        events.push(op(
            4001,
            "2026-12-19T07:58:00Z",
            serde_json::json!({"PrincipalSamName": "FIRMA\\a.nowak", "IsMachine": "0"}),
        ));
        events.push(op(
            5340,
            "2026-12-19T07:58:00Z",
            serde_json::json!({"PolicyApplicationMode": mode}),
        ));
        events.push(op(
            end_id,
            "2026-12-19T07:58:47Z",
            serde_json::json!({"PolicyElaspedTimeInSeconds": seconds, "ErrorCode": "0",
                               "PrincipalSamName": "FIRMA\\a.nowak", "IsMachine": "0"}),
        ));
    }

    #[tokio::test]
    async fn slow_synchronous_logon_is_a_warning() {
        let r = run_with(
            &Duration,
            &lab_with(|j| logon(j, "1", 8001, "47")),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        let f = &r.findings()[0];
        assert_eq!(f.title.get("moment"), Some("gpo.duration.moment.logon"));
        assert_eq!(f.what.get("seconds"), Some("47"));
        assert_eq!(f.what.get("account"), Some("FIRMA\\a.nowak"));
        assert_eq!(f.what.get("when"), Some("2026-12-19 08:58"));
    }

    #[tokio::test]
    async fn slow_failed_synchronous_logon_is_a_warning_too() {
        let r = run_with(
            &Duration,
            &lab_with(|j| logon(j, "1", 7001, "62")),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings()[0].what.get("seconds"), Some("62"));
    }

    #[tokio::test]
    async fn slow_asynchronous_logon_is_only_shown() {
        // The desktop came first; the user did not wait for it.
        let r = run_with(
            &Duration,
            &lab_with(|j| logon(j, "2", 8001, "47")),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(
            summary(&r),
            "Uruchamianie i logowanie: zasady grupy trwały najdłużej 47 s"
        );
    }

    #[tokio::test]
    async fn logon_under_a_second_is_not_zero_seconds() {
        let r = run_with(
            &Duration,
            &lab_with(|j| logon(j, "1", 8001, "0")),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(
            summary(&r),
            "Uruchamianie i logowanie: zasady grupy trwały krócej niż sekundę"
        );
    }
}
