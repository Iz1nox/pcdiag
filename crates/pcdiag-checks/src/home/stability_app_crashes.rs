//! `stability.app_crashes`: programs that crashed or hung most often in
//! the last 30 days (PLAN.md section 4).
//!
//! Application log, matched by provider and ID (other programs reuse ID
//! 1000; on the developer PC "HidHideWatchdog" logs dozens of
//! informational 1000s, and Winlogon has its own 1002):
//! - "Application Error" 1000: a crash; `AppName`, `ExceptionCode`,
//!   `ModuleName` (the faulting module);
//! - "Application Hang" 1002: the program stopped responding and was
//!   closed; `AppName`.
//!
//! An occasional crash is normal. A program that crashed or hung
//! [`WARN_COUNT`] times is a warning.

use std::collections::BTreeMap;

use async_trait::async_trait;
use pcdiag_core::probe::EventFilter;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{Clock, probe_failed};

const DAYS: i64 = 30;
const WARN_COUNT: usize = 3;
const MAX_EVENTS: usize = 500;
const LISTED: usize = 5;

const APP_ERROR: &str = "Application Error";
const APP_HANG: &str = "Application Hang";

pub struct StabilityAppCrashes;

fn key(suffix: &str) -> Text {
    Text::new(format!("stability.app_crashes.{suffix}"))
}

#[derive(Debug, Default)]
struct App {
    /// Name as the newest event wrote it.
    name: String,
    crashes: usize,
    hangs: usize,
    latest: i64,
    /// Faulting modules other than the program itself, newest first.
    modules: Vec<String>,
    codes: Vec<String>,
}

impl App {
    fn total(&self) -> usize {
        self.crashes + self.hangs
    }
}

#[async_trait]
impl Check for StabilityAppCrashes {
    fn id(&self) -> CheckId {
        CheckId::new("stability.app_crashes")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Stability
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let Some(clock) = Clock::read(ctx).await else {
            return CheckResult::error(self.id(), self.category(), Text::new("error.no_clock"));
        };
        let filter = EventFilter {
            ids: vec![1000, 1002],
            providers: vec![APP_ERROR.into(), APP_HANG.into()],
            since: clock.now - DAYS * 86_400,
            max_events: MAX_EVENTS,
            max_level: None,
        };
        let events = match ctx.probes.events.read("Application", &filter).await {
            Ok(events) => events,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };

        // Newest first, so the first event of an app sets its name.
        let mut apps: BTreeMap<String, App> = BTreeMap::new();
        for event in &events {
            let crash = match (event.provider.as_str(), event.id) {
                (APP_ERROR, 1000) => true,
                (APP_HANG, 1002) => false,
                _ => continue,
            };
            let Some(name) = event
                .data
                .get("AppName")
                .map(|n| n.trim())
                .filter(|n| !n.is_empty())
            else {
                continue;
            };
            let app = apps.entry(name.to_lowercase()).or_insert_with(|| App {
                name: name.to_owned(),
                latest: event.time,
                ..App::default()
            });
            app.latest = app.latest.max(event.time);
            if crash {
                app.crashes += 1;
                let remember = |list: &mut Vec<String>, value: Option<&String>| {
                    if let Some(v) = value.map(|v| v.trim()).filter(|v| !v.is_empty())
                        && !list.iter().any(|known| known.eq_ignore_ascii_case(v))
                    {
                        list.push(v.to_owned());
                    }
                };
                let module = event
                    .data
                    .get("ModuleName")
                    .filter(|m| !m.trim().eq_ignore_ascii_case(name));
                remember(&mut app.modules, module);
                remember(&mut app.codes, event.data.get("ExceptionCode"));
            } else {
                app.hangs += 1;
            }
        }
        let mut apps: Vec<App> = apps.into_values().collect();
        apps.sort_by(|a, b| b.total().cmp(&a.total()).then(b.latest.cmp(&a.latest)));

        let findings: Vec<Finding> = apps
            .iter()
            .filter(|app| app.total() >= WARN_COUNT)
            .map(|app| {
                let mut finding = Finding::new(
                    Severity::Warning,
                    key("often.title").arg("app", &app.name),
                    key("often.what")
                        .arg("app", &app.name)
                        .arg("crashes", app.crashes)
                        .arg("hangs", app.hangs)
                        .arg("days", DAYS)
                        .arg("latest", clock.local_text(app.latest)),
                )
                .cause(if app.modules.is_empty() {
                    key("often.cause")
                } else {
                    key("often.cause_module")
                })
                .step(key("step.update"))
                .step(key("step.repair"))
                .step(key("step.vendor"));
                if !app.modules.is_empty() {
                    finding = finding.tech(key("tech.modules"), app.modules.join(", "));
                }
                if !app.codes.is_empty() {
                    finding = finding.tech(key("tech.codes"), app.codes.join(", "));
                }
                finding
            })
            .collect();

        let summary = match apps.first() {
            None => key("summary_ok").arg("days", DAYS),
            Some(top) => key("summary")
                .arg("count", apps.len())
                .arg("days", DAYS)
                .arg("app", &top.name)
                .arg("times", top.total()),
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for app in apps.iter().take(LISTED) {
            result = result.detail(
                key("detail.app")
                    .arg("app", &app.name)
                    .arg("crashes", app.crashes)
                    .arg("hangs", app.hangs)
                    .arg("latest", clock.local_text(app.latest)),
                app.total().to_string(),
            );
        }
        if apps.len() > LISTED {
            result = result.detail(
                key("detail.more").arg("count", apps.len() - LISTED),
                String::new(),
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_on;

    #[tokio::test]
    async fn frequent_crashes_are_a_warning() {
        let r = run_on(
            &StabilityAppCrashes,
            include_str!("../../../../fixtures/stability/app_crashes.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Warning, "{:?}", r.findings());
        // Example.exe: 2 crashes + 1 hang (names differ in case only);
        // the HidHideWatchdog 1000 and Winlogon 1002 do not count.
        assert_eq!(r.findings().len(), 1);
        let f = &r.findings()[0];
        assert_eq!(f.title.get("app"), Some("Example.exe"));
        assert_eq!(
            (f.what.get("crashes"), f.what.get("hangs")),
            (Some("2"), Some("1"))
        );
        assert_eq!(f.what.get("latest"), Some("2026-12-16 19:02"));
        // The program's own module is not listed as the culprit.
        assert_eq!(f.tech[0].value, "ntdll.dll");
        assert_eq!(f.tech[1].value, "c0000005, c0000409");
        assert_eq!(r.summary().get("count"), Some("2"));
        assert_eq!(r.details()[1].label.get("app"), Some("Viewer.exe"));
    }

    #[tokio::test]
    async fn no_crashes() {
        let fixture = include_str!("../../../../fixtures/stability/app_crashes.json");
        let start = fixture.find(r#""events""#).unwrap();
        let quiet = format!("{}\"events\": []\n}}\n", &fixture[..start]);
        let r = run_on(&StabilityAppCrashes, &quiet).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "stability.app_crashes.summary_ok");
    }
}
