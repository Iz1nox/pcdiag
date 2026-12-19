//! `stability.crashes`: blue screens and unexpected shutdowns in the last
//! 30 days (PLAN.md section 4).
//!
//! One incident leaves up to three events in the System log, written
//! within minutes of each other on the next boot:
//! - `Microsoft-Windows-Kernel-Power` 41: the system rebooted without a
//!   clean shutdown; `BugcheckCode` is non-zero after a blue screen;
//! - `EventLog` 6008: "the previous system shutdown was unexpected";
//! - `Microsoft-Windows-WER-SystemErrorReporting` 1001: a blue screen
//!   ("BugCheck"), `param1` holds the stop code.
//!
//! Events closer than [`INCIDENT_GAP`] are one incident. An incident with
//! a stop code is a blue screen (failure); without one it is a power loss,
//! a hard reset or a freeze (warning).
//!
//! Crash dumps in `%windir%\Minidump` from the same 30 days are counted
//! as a detail, for whoever analyses them; an unreadable folder just
//! leaves the detail out.

use async_trait::async_trait;
use pcdiag_core::probe::{Event, EventFilter, Folder};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{Clock, probe_failed};

const DAYS: i64 = 30;
const INCIDENT_GAP: i64 = 15 * 60;
const MAX_EVENTS: usize = 200;

const KERNEL_POWER: &str = "Microsoft-Windows-Kernel-Power";
const EVENT_LOG: &str = "EventLog";
const BUGCHECK: &str = "Microsoft-Windows-WER-SystemErrorReporting";

pub struct StabilityCrashes;

fn key(suffix: &str) -> Text {
    Text::new(format!("stability.crashes.{suffix}"))
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Incident {
    /// Time of the first event (UTC seconds).
    time: i64,
    /// Stop code such as `0x0000009f`, if it was a blue screen.
    stop_code: Option<String>,
}

/// Stop code of one event, if it reports a blue screen.
fn stop_code(event: &Event) -> Option<String> {
    let value = |name: &str| {
        event
            .data
            .get(name)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    };
    match (event.provider.as_str(), event.id) {
        (BUGCHECK, 1001) => {
            // "0x0000009f (0x0000000000000003, ...)": the code is the first word.
            let text = value("param1").or_else(|| value("1"))?;
            Some(text.split_whitespace().next()?.to_ascii_lowercase())
        }
        (KERNEL_POWER, 41) => {
            // Decimal; 0 means no blue screen.
            let code: u64 = value("BugcheckCode")?.parse().ok()?;
            (code != 0).then(|| format!("0x{code:08x}"))
        }
        _ => None,
    }
}

/// Groups events (any order) into incidents, oldest first.
fn incidents(mut events: Vec<Event>) -> Vec<Incident> {
    events.retain(|e| {
        matches!(
            (e.provider.as_str(), e.id),
            (KERNEL_POWER, 41) | (EVENT_LOG, 6008) | (BUGCHECK, 1001)
        )
    });
    events.sort_by_key(|e| e.time);
    let mut out: Vec<Incident> = Vec::new();
    let mut last = i64::MIN;
    for event in events {
        if out.is_empty() || event.time - last > INCIDENT_GAP {
            out.push(Incident {
                time: event.time,
                stop_code: None,
            });
        }
        last = event.time;
        let incident = out.last_mut().expect("pushed above");
        if let Some(code) = stop_code(&event) {
            // The BugCheck event's text code wins over Kernel-Power's number.
            if incident.stop_code.is_none() || event.id == 1001 {
                incident.stop_code = Some(code);
            }
        }
    }
    out
}

/// Number of `.dmp` files in `%windir%\Minidump` written since `since`,
/// with the folder; `None` when it cannot be read.
async fn recent_dumps(ctx: &Ctx, since: i64) -> Option<(usize, String)> {
    let windows = ctx.probes.fs.folder(Folder::Windows).await.ok()?;
    let folder = format!(r"{}\Minidump", windows.trim_end_matches('\\'));
    let entries = ctx
        .probes
        .fs
        .list_dir(&folder)
        .await
        .ok()?
        .unwrap_or_default();
    let count = entries
        .iter()
        .filter(|e| {
            !e.is_dir && e.modified >= since && e.name.to_ascii_lowercase().ends_with(".dmp")
        })
        .count();
    Some((count, folder))
}

#[async_trait]
impl Check for StabilityCrashes {
    fn id(&self) -> CheckId {
        CheckId::new("stability.crashes")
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
            ids: vec![41, 1001, 6008],
            providers: vec![KERNEL_POWER.into(), EVENT_LOG.into(), BUGCHECK.into()],
            since: clock.now - DAYS * 86_400,
            max_events: MAX_EVENTS,
            max_level: None,
        };
        let events = match ctx.probes.events.read("System", &filter).await {
            Ok(events) => events,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let incidents = incidents(events);
        let (blue, other): (Vec<&Incident>, Vec<&Incident>) =
            incidents.iter().partition(|i| i.stop_code.is_some());

        let mut findings = Vec::new();
        if let Some(latest) = blue.last() {
            let codes: Vec<&str> = blue.iter().filter_map(|i| i.stop_code.as_deref()).collect();
            findings.push(
                Finding::new(
                    Severity::Fail,
                    key("bsod.title"),
                    key("bsod.what")
                        .arg("count", blue.len())
                        .arg("days", DAYS)
                        .arg("latest", clock.local_text(latest.time)),
                )
                .cause(key("bsod.cause"))
                .step(key("step.updates"))
                .step(key("step.drivers"))
                .step(key("step.memory"))
                .tech(key("tech.stop_codes"), codes.join(", ")),
            );
        }
        if let Some(latest) = other.last() {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("unexpected.title"),
                    key("unexpected.what")
                        .arg("count", other.len())
                        .arg("days", DAYS)
                        .arg("latest", clock.local_text(latest.time)),
                )
                .cause(key("unexpected.cause"))
                .step(key("step.power"))
                .step(key("step.heat"))
                .step(key("step.shutdown")),
            );
        }
        let summary = if incidents.is_empty() {
            key("summary_ok").arg("days", DAYS)
        } else {
            key("summary")
                .arg("blue", blue.len())
                .arg("other", other.len())
                .arg("days", DAYS)
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        if let Some((count, folder)) = recent_dumps(ctx, filter.since).await {
            result = result.detail(key("detail.dumps").arg("count", count), folder);
        }
        for incident in incidents.iter().rev() {
            let label = match &incident.stop_code {
                Some(code) => key("detail.bsod")
                    .arg("time", clock.local_text(incident.time))
                    .arg("code", code),
                None => key("detail.unexpected").arg("time", clock.local_text(incident.time)),
            };
            result = result.detail(label, incident.stop_code.clone().unwrap_or_default());
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_on;

    const NOW: &str = "20261217120000.000000+060";

    fn machine(events: &str) -> String {
        format!(
            r#"{{"wmi": [{{"namespace": "root\\cimv2", "query": "{}", "rows": [{{"LocalDateTime": "{NOW}"}}]}}],
                "events": [{events}]}}"#,
            Clock::QUERY
        )
    }

    #[tokio::test]
    async fn quiet_month() {
        let r = run_on(
            &StabilityCrashes,
            include_str!("../../../../fixtures/stability/crashes_none.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().key, "stability.crashes.summary_ok");
    }

    #[tokio::test]
    async fn blue_screen_and_power_loss() {
        let r = run_on(
            &StabilityCrashes,
            include_str!("../../../../fixtures/stability/crashes_mixed.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.summary().get("blue"), Some("1"));
        assert_eq!(r.summary().get("other"), Some("1"));
        let bsod = &r.findings()[0];
        assert_eq!(bsod.severity, Severity::Fail);
        // BugCheck's text code wins over Kernel-Power's decimal 159.
        assert_eq!(bsod.tech[0].value, "0x0000009f");
        assert_eq!(bsod.what.get("latest"), Some("2026-12-10 21:15"));
        assert_eq!(r.findings()[1].severity, Severity::Warning);
        // Dumps of the last 30 days, then incidents newest first.
        assert_eq!(r.details()[0].label.get("count"), Some("1"));
        assert_eq!(r.details()[0].value, r"C:\Windows\Minidump");
        assert_eq!(r.details()[1].label.key, "stability.crashes.detail.bsod");
        assert_eq!(r.details()[2].label.get("time"), Some("2026-12-02 08:31"));
    }

    #[tokio::test]
    async fn kernel_power_code_alone_is_a_blue_screen() {
        let r = run_on(
            &StabilityCrashes,
            &machine(
                r#"{"log": "System", "provider": "Microsoft-Windows-Kernel-Power", "id": 41,
                    "time": "2026-12-15T10:00:00Z", "data": {"BugcheckCode": "209"}}"#,
            ),
        )
        .await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.findings()[0].tech[0].value, "0x000000d1");
    }

    #[tokio::test]
    async fn separate_incidents_and_foreign_events() {
        let r = run_on(
            &StabilityCrashes,
            &machine(
                r#"{"log": "System", "provider": "EventLog", "id": 6008, "time": "2026-12-15T10:00:00Z"},
                   {"log": "System", "provider": "EventLog", "id": 6008, "time": "2026-12-15T10:16:00Z"},
                   {"log": "System", "provider": "EventLog", "id": 41, "time": "2026-12-15T12:00:00Z"},
                   {"log": "System", "provider": "EventLog", "id": 6008, "time": "2026-11-01T10:00:00Z"}"#,
            ),
        )
        .await;
        // 16 minutes apart: two incidents; EventLog 41 is not Kernel-Power;
        // November is older than 30 days.
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.summary().get("other"), Some("2"));
    }

    #[tokio::test]
    async fn unreadable_log() {
        // No "events" section: the mock fails the read.
        let fixture = format!(
            r#"{{"wmi": [{{"namespace": "root\\cimv2", "query": "{}", "rows": [{{"LocalDateTime": "{NOW}"}}]}}]}}"#,
            Clock::QUERY
        );
        let r = run_on(&StabilityCrashes, &fixture).await;
        assert_eq!(r.status(), Status::Error);
    }
}
