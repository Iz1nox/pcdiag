//! `updates.status`: when updates were last installed and whether the
//! Windows Update service may run (PLAN.md section 4).
//!
//! The date comes first from the servicing stack (CBS): the newest
//! installed (`CurrentState` 112) `Package_for_RollupFix` under
//! `Component Based Servicing\Packages`, with its `InstallTimeHigh/Low`
//! FILETIME (UTC). That is the monthly cumulative update, readable by a
//! standard user, and needs no network. `Win32_QuickFixEngineering` is
//! only the fallback: it looks up the accounts that installed each hotfix,
//! so on a domain computer away from its controller it took 24.6 s (lab).
//! The Windows Update history does not help: an install image's updates
//! are not in it.
//!
//! `Win32_QuickFixEngineering.InstalledOn` is `M/D/YYYY` (also on a
//! Polish system), on old systems sometimes a hexadecimal FILETIME.
//! "Now" is `Win32_OperatingSystem.LocalDateTime`, so tests need no clock.
//! Windows gets updates monthly: 45 days without one means at least one
//! month was missed (warning), 90 days a failure.
//!
//! The service normally is "Manual" and starts on demand, so only
//! "Disabled" is a problem.

use async_trait::async_trait;
use pcdiag_core::probe::{Hive, RegValue};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{cim_datetime_seconds, date_text, days_from_civil, probe_failed};

const HOTFIX_QUERY: &str = "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering";
const NOW_QUERY: &str = "SELECT LocalDateTime FROM Win32_OperatingSystem";
const SERVICE_QUERY: &str = "SELECT State, StartMode FROM Win32_Service WHERE Name = 'wuauserv'";

const CBS_PACKAGES: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
const ROLLUP_PREFIX: &str = "package_for_rollupfix~";
/// `CurrentState` of an installed package.
const CBS_INSTALLED: u32 = 112;

const WARN_DAYS: i64 = 45;
const FAIL_DAYS: i64 = 90;

pub struct UpdatesStatus;

fn key(suffix: &str) -> Text {
    Text::new(format!("updates.status.{suffix}"))
}

/// Days since 1970 of an `InstalledOn` value.
fn installed_day(value: &str) -> Option<i64> {
    let value = value.trim();
    if let Some((month, rest)) = value.split_once('/') {
        let (day, year) = rest.split_once('/')?;
        let (y, m, d) = (year.parse().ok()?, month.parse().ok()?, day.parse().ok()?);
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            return None;
        }
        return Some(days_from_civil(y, m, d));
    }
    // FILETIME: 100 ns since 1601-01-01.
    let ticks = u64::from_str_radix(value, 16).ok()?;
    let seconds = i64::try_from(ticks / 10_000_000).ok()? - 11_644_473_600;
    Some(seconds.div_euclid(86_400))
}

/// Where the date came from.
enum Latest {
    /// Cumulative update: build such as `26100.9457`, package name.
    Rollup { build: String, package: String },
    /// Hotfix ID from WMI.
    Hotfix(String),
}

/// Days since 1970 of a FILETIME (100 ns since 1601-01-01, UTC).
fn filetime_day(ticks: u64) -> Option<i64> {
    let seconds = i64::try_from(ticks / 10_000_000).ok()? - 11_644_473_600;
    Some(seconds.div_euclid(86_400))
}

/// Newest installed cumulative update in the CBS package list.
async fn latest_rollup(ctx: &Ctx) -> Option<(i64, Latest)> {
    let reg = &ctx.probes.registry;
    let packages = reg.subkeys(Hive::LocalMachine, CBS_PACKAGES).await.ok()?;
    let mut latest: Option<(i64, Latest)> = None;
    for package in packages
        .into_iter()
        .filter(|p| p.to_ascii_lowercase().starts_with(ROLLUP_PREFIX))
    {
        let path = format!(r"{CBS_PACKAGES}\{package}");
        let Ok(Some(values)) = reg.values(Hive::LocalMachine, &path).await else {
            continue;
        };
        let dword = |name: &str| {
            values.iter().find_map(|(n, v)| match v {
                RegValue::Dword(d) if n.eq_ignore_ascii_case(name) => Some(*d),
                _ => None,
            })
        };
        if dword("CurrentState") != Some(CBS_INSTALLED) {
            continue;
        }
        let (Some(high), Some(low)) = (dword("InstallTimeHigh"), dword("InstallTimeLow")) else {
            continue;
        };
        let Some(day) = filetime_day((u64::from(high) << 32) | u64::from(low)) else {
            continue;
        };
        if latest.as_ref().is_some_and(|(d, _)| *d >= day) {
            continue;
        }
        // "...~~26100.9457.1.0" -> "26100.9457".
        let version = package.rsplit('~').next().unwrap_or_default();
        let build = version.split('.').take(2).collect::<Vec<_>>().join(".");
        latest = Some((day, Latest::Rollup { build, package }));
    }
    latest
}

#[async_trait]
impl Check for UpdatesStatus {
    fn id(&self) -> CheckId {
        CheckId::new("updates.status")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Updates
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let wmi = &ctx.probes.wmi;
        let latest = match latest_rollup(ctx).await {
            Some(latest) => Some(latest),
            None => {
                let hotfixes = match wmi.query(r"root\cimv2", HOTFIX_QUERY).await {
                    Ok(rows) => rows,
                    Err(err) => return probe_failed(self.id(), self.category(), &err),
                };
                hotfixes
                    .iter()
                    .filter_map(|r| {
                        let day = installed_day(r.get("InstalledOn")?.as_str()?)?;
                        Some((
                            day,
                            r.get("HotFixID")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_owned(),
                        ))
                    })
                    .max()
                    .map(|(day, hotfix)| (day, Latest::Hotfix(hotfix)))
            }
        };
        let today = wmi
            .query(r"root\cimv2", NOW_QUERY)
            .await
            .ok()
            .and_then(|rows| rows.into_iter().next())
            .and_then(|r| {
                r.get("LocalDateTime")?
                    .as_str()
                    .and_then(cim_datetime_seconds)
            })
            .map(|s| s.div_euclid(86_400));
        let service = wmi
            .query(r"root\cimv2", SERVICE_QUERY)
            .await
            .ok()
            .and_then(|r| r.into_iter().next());
        let start_mode = service
            .as_ref()
            .and_then(|r| r.get("StartMode")?.as_str().map(str::to_owned))
            .unwrap_or_default();

        let mut findings = Vec::new();
        let mut result_details = Vec::new();
        if start_mode.eq_ignore_ascii_case("Disabled") {
            findings.push(
                Finding::new(
                    Severity::Fail,
                    key("service_off.title"),
                    key("service_off.what"),
                )
                .cause(key("service_off.cause"))
                .step(key("step.ask_admin"))
                .step(key("step.services"))
                .tech(key("tech.start_mode"), start_mode.clone()),
            );
        }
        let summary = match (latest, today) {
            (Some((day, source)), Some(today)) => {
                let age = (today - day).max(0);
                let (detail, tech, value) = match source {
                    Latest::Rollup { build, package } => (
                        key("detail.latest_rollup")
                            .arg("build", &build)
                            .arg("date", date_text(day)),
                        key("tech.rollup"),
                        package,
                    ),
                    Latest::Hotfix(hotfix) => (
                        key("detail.latest")
                            .arg("hotfix", &hotfix)
                            .arg("date", date_text(day)),
                        key("tech.hotfix"),
                        hotfix,
                    ),
                };
                if age > WARN_DAYS {
                    let severity = if age > FAIL_DAYS {
                        Severity::Fail
                    } else {
                        Severity::Warning
                    };
                    findings.push(
                        Finding::new(
                            severity,
                            key("old.title"),
                            key("old.what").arg("days", age).arg("date", date_text(day)),
                        )
                        .cause(key("old.cause"))
                        .step(key("step.check_updates"))
                        .step(key("step.restart"))
                        .tech(tech, value.clone()),
                    );
                }
                result_details.push((detail, value));
                key("summary").arg("days", age).arg("date", date_text(day))
            }
            _ => {
                findings.push(
                    Finding::new(Severity::Warning, key("unknown.title"), key("unknown.what"))
                        .cause(key("unknown.cause"))
                        .step(key("step.check_updates")),
                );
                key("summary_unknown")
            }
        };
        if !start_mode.is_empty() {
            let state = service
                .as_ref()
                .and_then(|r| r.get("State")?.as_str().map(str::to_owned))
                .unwrap_or_default();
            result_details.push((
                key("detail.service")
                    .arg(
                        "state",
                        format!("service.state.{}", state.to_ascii_lowercase()),
                    )
                    .arg(
                        "start_mode",
                        format!("service.start.{}", start_mode.to_ascii_lowercase()),
                    ),
                state,
            ));
        }
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (label, value) in result_details {
            result = result.detail(label, value);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::mock::MockMachine;
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::run_on;

    fn machine(installed: &[&str], now: &str, start_mode: &str) -> String {
        let rows: Vec<String> = installed
            .iter()
            .enumerate()
            .map(|(i, d)| format!(r#"{{"HotFixID": "KB500000{i}", "InstalledOn": "{d}"}}"#))
            .collect();
        format!(
            r#"{{"wmi": [
                {{"namespace": "root\\cimv2", "query": "{HOTFIX_QUERY}", "rows": [{}]}},
                {{"namespace": "root\\cimv2", "query": "{NOW_QUERY}", "rows": [{{"LocalDateTime": "{now}"}}]}},
                {{"namespace": "root\\cimv2", "query": "{SERVICE_QUERY}",
                  "rows": [{{"State": "Stopped", "StartMode": "{start_mode}"}}]}}]}}"#,
            rows.join(",")
        )
    }

    #[test]
    fn install_dates() {
        assert_eq!(
            installed_day("12/15/2026").map(date_text).as_deref(),
            Some("2026-12-15")
        );
        assert_eq!(
            installed_day("2/29/2024").map(date_text).as_deref(),
            Some("2024-02-29")
        );
        // FILETIME of 2010-11-10 00:00 UTC.
        assert_eq!(
            installed_day("01cb806a37b9c000").map(date_text).as_deref(),
            Some("2010-11-10")
        );
        assert_eq!(installed_day(""), None);
        assert_eq!(installed_day("13/1/2026"), None);
    }

    #[tokio::test]
    async fn recent_updates() {
        let r = run_on(
            &UpdatesStatus,
            include_str!("../../../../fixtures/updates/recent.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().get("date"), Some("2026-12-15"));
        assert_eq!(r.summary().get("days"), Some("2"));
        assert_eq!(r.details()[0].value, "KB5137299");
    }

    #[tokio::test]
    async fn age_thresholds() {
        let now = "20261217120000.000000+060";
        // 45 days: still fine; 46: warning; 91: failure.
        assert_eq!(
            run_on(&UpdatesStatus, &machine(&["11/2/2026"], now, "Manual"))
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(
            run_on(&UpdatesStatus, &machine(&["11/1/2026"], now, "Manual"))
                .await
                .status(),
            Status::Warning
        );
        assert_eq!(
            run_on(
                &UpdatesStatus,
                &machine(&["9/17/2026", "1/1/2020"], now, "Manual")
            )
            .await
            .status(),
            Status::Fail
        );
    }

    /// The lab client with its controller off: `Win32_QuickFixEngineering`
    /// took 24.6 s (it asks the controller about the accounts that
    /// installed each hotfix) and the check timed out. The servicing stack's
    /// own record of the cumulative update answers without the network.
    #[tokio::test]
    async fn cumulative_update_from_servicing_stack_without_wmi_hotfixes() {
        let mock =
            MockMachine::from_json(include_str!("../../../../fixtures/updates/cbs_rollup.json"))
                .unwrap();
        let r = UpdatesStatus
            .run(&Ctx::new(Environment::default(), mock.probes()))
            .await;
        // 26100.9457 is the newest installed one (112); 26100.9999 is
        // newer but not installed (5), 26100.8457 superseded (80).
        assert_eq!(r.summary().get("date"), Some("2026-09-13"));
        assert_eq!(r.summary().get("days"), Some("97"));
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.details()[0].label.get("build"), Some("26100.9457"));
        let calls = mock.calls();
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("Win32_QuickFixEngineering")),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn disabled_service_and_no_history() {
        let r = run_on(
            &UpdatesStatus,
            &machine(&[], "20261217120000.000000+060", "Disabled"),
        )
        .await;
        assert_eq!(r.status(), Status::Fail);
        let keys: Vec<&str> = r.findings().iter().map(|f| f.title.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "updates.status.service_off.title",
                "updates.status.unknown.title"
            ]
        );
    }
}
