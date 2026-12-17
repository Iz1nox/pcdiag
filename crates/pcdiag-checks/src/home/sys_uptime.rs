//! `sys.uptime`: time since the last real start (PLAN.md section 4).
//! Over 14 days → suggest a restart.
//!
//! With fast startup (the Windows default), "Shut down" hibernates the
//! kernel and does not reset this time: only "Restart" does. That is why
//! people who switch the computer off every day still see weeks here, and
//! why the finding says "Restart" explicitly.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{cim_datetime_seconds, probe_failed};

const NAMESPACE: &str = r"root\cimv2";
const QUERY: &str = "SELECT LastBootUpTime, LocalDateTime FROM Win32_OperatingSystem";

/// 14 days.
pub const RESTART_AFTER_SECONDS: i64 = 14 * 86_400;

pub struct SysUptime;

fn key(suffix: &str) -> Text {
    Text::new(format!("sys.uptime.{suffix}"))
}

#[async_trait]
impl Check for SysUptime {
    fn id(&self) -> CheckId {
        CheckId::new("sys.uptime")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::System
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let rows = match ctx.probes.wmi.query(NAMESPACE, QUERY).await {
            Ok(rows) => rows,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let time = |name: &str| {
            rows.first()
                .and_then(|r| r.get(name))
                .and_then(|v| v.as_str())
                .and_then(cim_datetime_seconds)
        };
        let (Some(boot), Some(now)) = (time("LastBootUpTime"), time("LocalDateTime")) else {
            return CheckResult::error(
                self.id(),
                self.category(),
                Text::new("error.probe").arg("detail", "Win32_OperatingSystem: no boot time"),
            );
        };
        let seconds = (now - boot).max(0);
        let mut findings = Vec::new();
        if seconds > RESTART_AFTER_SECONDS {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("long.title").arg("days", seconds / 86_400),
                    key("long.what").arg("seconds", seconds),
                )
                .cause(key("long.cause"))
                .step(key("step.restart"))
                .step(key("step.fast_startup")),
            );
        }
        CheckResult::evaluated(
            self.id(),
            self.category(),
            key("summary").arg("seconds", seconds),
            findings,
        )
        .detail(
            Text::new("detail.uptime").arg("seconds", seconds),
            seconds.to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_on;

    fn machine(boot: &str, now: &str) -> String {
        format!(
            r#"{{"wmi": [{{"namespace": "root\\cimv2", "query": "{QUERY}",
                "rows": [{{"LastBootUpTime": "{boot}", "LocalDateTime": "{now}"}}]}}]}}"#
        )
    }

    #[tokio::test]
    async fn short_uptime_is_fine() {
        let r = run_on(
            &SysUptime,
            include_str!("../../../../fixtures/system/uptime_3_days.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().get("seconds"), Some("268800"));
    }

    #[tokio::test]
    async fn over_two_weeks_suggests_a_restart() {
        let r = run_on(
            &SysUptime,
            include_str!("../../../../fixtures/system/uptime_40_days.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings()[0].title.get("days"), Some("40"));
    }

    #[tokio::test]
    async fn exactly_fourteen_days_is_still_fine() {
        let r = run_on(
            &SysUptime,
            &machine("20261201120000.000000+060", "20261215120000.000000+060"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        let r = run_on(
            &SysUptime,
            &machine("20261201120000.000000+060", "20261215120001.000000+060"),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
    }

    #[tokio::test]
    async fn missing_boot_time_is_an_error() {
        let r = run_on(&SysUptime, &machine("", "20261215120000.000000+060")).await;
        assert_eq!(r.status(), Status::Error);
    }
}
