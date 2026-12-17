//! `power.battery`: battery wear, full charge capacity against the
//! design capacity (PLAN.md section 4).
//!
//! `Win32_Battery` tells whether there is a battery at all (a desktop
//! has none: the check is skipped). The capacities come from `root\wmi`:
//! `BatteryStaticData.DesignedCapacity` and
//! `BatteryFullChargedCapacity.FullChargedCapacity` (mWh), matched by
//! `InstanceName`. On a computer without a battery these classes do not
//! even exist (WBEM_E_INVALID_CLASS on the developer PC).
//!
//! Health under 60% → warning (noticeably shorter work on battery),
//! under 30% → failure (the battery is nearly useless).

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{percent_text, probe_failed};

const BATTERY_QUERY: &str = "SELECT Name, EstimatedChargeRemaining FROM Win32_Battery";
const DESIGN_QUERY: &str = "SELECT InstanceName, DesignedCapacity FROM BatteryStaticData";
const FULL_QUERY: &str = "SELECT InstanceName, FullChargedCapacity FROM BatteryFullChargedCapacity";

const WARN_PERCENT: u64 = 60;
const FAIL_PERCENT: u64 = 30;

pub struct PowerBattery;

fn key(suffix: &str) -> Text {
    Text::new(format!("power.battery.{suffix}"))
}

#[async_trait]
impl Check for PowerBattery {
    fn id(&self) -> CheckId {
        CheckId::new("power.battery")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Power
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let wmi = &ctx.probes.wmi;
        let batteries = match wmi.query(r"root\cimv2", BATTERY_QUERY).await {
            Ok(rows) => rows,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        if batteries.is_empty() {
            return CheckResult::skipped(self.id(), self.category(), Text::new("skip.no_battery"));
        }
        let capacities = |query: &'static str, field: &'static str| async move {
            wmi.query(r"root\wmi", query)
                .await
                .map(|rows| {
                    rows.iter()
                        .filter_map(|r| {
                            let instance = r.get("InstanceName")?.as_str()?.to_owned();
                            Some((instance, r.get(field)?.as_u64()?))
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        let design = capacities(DESIGN_QUERY, "DesignedCapacity").await;
        let full = capacities(FULL_QUERY, "FullChargedCapacity").await;

        let mut findings = Vec::new();
        let mut details = Vec::new();
        let mut worst: Option<(u64, u64)> = None;
        for (instance, designed) in &design {
            let Some((_, full)) = full.iter().find(|(i, _)| i == instance) else {
                continue;
            };
            if *designed == 0 {
                continue;
            }
            let (full, designed) = (*full, *designed);
            let percent = percent_text(full, designed);
            details.push((
                key("detail.capacity")
                    .arg("full_mwh", full)
                    .arg("design_mwh", designed)
                    .arg("percent", &percent),
                instance.clone(),
            ));
            let below =
                |limit: u64| u128::from(full) * 100 < u128::from(designed) * u128::from(limit);
            let severity = if below(FAIL_PERCENT) {
                Some(Severity::Fail)
            } else if below(WARN_PERCENT) {
                Some(Severity::Warning)
            } else {
                None
            };
            if let Some(severity) = severity {
                findings.push(
                    Finding::new(
                        severity,
                        key("worn.title"),
                        key("worn.what").arg("percent", &percent),
                    )
                    .cause(key("worn.cause"))
                    .step(key("step.replace"))
                    .step(key("step.report"))
                    .tech(key("tech.full"), full.to_string())
                    .tech(key("tech.design"), designed.to_string()),
                );
            }
            if worst.is_none_or(|(f, d)| {
                u128::from(full) * u128::from(d) < u128::from(f) * u128::from(designed)
            }) {
                worst = Some((full, designed));
            }
        }
        if let Some(charge) = batteries[0]
            .get("EstimatedChargeRemaining")
            .and_then(|v| v.as_u64())
        {
            details.insert(
                0,
                (
                    key("detail.charge").arg("percent", charge),
                    charge.to_string(),
                ),
            );
        }
        let summary = match worst {
            Some((full, designed)) => key("summary").arg("percent", percent_text(full, designed)),
            None => {
                details.push((key("detail.no_capacity"), String::new()));
                key("summary_unknown")
            }
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (label, value) in details {
            result = result.detail(label, value);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_on;

    fn laptop(design: u64, full: u64) -> String {
        format!(
            r#"{{"wmi": [
                {{"namespace": "root\\cimv2", "query": "{BATTERY_QUERY}",
                  "rows": [{{"Name": "Example Battery", "EstimatedChargeRemaining": 80}}]}},
                {{"namespace": "root\\wmi", "query": "{DESIGN_QUERY}",
                  "rows": [{{"InstanceName": "ACPI\\PNP0C0A\\1_0", "DesignedCapacity": {design}}}]}},
                {{"namespace": "root\\wmi", "query": "{FULL_QUERY}",
                  "rows": [{{"InstanceName": "ACPI\\PNP0C0A\\1_0", "FullChargedCapacity": {full}}}]}}]}}"#
        )
    }

    #[tokio::test]
    async fn desktop_without_battery_is_skipped() {
        let r = run_on(
            &PowerBattery,
            include_str!("../../../../fixtures/power/no_battery.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Skipped);
        assert_eq!(r.summary().key, "skip.no_battery");
    }

    #[tokio::test]
    async fn worn_battery_thresholds() {
        let r = run_on(
            &PowerBattery,
            include_str!("../../../../fixtures/power/battery_worn.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.summary().get("percent"), Some("52.0"));
        assert_eq!(r.details()[0].label.get("percent"), Some("64"));
        assert_eq!(
            run_on(&PowerBattery, &laptop(50_000, 30_000))
                .await
                .status(),
            Status::Ok
        );
        assert_eq!(
            run_on(&PowerBattery, &laptop(50_000, 29_999))
                .await
                .status(),
            Status::Warning
        );
        assert_eq!(
            run_on(&PowerBattery, &laptop(50_000, 14_999))
                .await
                .status(),
            Status::Fail
        );
    }

    #[tokio::test]
    async fn capacities_unavailable() {
        let r = run_on(
            &PowerBattery,
            &format!(
                r#"{{"wmi": [
                    {{"namespace": "root\\cimv2", "query": "{BATTERY_QUERY}", "rows": [{{"Name": "B", "EstimatedChargeRemaining": 50}}]}},
                    {{"namespace": "root\\wmi", "query": "{DESIGN_QUERY}", "error": {{"kind": "access_denied"}}}},
                    {{"namespace": "root\\wmi", "query": "{FULL_QUERY}", "error": {{"kind": "access_denied"}}}}]}}"#
            ),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "power.battery.summary_unknown");
    }
}
