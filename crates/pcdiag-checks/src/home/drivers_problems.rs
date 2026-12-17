//! `drivers.problems`: devices with a problem code, the yellow
//! exclamation mark of Device Manager (PLAN.md section 4).
//!
//! `Win32_PnPEntity.ConfigManagerErrorCode` is the Device Manager code.
//! Code 22 (disabled by the user) and 45 (device not connected, e.g. a
//! USB stick used once) are choices or history, not faults: they are
//! listed as details only.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, FixId, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::probe_failed;

const NAMESPACE: &str = r"root\cimv2";
const QUERY: &str = "SELECT Name, PNPClass, ConfigManagerErrorCode, DeviceID FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0";

const DISABLED: u64 = 22;
const NOT_CONNECTED: u64 = 45;
/// Codes with their own explanation in the catalog (`drivers.code.<n>`).
const EXPLAINED: [u64; 15] = [1, 3, 10, 12, 14, 18, 19, 24, 28, 31, 32, 37, 39, 43, 52];

pub struct DriversProblems;

fn key(suffix: &str) -> Text {
    Text::new(format!("drivers.problems.{suffix}"))
}

#[async_trait]
impl Check for DriversProblems {
    fn id(&self) -> CheckId {
        CheckId::new("drivers.problems")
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
        let mut findings = Vec::new();
        let mut details = Vec::new();
        for row in &rows {
            let Some(code) = row.get("ConfigManagerErrorCode").and_then(|v| v.as_u64()) else {
                continue;
            };
            let field = |name: &str| {
                row.get(name)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned()
            };
            let device_id = field("DeviceID");
            let name = Some(field("Name"))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| device_id.clone());
            if code == DISABLED || code == NOT_CONNECTED {
                let label = if code == DISABLED {
                    "detail.disabled"
                } else {
                    "detail.not_connected"
                };
                details.push((key(label).arg("device", &name), device_id));
                continue;
            }
            let explanation = if EXPLAINED.contains(&code) {
                Text::new(format!("drivers.code.{code}"))
            } else {
                Text::new("drivers.code.other").arg("code", code)
            };
            let mut f = Finding::new(
                Severity::Warning,
                key("device.title").arg("device", &name),
                key("device.what").arg("device", &name).arg("code", code),
            )
            .cause(explanation);
            if code == 14 {
                f = f.step(key("step.restart"));
            }
            f = f
                .step(key("step.device_manager"))
                .step(key("step.driver_update"))
                .tech(key("tech.code"), code.to_string())
                .tech(key("tech.class"), field("PNPClass"))
                .tech(key("tech.device_id"), device_id)
                .fix(FixId::new("sys.open_device_manager"));
            findings.push(f);
        }
        let summary = if findings.is_empty() {
            key("summary_none")
        } else {
            key("summary").arg("count", findings.len())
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

    #[tokio::test]
    async fn faulty_devices_are_warnings_choices_are_details() {
        let r = run_on(
            &DriversProblems,
            include_str!("../../../../fixtures/drivers/problems.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        let titles: Vec<Option<&str>> =
            r.findings().iter().map(|f| f.title.get("device")).collect();
        assert_eq!(
            titles,
            [
                Some("XBOX Synthetic Gamepad Bus"),
                Some("Example Fingerprint Reader")
            ]
        );
        let causes: Vec<&str> = r
            .findings()
            .iter()
            .map(|f| f.cause.as_ref().unwrap().key.as_str())
            .collect();
        assert_eq!(causes, ["drivers.code.10", "drivers.code.28"]);
        let details: Vec<&str> = r.details().iter().map(|d| d.label.key.as_str()).collect();
        assert_eq!(
            details,
            [
                "drivers.problems.detail.disabled",
                "drivers.problems.detail.not_connected"
            ]
        );
        assert_eq!(r.summary().get("count"), Some("2"));
    }

    #[tokio::test]
    async fn unknown_code_and_nameless_device() {
        let r = run_on(
            &DriversProblems,
            &format!(
                r#"{{"wmi": [{{"namespace": "root\\cimv2", "query": "{QUERY}",
                    "rows": [{{"Name": null, "PNPClass": null, "ConfigManagerErrorCode": 49, "DeviceID": "ROOT\\X\\0000"}}]}}]}}"#
            ),
        )
        .await;
        let f = &r.findings()[0];
        assert_eq!(f.title.get("device"), Some(r"ROOT\X\0000"));
        assert_eq!(f.cause.as_ref().unwrap().get("code"), Some("49"));
    }

    #[test]
    fn every_explained_code_has_a_text() {
        let catalog = pcdiag_core::locale::Catalog::polish();
        for code in EXPLAINED {
            assert!(catalog.contains(&format!("drivers.code.{code}")), "{code}");
        }
    }

    #[tokio::test]
    async fn no_problem_devices() {
        let r = run_on(
            &DriversProblems,
            &format!(
                r#"{{"wmi": [{{"namespace": "root\\cimv2", "query": "{QUERY}", "rows": []}}]}}"#
            ),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "drivers.problems.summary_none");
    }
}
