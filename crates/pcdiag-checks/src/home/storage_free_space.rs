//! `storage.free_space`: free space on local fixed drives
//! (PLAN.md section 4): below 10% is a warning, below 5% a problem.

use async_trait::async_trait;
use pcdiag_core::probe::WmiRow;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, FixId, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{percent_text, probe_failed};

const NAMESPACE: &str = r"root\cimv2";
/// `DriveType = 3`: local fixed disks (no USB sticks, CDs or network shares).
const DISKS_QUERY: &str =
    "SELECT DeviceID, VolumeName, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3";
const SYSTEM_DRIVE_QUERY: &str = "SELECT SystemDrive FROM Win32_OperatingSystem";

/// Thresholds in percent of the drive size: free space *below* them
/// triggers the finding (exactly 10% is still fine).
const WARN_BELOW_PERCENT: u64 = 10;
const FAIL_BELOW_PERCENT: u64 = 5;

pub struct StorageFreeSpace;

struct Drive {
    letter: String,
    size: u64,
    free: u64,
}

impl Drive {
    fn from_row(row: &WmiRow) -> Option<Self> {
        let letter = row.get("DeviceID")?.as_str()?.to_owned();
        let size = row.get("Size")?.as_u64()?;
        let free = row.get("FreeSpace")?.as_u64()?;
        // Size 0 = no medium (e.g. an empty card reader slot).
        (size > 0).then_some(Self { letter, size, free })
    }

    /// Exact integer comparison: free / size < percent / 100.
    fn below(&self, percent: u64) -> bool {
        u128::from(self.free) * 100 < u128::from(self.size) * u128::from(percent)
    }

    fn severity(&self) -> Option<Severity> {
        if self.below(FAIL_BELOW_PERCENT) {
            Some(Severity::Fail)
        } else if self.below(WARN_BELOW_PERCENT) {
            Some(Severity::Warning)
        } else {
            None
        }
    }

    fn with_numbers(&self, text: Text) -> Text {
        text.arg("drive", &self.letter)
            .arg("free_bytes", self.free)
            .arg("size_bytes", self.size)
            .arg("percent", percent_text(self.free, self.size))
    }
}

fn finding(drive: &Drive, severity: Severity, is_system: bool) -> Finding {
    let key = |suffix: &str| Text::new(format!("storage.free_space.{suffix}"));
    let mut f = Finding::new(
        severity,
        drive.with_numbers(key("low.title")),
        drive.with_numbers(key("low.what")),
    )
    .cause(key(if is_system {
        "low.cause_system"
    } else {
        "low.cause"
    }))
    .step(key("step.cleanup"))
    .step(key("step.large_files"));
    if is_system {
        f = f
            .meta(key("meta.system_drive"))
            .step(key("step.system_files"));
    }
    f.tech(Text::new("tech.free_bytes"), drive.free.to_string())
        .tech(Text::new("tech.size_bytes"), drive.size.to_string())
        .fix(FixId::new("storage.open_disk_cleanup"))
}

#[async_trait]
impl Check for StorageFreeSpace {
    fn id(&self) -> CheckId {
        CheckId::new("storage.free_space")
    }

    fn title(&self) -> Text {
        Text::new("storage.free_space.title")
    }

    fn category(&self) -> Category {
        Category::Storage
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let rows = match ctx.probes.wmi.query(NAMESPACE, DISKS_QUERY).await {
            Ok(rows) => rows,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        // Only used to mark the system drive; the check works without it.
        let system_drive = ctx
            .probes
            .wmi
            .query(NAMESPACE, SYSTEM_DRIVE_QUERY)
            .await
            .ok()
            .and_then(|rows| {
                rows.first()
                    .and_then(|r| r.get("SystemDrive"))
                    .and_then(|v| v.as_str().map(str::to_owned))
            });

        let drives: Vec<Drive> = rows.iter().filter_map(Drive::from_row).collect();
        let findings = drives
            .iter()
            .filter_map(|d| {
                let is_system = system_drive
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&d.letter));
                d.severity().map(|sev| finding(d, sev, is_system))
            })
            .collect();

        let summary = Text::new("storage.free_space.summary").arg("drives", drives.len());
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for d in &drives {
            result = result.detail(
                d.with_numbers(Text::new("detail.drive")),
                percent_text(d.free, d.size),
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::mock::MockMachine;
    use pcdiag_core::{Environment, Status};

    use super::*;

    async fn run_on(fixture: &str) -> CheckResult {
        let machine = MockMachine::from_json(fixture).unwrap();
        let ctx = Ctx {
            env: Environment::default(),
            probes: machine.probes(),
        };
        StorageFreeSpace.run(&ctx).await
    }

    /// (drive, severity, marked as system drive) for each finding.
    fn summary(result: &CheckResult) -> Vec<(String, Severity, bool)> {
        result
            .findings()
            .iter()
            .map(|f| {
                (
                    f.title.get("drive").unwrap().to_owned(),
                    f.severity,
                    f.meta
                        .as_ref()
                        .is_some_and(|m| m.key.ends_with("system_drive")),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn healthy_drives_are_ok() {
        let r = run_on(include_str!("../../../../fixtures/storage/healthy.json")).await;
        assert_eq!(r.status(), Status::Ok);
        assert!(r.findings().is_empty());
        assert_eq!(r.summary().get("drives"), Some("2"));
        assert_eq!(r.details().len(), 2);
        assert_eq!(r.details()[0].value, "38.5");
    }

    #[tokio::test]
    async fn low_space_reports_each_drive_with_its_severity() {
        let r = run_on(include_str!("../../../../fixtures/storage/low_space.json")).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(
            summary(&r),
            [
                ("C:".into(), Severity::Fail, true),
                ("D:".into(), Severity::Warning, false),
            ]
        );
        let c = &r.findings()[0];
        assert_eq!(c.what.get("percent"), Some("3.5"));
        assert_eq!(c.what.get("free_bytes"), Some("9000000000"));
        assert_eq!(
            c.cause.as_ref().unwrap().key,
            "storage.free_space.low.cause_system"
        );
        assert_eq!(c.steps.len(), 3);
        assert_eq!(c.fixes, [FixId::new("storage.open_disk_cleanup")]);
        assert_eq!(r.findings()[1].steps.len(), 2);
    }

    #[tokio::test]
    async fn thresholds_are_strict_and_drives_without_size_are_ignored() {
        let r = run_on(include_str!("../../../../fixtures/storage/thresholds.json")).await;
        // C: exactly 10% -> fine, D: 9.9% -> warning,
        // E: exactly 5% -> warning, F: 4.9% -> fail; G:/H: have no size.
        assert_eq!(
            summary(&r),
            [
                ("D:".into(), Severity::Warning, false),
                ("E:".into(), Severity::Warning, false),
                ("F:".into(), Severity::Fail, false),
            ]
        );
        assert_eq!(r.summary().get("drives"), Some("4"));
    }

    #[tokio::test]
    async fn broken_wmi_gives_an_error_result() {
        let r = run_on(include_str!("../../../../fixtures/storage/wmi_broken.json")).await;
        assert_eq!(r.status(), Status::Error);
        assert_eq!(r.summary().key, "error.probe");
        assert_eq!(r.summary().get("detail"), Some("WMI repository is corrupt"));
    }

    #[tokio::test]
    async fn works_without_knowing_the_system_drive() {
        let machine = MockMachine::from_json(
            r#"{"wmi": [{"namespace": "root\\cimv2", "query": "SELECT DeviceID, VolumeName, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3",
                          "rows": [{"DeviceID": "C:", "Size": "100", "FreeSpace": "1"}]}]}"#,
        )
        .unwrap();
        let ctx = Ctx {
            env: Environment::default(),
            probes: machine.probes(),
        };
        let r = StorageFreeSpace.run(&ctx).await;
        assert_eq!(summary(&r), [("C:".into(), Severity::Fail, false)]);
        // The missing fixture for the system drive query was really asked.
        assert!(
            machine
                .calls()
                .iter()
                .any(|c| c.contains("Win32_OperatingSystem"))
        );
    }
}
