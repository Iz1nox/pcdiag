//! `storage.free_space`: free space on local fixed drives (PLAN.md
//! section 4).
//!
//! A limit is a percentage of the drive size, clamped between a floor and
//! a cap (see [`Limit`]). The system drive has floors, because Windows
//! breaks with a few GB free whatever the drive size (updates, page file,
//! temp files); data drives only have caps, so a 4 TB drive with 300 GB
//! free is not reported.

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

/// 1 GB as Explorer shows it (1024^3 bytes).
const GB: u64 = 1 << 30;

/// Free space *below* `percent` of the drive size triggers the finding,
/// but the limit never goes under `floor` nor above `cap` (bytes).
#[derive(Debug, Clone, Copy)]
struct Limit {
    percent: u64,
    floor: u64,
    cap: u64,
}

impl Limit {
    /// Limit in bytes for a drive of `size` bytes. The percentage part is
    /// rounded up, so `free < limit` is exactly `free / size < percent`.
    fn bytes(self, size: u64) -> u64 {
        let share = (u128::from(size) * u128::from(self.percent)).div_ceil(100);
        let share = u64::try_from(share).unwrap_or(u64::MAX);
        share.max(self.floor).min(self.cap)
    }
}

const SYSTEM_WARN: Limit = Limit {
    percent: 10,
    floor: 15 * GB,
    cap: 50 * GB,
};
const SYSTEM_FAIL: Limit = Limit {
    percent: 5,
    floor: 5 * GB,
    cap: 20 * GB,
};
const DATA_WARN: Limit = Limit {
    percent: 10,
    floor: 0,
    cap: 50 * GB,
};
const DATA_FAIL: Limit = Limit {
    percent: 5,
    floor: 0,
    cap: 10 * GB,
};

/// Severity of a drive and the limit it fell below, or `None` when fine.
fn judge(size: u64, free: u64, is_system: bool) -> Option<(Severity, u64)> {
    let (warn, fail) = if is_system {
        (SYSTEM_WARN, SYSTEM_FAIL)
    } else {
        (DATA_WARN, DATA_FAIL)
    };
    let (warn, fail) = (warn.bytes(size), fail.bytes(size));
    if free < fail {
        Some((Severity::Fail, fail))
    } else if free < warn {
        Some((Severity::Warning, warn))
    } else {
        None
    }
}

pub struct StorageFreeSpace;

struct Drive {
    letter: String,
    size: u64,
    free: u64,
    is_system: bool,
}

impl Drive {
    fn from_row(row: &WmiRow, system_drive: Option<&str>) -> Option<Self> {
        let letter = row.get("DeviceID")?.as_str()?.to_owned();
        let size = row.get("Size")?.as_u64()?;
        let free = row.get("FreeSpace")?.as_u64()?;
        let is_system = system_drive.is_some_and(|s| s.eq_ignore_ascii_case(&letter));
        // Size 0 = no medium (e.g. an empty card reader slot).
        (size > 0).then_some(Self {
            letter,
            size,
            free,
            is_system,
        })
    }

    fn with_numbers(&self, text: Text) -> Text {
        text.arg("drive", &self.letter)
            .arg("free_bytes", self.free)
            .arg("size_bytes", self.size)
            .arg("percent", percent_text(self.free, self.size))
    }
}

fn finding(drive: &Drive, severity: Severity, limit: u64) -> Finding {
    let key = |suffix: &str| Text::new(format!("storage.free_space.{suffix}"));
    let mut f = Finding::new(
        severity,
        drive.with_numbers(key("low.title")),
        drive
            .with_numbers(key("low.what"))
            .arg("limit_bytes", limit),
    )
    .cause(key(if drive.is_system {
        "low.cause_system"
    } else {
        "low.cause"
    }))
    .step(key("step.cleanup"))
    .step(key("step.large_files"));
    if drive.is_system {
        f = f
            .meta(key("meta.system_drive"))
            .step(key("step.system_files"));
    }
    f.tech(Text::new("tech.free_bytes"), drive.free.to_string())
        .tech(Text::new("tech.size_bytes"), drive.size.to_string())
        .tech(Text::new("tech.limit_bytes"), limit.to_string())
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
        // Without it every drive is judged as a data drive; the check
        // still works.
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

        let drives: Vec<Drive> = rows
            .iter()
            .filter_map(|row| Drive::from_row(row, system_drive.as_deref()))
            .collect();
        let findings = drives
            .iter()
            .filter_map(|d| {
                judge(d.size, d.free, d.is_system).map(|(sev, limit)| finding(d, sev, limit))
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

    #[test]
    fn limits_follow_percent_floor_and_cap() {
        use Severity::{Fail, Warning};
        const SYS: bool = true;
        const DATA: bool = false;
        // 10% / 5% of a 256 GB drive, not whole numbers of bytes.
        let (s256, w256, f256) = (256 * GB, 27_487_790_695, 13_743_895_348);
        let cases: &[(&str, u64, u64, bool, Option<Severity>)] = &[
            // System drive: big drives are capped at 50 / 20 GB.
            ("sys 2 TB, 180 GB free", 2048 * GB, 180 * GB, SYS, None),
            ("sys 2 TB, at warn cap", 2048 * GB, 50 * GB, SYS, None),
            (
                "sys 2 TB, under warn cap",
                2048 * GB,
                50 * GB - 1,
                SYS,
                Some(Warning),
            ),
            (
                "sys 2 TB, at fail cap",
                2048 * GB,
                20 * GB,
                SYS,
                Some(Warning),
            ),
            (
                "sys 2 TB, under fail cap",
                2048 * GB,
                20 * GB - 1,
                SYS,
                Some(Fail),
            ),
            // System drive: small drives are held up by the 15 / 5 GB floors.
            ("sys 64 GB, 7 GB free", 64 * GB, 7 * GB, SYS, Some(Warning)),
            ("sys 64 GB, at warn floor", 64 * GB, 15 * GB, SYS, None),
            (
                "sys 64 GB, under warn floor",
                64 * GB,
                15 * GB - 1,
                SYS,
                Some(Warning),
            ),
            (
                "sys 64 GB, at fail floor",
                64 * GB,
                5 * GB,
                SYS,
                Some(Warning),
            ),
            (
                "sys 64 GB, under fail floor",
                64 * GB,
                5 * GB - 1,
                SYS,
                Some(Fail),
            ),
            // System drive in between: plain 10% / 5%.
            ("sys 256 GB, at 10%", s256, w256, SYS, None),
            ("sys 256 GB, under 10%", s256, w256 - 1, SYS, Some(Warning)),
            ("sys 256 GB, at 5%", s256, f256, SYS, Some(Warning)),
            ("sys 256 GB, under 5%", s256, f256 - 1, SYS, Some(Fail)),
            // Data drives: caps 50 / 10 GB, no floors.
            ("data 4 TB, 300 GB free", 4096 * GB, 300 * GB, DATA, None),
            (
                "data 4 TB, under warn cap",
                4096 * GB,
                50 * GB - 1,
                DATA,
                Some(Warning),
            ),
            (
                "data 4 TB, at fail cap",
                4096 * GB,
                10 * GB,
                DATA,
                Some(Warning),
            ),
            (
                "data 4 TB, under fail cap",
                4096 * GB,
                10 * GB - 1,
                DATA,
                Some(Fail),
            ),
            ("data 64 GB, 7 GB free", 64 * GB, 7 * GB, DATA, None),
            ("data 1000 B, 10%", 1000, 100, DATA, None),
            ("data 1000 B, 9.9%", 1000, 99, DATA, Some(Warning)),
            ("data 1000 B, 5%", 1000, 50, DATA, Some(Warning)),
            ("data 1000 B, 4.9%", 1000, 49, DATA, Some(Fail)),
        ];
        for &(name, size, free, is_system, expected) in cases {
            assert_eq!(
                judge(size, free, is_system).map(|(s, _)| s),
                expected,
                "{name}"
            );
        }
        // The reported limit is the one that was crossed.
        assert_eq!(judge(64 * GB, 7 * GB, SYS), Some((Warning, 15 * GB)));
        assert_eq!(judge(2048 * GB, GB, SYS), Some((Fail, 20 * GB)));
    }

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
        // Data drives (the system drive is Z:, not listed).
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
    async fn large_drives_are_judged_against_caps() {
        let r = run_on(include_str!(
            "../../../../fixtures/storage/large_drives.json"
        ))
        .await;
        // C: 180 GB of 2 TB and D: 300 GB of 4 TB used to be warnings (<10%).
        assert_eq!(
            summary(&r),
            [
                ("E:".into(), Severity::Warning, false),
                ("F:".into(), Severity::Fail, false),
            ]
        );
        assert_eq!(r.findings()[0].what.get("limit_bytes"), Some("53687091200"));
    }

    #[tokio::test]
    async fn small_system_drive_is_held_to_the_floor() {
        let r = run_on(include_str!(
            "../../../../fixtures/storage/small_system_drive.json"
        ))
        .await;
        // 7 GB of 64 GB is 10.9%: fine by percent, but under the 15 GB floor.
        assert_eq!(summary(&r), [("C:".into(), Severity::Warning, true)]);
        assert_eq!(r.findings()[0].what.get("percent"), Some("10.9"));
        assert_eq!(r.findings()[0].what.get("limit_bytes"), Some("16106127360"));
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
