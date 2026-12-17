//! `storage.health`: state of the physical disks (PLAN.md section 4).
//!
//! `MSFT_PhysicalDisk` (Storage Management API) gives the health Windows
//! itself computes: `HealthStatus` 0 healthy, 1 warning, 2 unhealthy, 5
//! unknown; `OperationalStatus` is a list (2 = OK, 3 = degraded, 5 =
//! predictive failure, 6 = error, 7 = non-recoverable error).
//!
//! The old SMART "predict failure" flag (`MSStorageDriver_FailurePredictStatus`
//! in `root\wmi`) needs administrator rights and is not supported by NVMe
//! disks (WBEM_E_NOT_SUPPORTED on the developer PC), so it only adds a
//! finding when it does answer.

use async_trait::async_trait;
use pcdiag_core::probe::WmiRow;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::probe_failed;

const NAMESPACE: &str = r"root\Microsoft\Windows\Storage";
const QUERY: &str =
    "SELECT FriendlyName, MediaType, HealthStatus, OperationalStatus, Size FROM MSFT_PhysicalDisk";
const SMART_NAMESPACE: &str = r"root\wmi";
const SMART_QUERY: &str =
    "SELECT InstanceName, PredictFailure FROM MSStorageDriver_FailurePredictStatus";

pub struct StorageHealth;

fn key(suffix: &str) -> Text {
    Text::new(format!("storage.health.{suffix}"))
}

struct Disk {
    name: String,
    media: u64,
    health: u64,
    operational: Vec<u64>,
    size: u64,
}

impl Disk {
    fn from_row(row: &WmiRow) -> Self {
        let number = |name: &str| row.get(name).and_then(|v| v.as_u64());
        Self {
            name: row
                .get("FriendlyName")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_owned(),
            media: number("MediaType").unwrap_or(0),
            health: number("HealthStatus").unwrap_or(5),
            operational: match row.get("OperationalStatus") {
                Some(pcdiag_core::probe::WmiValue::Array(items)) => {
                    items.iter().filter_map(|v| v.as_u64()).collect()
                }
                Some(v) => v.as_u64().into_iter().collect(),
                None => Vec::new(),
            },
            size: number("Size").unwrap_or(0),
        }
    }

    fn severity(&self) -> Option<Severity> {
        let bad = |codes: &[u64]| self.operational.iter().any(|c| codes.contains(c));
        if self.health == 2 || bad(&[5, 6, 7]) {
            Some(Severity::Fail)
        } else if self.health == 1 || bad(&[3]) {
            Some(Severity::Warning)
        } else {
            None
        }
    }
}

/// Media type key: 3 HDD, 4 SSD, 5 SCM, anything else "unknown".
fn media_key(media: u64) -> String {
    match media {
        3..=5 => format!("storage.health.media.{media}"),
        _ => "storage.health.media.unknown".to_owned(),
    }
}

#[async_trait]
impl Check for StorageHealth {
    fn id(&self) -> CheckId {
        CheckId::new("storage.health")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Storage
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let rows = match ctx.probes.wmi.query(NAMESPACE, QUERY).await {
            Ok(rows) => rows,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let disks: Vec<Disk> = rows.iter().map(Disk::from_row).collect();
        let mut findings = Vec::new();
        for disk in &disks {
            let Some(severity) = disk.severity() else {
                continue;
            };
            let status = disk
                .operational
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            findings.push(
                Finding::new(
                    severity,
                    key("bad.title").arg("disk", &disk.name),
                    key(if severity == Severity::Fail {
                        "bad.what_fail"
                    } else {
                        "bad.what_warning"
                    })
                    .arg("disk", &disk.name),
                )
                .cause(key("bad.cause"))
                .step(key("step.backup"))
                .step(key("step.replace"))
                .tech(key("tech.health"), disk.health.to_string())
                .tech(key("tech.operational"), status),
            );
        }
        // SMART: only what it positively reports.
        if let Ok(smart) = ctx.probes.wmi.query(SMART_NAMESPACE, SMART_QUERY).await {
            for row in smart
                .iter()
                .filter(|r| r.get("PredictFailure").and_then(|v| v.as_bool()) == Some(true))
            {
                let instance = row
                    .get("InstanceName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                findings.push(
                    Finding::new(Severity::Fail, key("smart.title"), key("smart.what"))
                        .cause(key("smart.cause"))
                        .step(key("step.backup"))
                        .step(key("step.replace"))
                        .tech(key("tech.instance"), instance),
                );
            }
        }

        let summary = if findings.is_empty() {
            key("summary_ok").arg("count", disks.len())
        } else {
            key("summary_bad").arg("count", findings.len())
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for disk in disks {
            let health = match disk.health {
                0..=2 => format!("storage.health.health.{}", disk.health),
                _ => "storage.health.health.unknown".to_owned(),
            };
            result = result.detail(
                key("detail.disk")
                    .arg("disk", &disk.name)
                    .arg("media", media_key(disk.media))
                    .arg("size_bytes", disk.size)
                    .arg("health", health),
                disk.name,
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

    fn machine(disks: &str, smart: &str) -> String {
        format!(
            r#"{{"wmi": [
                {{"namespace": "root\\Microsoft\\Windows\\Storage", "query": "{QUERY}", "rows": {disks}}},
                {{"namespace": "root\\wmi", "query": "{SMART_QUERY}", {smart}}}]}}"#
        )
    }

    #[tokio::test]
    async fn healthy_nvme_disks_without_smart() {
        let r = run_on(
            &StorageHealth,
            include_str!("../../../../fixtures/storage/disks_healthy.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().get("count"), Some("2"));
        assert_eq!(
            r.details()[0].label.get("media"),
            Some("storage.health.media.4")
        );
    }

    #[tokio::test]
    async fn health_and_operational_status() {
        let disks = r#"[
            {"FriendlyName": "Disk A", "MediaType": 3, "HealthStatus": 1, "OperationalStatus": [2], "Size": "1000"},
            {"FriendlyName": "Disk B", "MediaType": 4, "HealthStatus": 0, "OperationalStatus": [5, 2], "Size": "1000"},
            {"FriendlyName": "Disk C", "MediaType": 0, "HealthStatus": 0, "OperationalStatus": [2], "Size": "1000"}]"#;
        let r = run_on(&StorageHealth, &machine(disks, r#""rows": []"#)).await;
        assert_eq!(r.status(), Status::Fail);
        let found: Vec<(Option<&str>, Severity)> = r
            .findings()
            .iter()
            .map(|f| (f.title.get("disk"), f.severity))
            .collect();
        assert_eq!(
            found,
            [
                (Some("Disk A"), Severity::Warning),
                (Some("Disk B"), Severity::Fail)
            ]
        );
        assert_eq!(
            r.details()[2].label.get("media"),
            Some("storage.health.media.unknown")
        );
    }

    #[tokio::test]
    async fn smart_predicted_failure() {
        let disks = r#"[{"FriendlyName": "Disk A", "MediaType": 3, "HealthStatus": 0, "OperationalStatus": [2], "Size": "1000"}]"#;
        let smart = r#""rows": [{"InstanceName": "IDE\\DiskExample_0", "PredictFailure": true},
                                  {"InstanceName": "IDE\\DiskOther_0", "PredictFailure": false}]"#;
        let r = run_on(&StorageHealth, &machine(disks, smart)).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.findings().len(), 1);
        assert_eq!(r.findings()[0].tech[0].value, r"IDE\DiskExample_0");
    }
}
