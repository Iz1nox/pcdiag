//! `sys.info`: Windows version and build, computer model, CPU, RAM and
//! uptime (PLAN.md section 4). Information only: always `Ok` when the
//! operating system data can be read.
//!
//! The Windows name comes from WMI `Caption` ("Microsoft Windows 11 Pro").
//! The registry `ProductName` is not used: it still says "Windows 10" on
//! Windows 11.

use async_trait::async_trait;
use pcdiag_core::probe::{Hive, WmiRow};
use pcdiag_core::{Category, Check, CheckId, CheckResult, Ctx, HOME_AND_DESK, Mode, Text};

use crate::common::{cim_datetime_seconds, probe_failed};

const NAMESPACE: &str = r"root\cimv2";
const OS_QUERY: &str = "SELECT Caption, Version, BuildNumber, LastBootUpTime, LocalDateTime FROM Win32_OperatingSystem";
const COMPUTER_QUERY: &str =
    "SELECT Manufacturer, Model, TotalPhysicalMemory FROM Win32_ComputerSystem";
const CPU_QUERY: &str =
    "SELECT Name, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor";
const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

pub struct SysInfo;

fn text(row: &WmiRow, name: &str) -> Option<String> {
    let value = row.get(name)?.as_str()?.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

#[async_trait]
impl Check for SysInfo {
    fn id(&self) -> CheckId {
        CheckId::new("sys.info")
    }

    fn title(&self) -> Text {
        Text::new("sys.info.title")
    }

    fn category(&self) -> Category {
        Category::System
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let wmi = &ctx.probes.wmi;
        let os = match wmi.query(NAMESPACE, OS_QUERY).await {
            Ok(rows) if !rows.is_empty() => rows.into_iter().next().unwrap_or_default(),
            Ok(_) => {
                return CheckResult::error(
                    self.id(),
                    self.category(),
                    Text::new("error.probe").arg("detail", "Win32_OperatingSystem: no rows"),
                );
            }
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };

        let name = text(&os, "Caption").unwrap_or_else(|| "Windows".to_owned());
        // "26300.9818" when the update revision is known, else "26300".
        let mut build = text(&os, "BuildNumber").unwrap_or_default();
        let reg = &ctx.probes.registry;
        if let Ok(Some(ubr)) = reg.value(Hive::LocalMachine, CURRENT_VERSION, "UBR").await {
            if let Some(ubr) = ubr.as_u64() {
                build = format!("{build}.{ubr}");
            }
        }
        // Feature update name, e.g. "24H2"; older builds only have ReleaseId.
        let release = match reg
            .value(Hive::LocalMachine, CURRENT_VERSION, "DisplayVersion")
            .await
        {
            Ok(Some(v)) => v.as_str().map(str::to_owned),
            _ => None,
        };

        let summary = Text::new("sys.info.summary")
            .arg("os", &name)
            .arg("build", &build);
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, Vec::new());

        let mut os_label = Text::new("detail.os").arg("os", &name).arg("build", &build);
        if let Some(release) = &release {
            os_label = os_label.arg("release", release);
        }
        result = result.detail(os_label, format!("{name} {build}"));

        if let (Some(boot), Some(now)) = (
            os.get("LastBootUpTime")
                .and_then(|v| v.as_str())
                .and_then(cim_datetime_seconds),
            os.get("LocalDateTime")
                .and_then(|v| v.as_str())
                .and_then(cim_datetime_seconds),
        ) {
            let seconds = (now - boot).max(0);
            result = result.detail(
                Text::new("detail.uptime").arg("seconds", seconds),
                seconds.to_string(),
            );
        }

        // Model, RAM and CPU are nice to have: a failure there does not
        // make the check an error.
        if let Ok(rows) = wmi.query(NAMESPACE, COMPUTER_QUERY).await {
            if let Some(cs) = rows.first() {
                let model = [text(cs, "Manufacturer"), text(cs, "Model")]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !model.is_empty() {
                    result = result.detail(Text::new("detail.model").arg("model", &model), model);
                }
                if let Some(ram) = cs.get("TotalPhysicalMemory").and_then(|v| v.as_u64()) {
                    result =
                        result.detail(Text::new("detail.ram").arg("bytes", ram), ram.to_string());
                }
            }
        }
        if let Ok(rows) = wmi.query(NAMESPACE, CPU_QUERY).await {
            for cpu in &rows {
                let Some(cpu_name) = text(cpu, "Name") else {
                    continue;
                };
                let mut label = Text::new("detail.cpu").arg("cpu", &cpu_name);
                if let Some(cores) = cpu.get("NumberOfCores").and_then(|v| v.as_u64()) {
                    label = label.arg("cores", cores);
                }
                if let Some(threads) = cpu
                    .get("NumberOfLogicalProcessors")
                    .and_then(|v| v.as_u64())
                {
                    label = label.arg("threads", threads);
                }
                result = result.detail(label, cpu_name);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_on;

    fn detail<'a>(r: &'a CheckResult, key: &str) -> Option<&'a pcdiag_core::Detail> {
        r.details().iter().find(|d| d.label.key == key)
    }

    #[tokio::test]
    async fn full_information() {
        let r = run_on(
            &SysInfo,
            include_str!("../../../../fixtures/system/info.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert!(r.findings().is_empty());
        assert_eq!(r.summary().get("os"), Some("Microsoft Windows 11 Pro"));
        assert_eq!(r.summary().get("build"), Some("26100.2605"));

        let os = detail(&r, "detail.os").unwrap();
        assert_eq!(os.label.get("release"), Some("24H2"));
        // Boot 2026-12-15 08:00:00, now 2026-12-17 10:30:15: 2 d 2 h 30 min 15 s.
        assert_eq!(detail(&r, "detail.uptime").unwrap().value, "181815");
        assert_eq!(
            detail(&r, "detail.model").unwrap().value,
            "Contoso Computers Model 5000"
        );
        assert_eq!(
            detail(&r, "detail.ram").unwrap().label.get("bytes"),
            Some("17179869184")
        );
        let cpu = detail(&r, "detail.cpu").unwrap();
        assert_eq!(cpu.value, "Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz");
        assert_eq!(
            (cpu.label.get("cores"), cpu.label.get("threads")),
            (Some("6"), Some("12"))
        );
    }

    #[tokio::test]
    async fn only_the_operating_system_is_required() {
        let r = run_on(
            &SysInfo,
            include_str!("../../../../fixtures/system/info_minimal.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        // No registry, no Win32_ComputerSystem, no CPU, no boot time.
        assert_eq!(r.summary().get("build"), Some("19045"));
        let keys: Vec<&str> = r.details().iter().map(|d| d.label.key.as_str()).collect();
        assert_eq!(keys, ["detail.os"]);
    }

    #[tokio::test]
    async fn broken_wmi_is_an_error() {
        let r = run_on(
            &SysInfo,
            include_str!("../../../../fixtures/system/wmi_broken.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Error);
        assert_eq!(r.summary().get("detail"), Some("WMI repository is corrupt"));
    }
}
