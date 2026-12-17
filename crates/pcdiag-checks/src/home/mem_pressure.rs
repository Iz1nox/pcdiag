//! `mem.pressure`: RAM use and the commit charge (PLAN.md section 4).
//!
//! RAM that is nearly full is normal for a busy computer (Windows uses
//! free RAM as cache), so it is only a warning at 95%. What really hurts
//! is the *commit charge*: memory programs have reserved, limited by RAM
//! plus page file. Near the limit, programs fail with "out of memory"
//! however much RAM looks free. Hence: warning at 90%, failure at 97%.
//!
//! WMI gives sizes in KB (`Win32_OperatingSystem`) and MB
//! (`Win32_PageFileUsage`).

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{percent_text, probe_failed};

const NAMESPACE: &str = r"root\cimv2";
const OS_QUERY: &str = "SELECT TotalVisibleMemorySize, FreePhysicalMemory, TotalVirtualMemorySize, FreeVirtualMemory FROM Win32_OperatingSystem";
const PAGEFILE_QUERY: &str =
    "SELECT Name, AllocatedBaseSize, CurrentUsage FROM Win32_PageFileUsage";

const RAM_WARN_PERCENT: u64 = 95;
const COMMIT_WARN_PERCENT: u64 = 90;
const COMMIT_FAIL_PERCENT: u64 = 97;
const KB: u64 = 1024;
const MB: u64 = 1024 * 1024;

pub struct MemPressure;

fn key(suffix: &str) -> Text {
    Text::new(format!("mem.pressure.{suffix}"))
}

/// `used` reaches `percent` of `total` (exact integer comparison).
fn at_least(used: u64, total: u64, percent: u64) -> bool {
    total > 0 && u128::from(used) * 100 >= u128::from(total) * u128::from(percent)
}

#[async_trait]
impl Check for MemPressure {
    fn id(&self) -> CheckId {
        CheckId::new("mem.pressure")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Performance
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let wmi = &ctx.probes.wmi;
        let os = match wmi.query(NAMESPACE, OS_QUERY).await {
            Ok(rows) => rows.into_iter().next().unwrap_or_default(),
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let kb = |name: &str| os.get(name).and_then(|v| v.as_u64()).map(|v| v * KB);
        let (Some(ram), Some(ram_free), Some(limit), Some(commit_free)) = (
            kb("TotalVisibleMemorySize"),
            kb("FreePhysicalMemory"),
            kb("TotalVirtualMemorySize"),
            kb("FreeVirtualMemory"),
        ) else {
            return CheckResult::error(
                self.id(),
                self.category(),
                Text::new("error.probe").arg("detail", "Win32_OperatingSystem: no memory sizes"),
            );
        };
        let ram_used = ram.saturating_sub(ram_free);
        let commit = limit.saturating_sub(commit_free);
        let page_files: Vec<(String, u64)> = match wmi.query(NAMESPACE, PAGEFILE_QUERY).await {
            Ok(rows) => rows
                .iter()
                .filter_map(|r| {
                    let name = r.get("Name")?.as_str()?.to_owned();
                    Some((name, r.get("AllocatedBaseSize")?.as_u64()? * MB))
                })
                .collect(),
            Err(_) => Vec::new(),
        };

        let mut findings = Vec::new();
        let commit_severity = if at_least(commit, limit, COMMIT_FAIL_PERCENT) {
            Some(Severity::Fail)
        } else if at_least(commit, limit, COMMIT_WARN_PERCENT) {
            Some(Severity::Warning)
        } else {
            None
        };
        if let Some(severity) = commit_severity {
            let mut f = Finding::new(
                severity,
                key("commit.title"),
                key("commit.what")
                    .arg("used_bytes", commit)
                    .arg("limit_bytes", limit)
                    .arg("percent", percent_text(commit, limit)),
            )
            .cause(if page_files.is_empty() {
                key("commit.cause_no_pagefile")
            } else {
                key("commit.cause")
            })
            .step(key("step.close_programs"))
            .step(key("step.task_manager"));
            if page_files.is_empty() {
                f = f.step(key("step.enable_pagefile"));
            }
            findings.push(
                f.tech(Text::new("tech.used_bytes"), commit.to_string())
                    .tech(Text::new("tech.limit_bytes"), limit.to_string()),
            );
        } else if at_least(ram_used, ram, RAM_WARN_PERCENT) {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("ram.title"),
                    key("ram.what")
                        .arg("used_bytes", ram_used)
                        .arg("size_bytes", ram)
                        .arg("percent", percent_text(ram_used, ram)),
                )
                .cause(key("ram.cause"))
                .step(key("step.close_programs"))
                .step(key("step.task_manager")),
            );
        }

        let summary = key("summary")
            .arg("percent", percent_text(ram_used, ram))
            .arg("size_bytes", ram);
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings)
            .detail(
                key("detail.ram")
                    .arg("used_bytes", ram_used)
                    .arg("size_bytes", ram)
                    .arg("percent", percent_text(ram_used, ram)),
                ram_used.to_string(),
            )
            .detail(
                key("detail.commit")
                    .arg("used_bytes", commit)
                    .arg("limit_bytes", limit)
                    .arg("percent", percent_text(commit, limit)),
                commit.to_string(),
            );
        if page_files.is_empty() {
            result = result.detail(key("detail.no_pagefile"), String::new());
        }
        for (name, size) in page_files {
            result = result.detail(
                key("detail.pagefile")
                    .arg("path", &name)
                    .arg("size_bytes", size),
                name,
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

    fn machine(
        ram_kb: u64,
        free_kb: u64,
        limit_kb: u64,
        commit_free_kb: u64,
        pagefile: bool,
    ) -> String {
        let pf = if pagefile {
            r#"[{"Name": "C:\\pagefile.sys", "AllocatedBaseSize": 4096, "CurrentUsage": 10}]"#
        } else {
            "[]"
        };
        format!(
            r#"{{"wmi": [
                {{"namespace": "root\\cimv2", "query": "{OS_QUERY}",
                  "rows": [{{"TotalVisibleMemorySize": "{ram_kb}", "FreePhysicalMemory": "{free_kb}",
                             "TotalVirtualMemorySize": "{limit_kb}", "FreeVirtualMemory": "{commit_free_kb}"}}]}},
                {{"namespace": "root\\cimv2", "query": "{PAGEFILE_QUERY}", "rows": {pf}}}]}}"#
        )
    }

    #[test]
    fn percentages_are_exact() {
        assert!(at_least(90, 100, 90));
        assert!(!at_least(89, 100, 90));
        assert!(!at_least(1, 0, 90));
    }

    #[tokio::test]
    async fn healthy() {
        let r = run_on(
            &MemPressure,
            include_str!("../../../../fixtures/memory/healthy.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().get("percent"), Some("48.5"));
        let labels: Vec<&str> = r.details().iter().map(|d| d.label.key.as_str()).collect();
        assert_eq!(
            labels,
            [
                "mem.pressure.detail.ram",
                "mem.pressure.detail.commit",
                "mem.pressure.detail.pagefile"
            ]
        );
    }

    #[tokio::test]
    async fn commit_near_the_limit() {
        // 16 GB RAM + 4 GB page file; 18.5 of 20 GB committed = 92.5%.
        let r = run_on(
            &MemPressure,
            &machine(16_777_216, 1_048_576, 20_971_520, 1_572_864, true),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings()[0].title.key, "mem.pressure.commit.title");
        // 19.6 of 20 GB = 98%.
        let r = run_on(
            &MemPressure,
            &machine(16_777_216, 1_048_576, 20_971_520, 419_430, true),
        )
        .await;
        assert_eq!(r.status(), Status::Fail);
    }

    #[tokio::test]
    async fn no_page_file_is_named_in_the_cause() {
        let r = run_on(
            &MemPressure,
            &machine(8_388_608, 300_000, 8_388_608, 300_000, false),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        let f = &r.findings()[0];
        assert_eq!(
            f.cause.as_ref().unwrap().key,
            "mem.pressure.commit.cause_no_pagefile"
        );
        assert_eq!(
            f.steps.last().unwrap().key,
            "mem.pressure.step.enable_pagefile"
        );
    }

    #[tokio::test]
    async fn full_ram_with_room_to_commit_is_a_warning() {
        // 97% RAM used, but commit at 60%.
        let r = run_on(
            &MemPressure,
            &machine(16_777_216, 503_316, 33_554_432, 13_421_772, true),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings()[0].title.key, "mem.pressure.ram.title");
    }
}
