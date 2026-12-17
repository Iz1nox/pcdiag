//! `sys.pending_reboot`: a restart Windows is waiting for (PLAN.md
//! section 4).
//!
//! Sources, from the registry:
//! - Windows Update: `...\WindowsUpdate\Auto Update\RebootRequired`;
//! - component servicing (CBS): `RebootPending`, `RebootInProgress`,
//!   `PackagesPending` under `...\Component Based Servicing`;
//! - file operations at boot: `PendingFileRenameOperations(2)`. Only
//!   *renames* count (an installer replacing a file in use). Delete-only
//!   entries are routine leftovers of installers and temp cleanup: on a
//!   healthy computer there are often a dozen, so they are no reason to
//!   restart;
//! - a new computer name waiting for a restart.

use async_trait::async_trait;
use pcdiag_core::probe::{Hive, RegValue};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

const WU_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
const CBS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing";
const CBS_KEYS: [&str; 3] = ["RebootPending", "RebootInProgress", "PackagesPending"];
const SESSION_MANAGER: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
const RENAME_VALUES: [&str; 2] = [
    "PendingFileRenameOperations",
    "PendingFileRenameOperations2",
];
const ACTIVE_NAME: &str = r"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName";
const NEW_NAME: &str = r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName";

pub struct SysPendingReboot;

fn key(suffix: &str) -> Text {
    Text::new(format!("sys.pending_reboot.{suffix}"))
}

/// `(renames, deletes)` in a `PendingFileRenameOperations` list: pairs of
/// source and target, an empty target meaning "delete".
fn file_operations(list: &[String]) -> (usize, usize) {
    list.chunks(2).fold((0, 0), |(renames, deletes), pair| {
        match pair.get(1).map(|t| t.trim().is_empty()) {
            Some(false) => (renames + 1, deletes),
            _ => (renames, deletes + 1),
        }
    })
}

#[async_trait]
impl Check for SysPendingReboot {
    fn id(&self) -> CheckId {
        CheckId::new("sys.pending_reboot")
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
        let reg = &ctx.probes.registry;
        let exists = |path: String| async move {
            reg.key_exists(Hive::LocalMachine, &path)
                .await
                .unwrap_or(false)
        };
        let mut reasons: Vec<(Text, String)> = Vec::new();
        if exists(WU_KEY.to_owned()).await {
            reasons.push((key("reason.windows_update"), WU_KEY.to_owned()));
        }
        for name in CBS_KEYS {
            let path = format!(r"{CBS}\{name}");
            if exists(path.clone()).await {
                reasons.push((key("reason.servicing"), path));
            }
        }
        let (mut renames, mut deletes) = (0, 0);
        for name in RENAME_VALUES {
            if let Ok(Some(RegValue::MultiSz(list))) =
                reg.value(Hive::LocalMachine, SESSION_MANAGER, name).await
            {
                let (r, d) = file_operations(&list);
                renames += r;
                deletes += d;
            }
        }
        if renames > 0 {
            reasons.push((
                key("reason.files").arg("count", renames),
                format!(r"{SESSION_MANAGER}\PendingFileRenameOperations"),
            ));
        }
        let name_of = |path| async move {
            match reg.value(Hive::LocalMachine, path, "ComputerName").await {
                Ok(Some(v)) => v.as_str().map(str::to_owned),
                _ => None,
            }
        };
        if let (Some(active), Some(new)) = (name_of(ACTIVE_NAME).await, name_of(NEW_NAME).await) {
            if !active.eq_ignore_ascii_case(&new) {
                reasons.push((
                    key("reason.rename").arg("old", &active).arg("new", &new),
                    format!("{active} → {new}"),
                ));
            }
        }

        let mut findings = Vec::new();
        if !reasons.is_empty() {
            let mut f = Finding::new(Severity::Warning, key("pending.title"), key("pending.what"))
                .cause(reasons[0].0.clone())
                .step(key("step.restart"));
            for (label, value) in &reasons {
                f = f.tech(label.clone(), value.clone());
            }
            findings.push(f);
        }
        let summary = if reasons.is_empty() {
            key("summary_none")
        } else {
            key("summary_pending")
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        if deletes > 0 {
            result = result.detail(
                key("detail.deletes").arg("count", deletes),
                deletes.to_string(),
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

    #[test]
    fn renames_and_deletes() {
        let list: Vec<String> = [
            r"\??\C:\a.tmp",
            "",
            r"\??\C:\new.dll",
            r"!\??\C:\old.dll",
            r"\??\C:\b",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        // The last, unpaired entry counts as a delete.
        assert_eq!(file_operations(&list), (1, 2));
    }

    #[tokio::test]
    async fn delete_only_file_operations_are_no_reason() {
        let r = run_on(
            &SysPendingReboot,
            include_str!("../../../../fixtures/system/reboot_none.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.details()[0].value, "3");
    }

    #[tokio::test]
    async fn update_servicing_files_and_rename() {
        let r = run_on(
            &SysPendingReboot,
            include_str!("../../../../fixtures/system/reboot_pending.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        let f = &r.findings()[0];
        let reasons: Vec<&str> = f.tech.iter().map(|t| t.label.key.as_str()).collect();
        assert_eq!(
            reasons,
            [
                "sys.pending_reboot.reason.windows_update",
                "sys.pending_reboot.reason.servicing",
                "sys.pending_reboot.reason.files",
                "sys.pending_reboot.reason.rename"
            ]
        );
        assert_eq!(f.tech[2].label.get("count"), Some("1"));
        assert_eq!(f.tech[3].value, "PC-OLD → PC-DOM-01");
    }
}
