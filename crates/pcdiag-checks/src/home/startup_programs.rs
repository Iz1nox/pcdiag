//! `startup.programs`: what starts with Windows (PLAN.md section 4).
//!
//! Sources, each with its `StartupApproved` key (Explorer's on/off switch
//! that Task Manager's Startup tab writes):
//! - `Run` of the user and of the machine, and the 32-bit machine `Run`
//!   under `WOW6432Node` (approved in `Run32`);
//! - `RunOnce` of both (runs once at the next logon; no switch);
//! - the user's and the all-users Startup folders (`StartupFolder`).
//!
//! `StartupApproved` values are 12 bytes; the first byte's lowest bit set
//! (01, 03, 07) means disabled, as Autoruns reads it. Approvals with no
//! program left behind are ignored.
//!
//! The list is information, not a verdict. Logon tasks of the Task
//! Scheduler are not listed yet.

use async_trait::async_trait;
use pcdiag_core::probe::{Folder, Hive, RegValue};
use pcdiag_core::{Category, Check, CheckId, CheckResult, Ctx, HOME_AND_DESK, Mode, Text};

pub struct StartupPrograms;

fn key(suffix: &str) -> Text {
    Text::new(format!("startup.programs.{suffix}"))
}

const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

/// A registry list of startup commands.
struct RunKey {
    hive: Hive,
    path: &'static str,
    /// `StartupApproved` subkey, if the list has a switch.
    approved: Option<&'static str>,
    /// Catalog key of the source name.
    source: &'static str,
}

const RUN_KEYS: [RunKey; 5] = [
    RunKey {
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\CurrentVersion\Run",
        approved: Some("Run"),
        source: "startup.programs.source.user_run",
    },
    RunKey {
        hive: Hive::LocalMachine,
        path: r"Software\Microsoft\Windows\CurrentVersion\Run",
        approved: Some("Run"),
        source: "startup.programs.source.machine_run",
    },
    RunKey {
        hive: Hive::LocalMachine,
        path: r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        approved: Some("Run32"),
        source: "startup.programs.source.machine_run",
    },
    RunKey {
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        approved: None,
        source: "startup.programs.source.user_run_once",
    },
    RunKey {
        hive: Hive::LocalMachine,
        path: r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        approved: None,
        source: "startup.programs.source.machine_run_once",
    },
];

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    name: String,
    /// Command line or file name.
    command: String,
    source: &'static str,
    enabled: bool,
}

/// Names switched off in `hive\StartupApproved\sub`.
async fn disabled_names(ctx: &Ctx, hive: Hive, sub: &str) -> Vec<String> {
    let path = format!(r"{APPROVED}\{sub}");
    let values = ctx
        .probes
        .registry
        .values(hive, &path)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    values
        .into_iter()
        .filter(|(_, value)| matches!(value, RegValue::Binary(bytes) if bytes.first().is_some_and(|b| b & 1 == 1)))
        .map(|(name, _)| name)
        .collect()
}

fn is_disabled(disabled: &[String], name: &str) -> bool {
    disabled.iter().any(|d| d.eq_ignore_ascii_case(name))
}

#[async_trait]
impl Check for StartupPrograms {
    fn id(&self) -> CheckId {
        CheckId::new("startup.programs")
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
        let mut entries = Vec::new();
        let mut unreadable = 0;
        for run in &RUN_KEYS {
            let values = match ctx.probes.registry.values(run.hive, run.path).await {
                Ok(values) => values.unwrap_or_default(),
                Err(_) => {
                    unreadable += 1;
                    continue;
                }
            };
            let disabled = match run.approved {
                Some(sub) => disabled_names(ctx, run.hive, sub).await,
                None => Vec::new(),
            };
            for (name, value) in values {
                // The default value of a Run key is not a program.
                let Some(command) = value
                    .as_str()
                    .filter(|c| !name.is_empty() && !c.trim().is_empty())
                else {
                    continue;
                };
                entries.push(Entry {
                    enabled: !is_disabled(&disabled, &name),
                    name,
                    command: command.trim().to_owned(),
                    source: run.source,
                });
            }
        }
        for (folder, hive, source) in [
            (
                Folder::Startup,
                Hive::CurrentUser,
                "startup.programs.source.user_folder",
            ),
            (
                Folder::CommonStartup,
                Hive::LocalMachine,
                "startup.programs.source.common_folder",
            ),
        ] {
            let listing = match ctx.probes.fs.folder(folder).await {
                Ok(path) => ctx
                    .probes
                    .fs
                    .list_dir(&path)
                    .await
                    .map(|l| l.unwrap_or_default()),
                Err(err) => Err(err),
            };
            let Ok(files) = listing else {
                unreadable += 1;
                continue;
            };
            let disabled = disabled_names(ctx, hive, "StartupFolder").await;
            for file in files
                .into_iter()
                .filter(|f| !f.is_dir && !f.name.eq_ignore_ascii_case("desktop.ini"))
            {
                let shown = file
                    .name
                    .strip_suffix(".lnk")
                    .or_else(|| file.name.strip_suffix(".LNK"))
                    .unwrap_or(&file.name)
                    .to_owned();
                entries.push(Entry {
                    enabled: !is_disabled(&disabled, &file.name),
                    name: shown,
                    command: file.name,
                    source,
                });
            }
        }
        if entries.is_empty() && unreadable > 0 {
            return CheckResult::error(self.id(), self.category(), key("unreadable"));
        }

        // Enabled first, then by name.
        entries.sort_by(|a, b| {
            b.enabled
                .cmp(&a.enabled)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        let enabled = entries.iter().filter(|e| e.enabled).count();
        let summary = key("summary")
            .arg("enabled", enabled)
            .arg("disabled", entries.len() - enabled);
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, Vec::new());
        for entry in entries {
            let label = key(if entry.enabled {
                "detail.enabled"
            } else {
                "detail.disabled"
            })
            .arg("name", &entry.name)
            .arg("source", entry.source);
            result = result.detail(label, entry.command);
        }
        if unreadable > 0 {
            result = result.detail(
                key("detail.unreadable").arg("count", unreadable),
                String::new(),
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

    #[tokio::test]
    async fn lists_every_source_with_its_switch() {
        let r = run_on(
            &StartupPrograms,
            include_str!("../../../../fixtures/startup/programs.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(
            (r.summary().get("enabled"), r.summary().get("disabled")),
            (Some("5"), Some("3"))
        );
        let rows: Vec<(&str, &str, Option<&str>)> = r
            .details()
            .iter()
            .map(|d| {
                (
                    d.label.key.as_str(),
                    d.label.get("name").unwrap_or(""),
                    d.label.get("source"),
                )
            })
            .collect();
        let on = "startup.programs.detail.enabled";
        let off = "startup.programs.detail.disabled";
        assert_eq!(
            rows,
            [
                (
                    on,
                    "Audio Service",
                    Some("startup.programs.source.machine_run")
                ),
                (on, "Chat", Some("startup.programs.source.user_run")),
                (on, "Cleanup", Some("startup.programs.source.user_run_once")),
                (
                    on,
                    "Legacy Updater",
                    Some("startup.programs.source.machine_run")
                ),
                (on, "Notes", Some("startup.programs.source.user_folder")),
                (
                    off,
                    "Game Launcher",
                    Some("startup.programs.source.user_run")
                ),
                (
                    off,
                    "Printer Tool",
                    Some("startup.programs.source.common_folder")
                ),
                (off, "Tray Helper", Some("startup.programs.source.user_run")),
            ]
        );
        assert_eq!(
            r.details()[1].value,
            r#""C:\Program Files\Chat\chat.exe" --minimized"#
        );
        assert_eq!(r.details()[4].value, "Notes.lnk");
    }

    #[tokio::test]
    async fn unreadable_sources() {
        // No registry keys in the fixture: empty lists. Both folders fail.
        let r = run_on(&StartupPrograms, r#"{"fs": {"folders": {}}}"#).await;
        assert_eq!(r.status(), Status::Error);
        // With something listed, an unreadable folder is only noted.
        let r = run_on(
            &StartupPrograms,
            r#"{"registry": [{"hive": "HKCU", "path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                              "values": {"Chat": {"sz": "chat.exe"}}}],
                "fs": {"folders": {}}}"#,
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.details().last().unwrap().label.get("count"), Some("2"));
    }
}
