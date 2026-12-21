//! `gpo.cse_failures`: which client side extensions (Drive Maps,
//! Printers, Scripts, Security...) fail (PLAN.md section 5.2).
//!
//! Sources:
//! - `Group Policy\Status\GPExtensions\{guid}` (computer) and
//!   `Status\<SID>\GPExtensions\{guid}` (user): `Status` is the Win32
//!   result of the extension's last run, 0 on success (lab).
//! - Operational log: 5016 (finished), 6016 (finished with a warning),
//!   7016 (finished with an error), each with the extension's GUID, name
//!   and `ErrorCode` (manifest; only 5016 seen in the lab so far). They
//!   also give the extensions their names. Only administrators may read
//!   this log; for anyone else the names come from
//!   `Winlogon\GPExtensions\{guid}` (default value), and the user is told
//!   the history of failures needs an administrator (lab, a.nowak).
//! - Application log, Group Policy Preferences (`Group Policy Drive
//!   Maps`...): they write only problems, so any of them is reported.
//!   Not seen in the lab yet (the lab GPOs worked).
//!
//! A failing extension in the registry fails now. Events of an extension
//! the registry shows as working again are over: a warning when they
//! came three times or more, otherwise only a detail.

use std::collections::BTreeMap;

use async_trait::async_trait;
use pcdiag_core::probe::{Event, EventFilter, Hive};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, Severity, Text,
};

use super::errors::OPERATIONAL;
use super::{STATUS, Scope, state_key};
use crate::common::{Clock, probe_failed};

const EXTENSIONS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions";

/// Extensions built into the Group Policy service: their key under
/// `EXTENSIONS` has no name (Windows 11). The names are the ones event
/// 5016 gives them (lab).
const BUILT_IN: &[(&str, &str)] = &[("{35378eac-683f-11d2-a89a-00c04fbbcfa2}", "Registry")];

const DAYS: i64 = 7;
const MAX_EVENTS: usize = 500;
const RECURRING: usize = 3;

/// Sources of the Group Policy Preferences extensions in the Application
/// log, one per preference type: the `Group Policy *` sources registered
/// under `SYSTEM\CurrentControlSet\Services\EventLog\Application` on
/// Windows 11, without "Group Policy Client" and "Group Policy Standard
/// Edition", which are not preference types.
pub(crate) const PREFERENCE_SOURCES: [&str; 22] = [
    "Group Policy Applications",
    "Group Policy Data Sources",
    "Group Policy Device Settings",
    "Group Policy Drive Maps",
    "Group Policy Environment",
    "Group Policy Files",
    "Group Policy Folder Options",
    "Group Policy Folders",
    "Group Policy Ini Files",
    "Group Policy Internet Settings",
    "Group Policy Local Users and Groups",
    "Group Policy Mail Profiles",
    "Group Policy Network Options",
    "Group Policy Network Shares",
    "Group Policy Power Options",
    "Group Policy Printers",
    "Group Policy Regional Options",
    "Group Policy Registry",
    "Group Policy Scheduled Tasks",
    "Group Policy Services",
    "Group Policy Shortcuts",
    "Group Policy Start Menu Settings",
];

pub struct CseFailures;

fn key(suffix: &str) -> Text {
    Text::new(format!("gpo.cse_failures.{suffix}"))
}

/// Win32 codes as Windows shows them: small ones in decimal, HRESULTs
/// (0x8007...) in hex.
pub(crate) fn code_text(code: u32) -> String {
    if code > 0xFFFF {
        format!("0x{code:08X}")
    } else {
        code.to_string()
    }
}

/// One extension as the registry shows it.
struct Extension {
    scope: Scope,
    guid: String,
    status: u32,
}

#[async_trait]
impl Check for CseFailures {
    fn id(&self) -> CheckId {
        CheckId::new("gpo.cse_failures")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Gpo
    }

    fn modes(&self) -> &'static [Mode] {
        DESK_ONLY
    }

    fn requires_domain(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let Some(clock) = Clock::read(ctx).await else {
            return CheckResult::error(self.id(), self.category(), Text::new("error.no_clock"));
        };
        let registry = &ctx.probes.registry;
        let mut extensions = Vec::new();
        for scope in [Scope::Computer, Scope::User] {
            let base = match (scope, state_key(ctx, scope).await) {
                (Scope::Computer, _) => format!(r"{STATUS}\GPExtensions"),
                (Scope::User, Ok(sid)) => format!(r"{STATUS}\{sid}\GPExtensions"),
                (Scope::User, Err(_)) => continue,
            };
            let guids = match registry.subkeys(Hive::LocalMachine, &base).await {
                Ok(guids) => guids,
                Err(err) => return probe_failed(self.id(), self.category(), &err),
            };
            for guid in guids {
                let status = registry
                    .value(Hive::LocalMachine, &format!(r"{base}\{guid}"), "Status")
                    .await
                    .ok()
                    .flatten()
                    .and_then(|v| v.as_u64());
                if let Some(status) = status {
                    extensions.push(Extension {
                        scope,
                        guid: guid.to_ascii_lowercase(),
                        status: u32::try_from(status).unwrap_or(u32::MAX),
                    });
                }
            }
        }

        let since = clock.now - DAYS * 86_400;
        let operational_filter = EventFilter {
            ids: vec![5016, 6016, 7016],
            providers: vec![super::errors::PROVIDER.into()],
            since,
            max_events: MAX_EVENTS,
            max_level: None,
        };
        let preference_filter = EventFilter {
            ids: vec![],
            providers: PREFERENCE_SOURCES.iter().map(|s| (*s).to_owned()).collect(),
            since,
            max_events: MAX_EVENTS,
            max_level: Some(3),
        };
        let (operational, preferences) = tokio::join!(
            ctx.probes.events.read(OPERATIONAL, &operational_filter),
            ctx.probes.events.read("Application", &preference_filter),
        );
        let note = super::operational_note(&operational);
        let operational = operational.unwrap_or_default();
        let preferences = preferences.unwrap_or_default();

        // Names by GUID, from the newest event that has one.
        let mut names: BTreeMap<String, String> = BTreeMap::new();
        for e in &operational {
            if let (Some(guid), Some(name)) =
                (e.data.get("CSEExtensionId"), e.data.get("CSEExtensionName"))
            {
                names
                    .entry(guid.to_ascii_lowercase())
                    .or_insert_with(|| name.clone());
            }
        }
        for ext in &extensions {
            if names.contains_key(&ext.guid) {
                continue;
            }
            let registered = registry
                .value(
                    Hive::LocalMachine,
                    &format!(r"{EXTENSIONS}\{}", ext.guid),
                    "",
                )
                .await
                .ok()
                .flatten()
                .and_then(|v| v.as_str().map(str::to_owned))
                .filter(|name| !name.is_empty());
            let built_in = || {
                BUILT_IN
                    .iter()
                    .find(|(guid, _)| *guid == ext.guid)
                    .map(|(_, name)| (*name).to_owned())
            };
            if let Some(name) = registered.or_else(built_in) {
                names.insert(ext.guid.clone(), name);
            }
        }
        let name_of = |guid: &str| names.get(guid).cloned().unwrap_or_else(|| guid.to_owned());
        // Problem events (6016, 7016) by GUID, newest first.
        let mut problems: BTreeMap<String, Vec<&Event>> = BTreeMap::new();
        for e in operational.iter().filter(|e| e.id != 5016) {
            if let Some(guid) = e.data.get("CSEExtensionId") {
                problems
                    .entry(guid.to_ascii_lowercase())
                    .or_default()
                    .push(e);
            }
        }

        // Newest Application event of a preference type, by its source;
        // the source is the extension's name (lab: "Group Policy Drive
        // Maps" in both).
        let mut preference_newest: BTreeMap<String, i64> = BTreeMap::new();
        for e in &preferences {
            let newest = preference_newest
                .entry(e.provider.to_lowercase())
                .or_insert(e.time);
            *newest = (*newest).max(e.time);
        }

        let mut findings = Vec::new();
        let mut result_details = Vec::new();
        for ext in &extensions {
            let name = name_of(&ext.guid);
            let reported = preference_newest.get(&name.to_lowercase());
            let label = match (ext.status, reported) {
                // The registry says 0 while the Application log has a
                // problem: say both instead of "no errors".
                (0, Some(&when)) => key("detail.preference").arg("when", clock.local_text(when)),
                (0, None) => key("detail.ok"),
                _ => key("detail.failed"),
            };
            result_details.push((
                label
                    .arg("name", &name)
                    .arg("scope", ext.scope.text_key())
                    .arg("code", code_text(ext.status)),
                ext.guid.clone(),
            ));
            if ext.status == 0 {
                continue;
            }
            let mut finding = Finding::new(
                Severity::Fail,
                key("failed.title").arg("name", &name),
                key("failed.what")
                    .arg("name", &name)
                    .arg("scope", ext.scope.text_key())
                    .arg("code", code_text(ext.status)),
            )
            .cause(key("failed.cause"))
            .step(key("step.operational"))
            .step(key("step.gpupdate"))
            .tech(key("tech.extension"), ext.guid.clone())
            .tech(key("tech.status"), code_text(ext.status));
            if let Some(events) = problems.get(&ext.guid) {
                finding = finding.meta(
                    key("meta")
                        .arg("count", events.len())
                        .arg("when", clock.local_text(events[0].time)),
                );
            }
            findings.push(finding);
        }
        // Problem events of extensions that work now (or that the
        // registry does not list).
        for (guid, events) in &problems {
            if extensions.iter().any(|e| &e.guid == guid && e.status != 0) {
                continue;
            }
            let newest = events[0];
            let name = name_of(guid);
            let works_now = extensions.iter().any(|e| &e.guid == guid);
            let severity = match (works_now, newest.id) {
                (false, 7016) => Severity::Fail,
                (false, _) => Severity::Warning,
                (true, _) if events.len() >= RECURRING => Severity::Warning,
                (true, _) => {
                    result_details.push((
                        key("detail.over")
                            .arg("name", &name)
                            .arg("count", events.len())
                            .arg("when", clock.local_text(newest.time)),
                        guid.clone(),
                    ));
                    continue;
                }
            };
            let code = newest
                .data
                .get("ErrorCode")
                .and_then(|c| c.parse::<u32>().ok())
                .map_or_else(String::new, code_text);
            findings.push(
                Finding::new(
                    severity,
                    key("events.title").arg("name", &name),
                    key("events.what")
                        .arg("name", &name)
                        .arg("count", events.len())
                        .arg("when", clock.local_text(newest.time))
                        .arg("code", &code),
                )
                .cause(key("failed.cause"))
                .step(key("step.operational"))
                .step(key("step.gpupdate"))
                .tech(key("tech.extension"), guid.clone())
                .tech(key("tech.event"), format!("{OPERATIONAL} {}", newest.id)),
            );
        }
        // Group Policy Preferences: one finding per preference type.
        let mut by_source: BTreeMap<&str, Vec<&Event>> = BTreeMap::new();
        for e in &preferences {
            by_source.entry(e.provider.as_str()).or_default().push(e);
        }
        for (source, events) in by_source {
            let newest = events[0];
            // One failing item writes several events at once (Drive Maps:
            // 4098 with the drive and the error, 4117 with the path; lab),
            // so a failure is a minute with events, and the newest
            // minute's events together describe it.
            let minute = |e: &Event| e.time.div_euclid(60);
            let mut minutes: Vec<i64> = events.iter().map(|e| minute(e)).collect();
            minutes.dedup();
            let latest: Vec<&Event> = events
                .iter()
                .copied()
                .filter(|e| minute(e) == minute(newest))
                .collect();
            let severity = if latest.iter().any(|e| e.level <= 2) {
                Severity::Fail
            } else {
                Severity::Warning
            };
            let mut finding = Finding::new(
                severity,
                key("preference.title").arg("source", source),
                key("preference.what")
                    .arg("source", source)
                    .arg("count", minutes.len())
                    .arg("when", clock.local_text(newest.time)),
            )
            .cause(key("preference.cause"))
            .step(key("step.application"))
            .step(key("step.gpupdate"))
            .tech(
                key("tech.event"),
                format!(
                    "Application {}",
                    latest
                        .iter()
                        .map(|e| e.id.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
            let mut shown: Vec<&str> = Vec::new();
            for value in latest.iter().flat_map(|e| e.data.values()) {
                let value = value.trim();
                if !value.is_empty() && !shown.contains(&value) {
                    shown.push(value);
                    finding = finding.tech(key("tech.data"), value);
                }
            }
            findings.push(finding);
        }

        let failing = findings.len();
        let summary = if failing > 0 {
            key("summary_failed").arg("count", failing)
        } else {
            key("summary").arg("count", extensions.len())
        };
        result_details.extend(note);
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (label, value) in result_details {
            result = result.detail(label, value);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_with;
    use crate::gpo::testing::{
        LAB_NO_FS01, LAB_OK, as_plain_user, in_domain, key as reg_key, lab_with, last_detail,
    };

    const DRIVE_MAPS: &str = "{5794DAFD-BE60-433F-88A2-1A31939AC01F}";

    #[tokio::test]
    async fn lab_drive_map_to_a_missing_server() {
        // Windows itself calls the run a success (5016 ErrorCode 0, Status
        // 0); only the Application log has the failure, as two events of
        // the same moment: 4098 (drive, GPO, error) and 4117 (the path).
        let r = run_with(&CseFailures, LAB_NO_FS01, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings().len(), 1);
        let f = &r.findings()[0];
        assert_eq!(f.title.get("source"), Some("Group Policy Drive Maps"));
        assert_eq!(f.what.get("count"), Some("1"), "one failed logon, not two");
        let tech: Vec<&str> = f.tech.iter().map(|t| t.value.as_str()).collect();
        assert!(
            tech.iter().any(|t| t.contains(r"'\\fs01\dane'")),
            "{tech:#?}"
        );
        assert!(
            tech.iter().any(|t| t.starts_with("0x80070040")),
            "{tech:#?}"
        );
        // The registry's 0 must not read as "no errors" next to it.
        let drive_maps = r
            .details()
            .iter()
            .find(|d| d.label.get("name") == Some("Group Policy Drive Maps"))
            .unwrap();
        assert_eq!(drive_maps.label.key, "gpo.cse_failures.detail.preference");
        assert_eq!(
            drive_maps.label.get("when"),
            Some(f.what.get("when").unwrap())
        );
    }

    #[test]
    fn codes() {
        assert_eq!(code_text(0), "0");
        assert_eq!(code_text(1222), "1222");
        assert_eq!(code_text(0x8007_0035), "0x80070035");
    }

    #[tokio::test]
    async fn lab_extensions_work() {
        let r = run_with(&CseFailures, LAB_OK, in_domain()).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        // Registry and Security for the computer, Drive Maps for a.nowak,
        // named from the Operational events.
        let names: Vec<(&str, &str)> = r
            .details()
            .iter()
            .map(|d| (d.label.get("name").unwrap(), d.label.get("scope").unwrap()))
            .collect();
        assert_eq!(
            names,
            [
                ("Registry", "gpo.scope.computer"),
                ("Security", "gpo.scope.computer"),
                ("Group Policy Drive Maps", "gpo.scope.user"),
            ]
        );
    }

    #[tokio::test]
    async fn plain_user_still_sees_names() {
        // As a.nowak in the lab: no Operational log, so the names come
        // from Winlogon\GPExtensions, and the user is told the history
        // of failures needs an administrator.
        let r = run_with(&CseFailures, &lab_with(as_plain_user), in_domain()).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        let names: Vec<&str> = r
            .details()
            .iter()
            .filter_map(|d| d.label.get("name"))
            .collect();
        assert_eq!(names, ["Registry", "Security", "Group Policy Drive Maps"]);
        assert_eq!(last_detail(&r), "gpo.operational.denied");
    }

    fn drive_maps_failing(json: &mut serde_json::Value) {
        let path = format!(r"{STATUS}\S-1-5-21-1000-1000-1000-1101\GPExtensions\{DRIVE_MAPS}");
        reg_key(json, &path)["values"]["Status"] = serde_json::json!({"dword": 0x8007_0035_u32});
    }

    #[tokio::test]
    async fn failing_extension_in_the_registry() {
        let r = run_with(&CseFailures, &lab_with(drive_maps_failing), in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        let f = &r.findings()[0];
        assert_eq!(f.title.get("name"), Some("Group Policy Drive Maps"));
        assert_eq!(f.what.get("code"), Some("0x80070035"));
        assert_eq!(f.what.get("scope"), Some("gpo.scope.user"));
    }

    fn event_7016(time: &str) -> serde_json::Value {
        serde_json::json!({
            "log": OPERATIONAL, "provider": super::super::errors::PROVIDER, "id": 7016,
            "level": 2, "time": time, "user": "S-1-5-18",
            "data": {"CSEElaspedTimeInMilliSeconds": "120", "ErrorCode": "2147942453",
                     "CSEExtensionName": "Group Policy Drive Maps",
                     "CSEExtensionId": DRIVE_MAPS.to_ascii_lowercase()}
        })
    }

    #[tokio::test]
    async fn past_failure_of_a_working_extension() {
        let once = lab_with(|json| {
            json["events"]
                .as_array_mut()
                .unwrap()
                .push(event_7016("2026-12-19T08:00:00Z"));
        });
        let r = run_with(&CseFailures, &once, in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert!(
            r.details()
                .iter()
                .any(|d| d.label.key == "gpo.cse_failures.detail.over")
        );

        let often = lab_with(|json| {
            let events = json["events"].as_array_mut().unwrap();
            for t in [
                "2026-12-17T08:00:00Z",
                "2026-12-18T08:00:00Z",
                "2026-12-19T08:00:00Z",
            ] {
                events.push(event_7016(t));
            }
        });
        let r = run_with(&CseFailures, &often, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings()[0].what.get("code"), Some("0x80070035"));
    }

    #[tokio::test]
    async fn failing_now_carries_the_events() {
        let fixture = lab_with(|json| {
            drive_maps_failing(json);
            json["events"]
                .as_array_mut()
                .unwrap()
                .push(event_7016("2026-12-19T18:17:56Z"));
        });
        let r = run_with(&CseFailures, &fixture, in_domain()).await;
        assert_eq!(r.findings().len(), 1, "one finding per extension");
        assert_eq!(
            r.findings()[0].meta.as_ref().unwrap().get("count"),
            Some("1")
        );
    }

    #[tokio::test]
    async fn preference_errors_from_the_application_log() {
        let fixture = lab_with(|json| {
            json["events"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "log": "Application", "provider": "Group Policy Drive Maps", "id": 4098,
                    "level": 3, "time": "2026-12-19T18:17:56Z",
                    "data": {"1": "Z:", "2": "0x80070035 The network path was not found."}
                }));
        });
        let r = run_with(&CseFailures, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        let f = &r.findings()[0];
        assert_eq!(f.title.get("source"), Some("Group Policy Drive Maps"));
        assert_eq!(f.tech.len(), 3);
    }
}
