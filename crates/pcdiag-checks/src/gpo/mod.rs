//! Group Policy checks of the service desk mode (PLAN.md section 5.2).
//!
//! The Group Policy service keeps what it did last in the registry, under
//! `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State`:
//! one key for the computer (`Machine`) and one per user, named by the
//! user's SID. Each has the time and result of the last processing
//! (`Extension-List\{00000000-...}`), the GPOs it considered (`GPO-List`,
//! with the reason a GPO was filtered out) and the links it found
//! (`GPLink-List`). `gpresult` shows the same data, but needs RSoP, and
//! RSoP of the computer needs an administrator; this key does not (seen
//! in the lab as a user without administrator rights).

use pcdiag_core::probe::Hive;
use pcdiag_core::{Ctx, ProbeError, ProbeResult, Text};

pub mod applied;
pub mod cse_failures;
pub mod duration;
pub mod errors;
pub mod gpt_access;
pub mod last_apply;
pub mod slow_link;

pub(crate) const STATE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State";
/// Results of the client side extensions, per scope.
pub(crate) const STATUS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Status";

/// The subkey of `Extension-List` for the processing as a whole (the
/// others belong to client side extensions).
const CORE_EXTENSION: &str = "{00000000-0000-0000-0000-000000000000}";

/// Seconds between 1601-01-01 (FILETIME) and 1970-01-01.
const FILETIME_EPOCH_SECONDS: i64 = 11_644_473_600;

/// Whose policy: the computer's or the user's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Scope {
    Computer,
    User,
}

impl Scope {
    /// Key of the Polish name ("komputer", "użytkownik").
    pub(crate) fn text_key(self) -> &'static str {
        match self {
            Self::Computer => "gpo.scope.computer",
            Self::User => "gpo.scope.user",
        }
    }
}

/// The subkey of `State` for a scope: `Machine` or the user's SID.
/// What a failed read of the Operational log hides, as a detail. Only
/// administrators may read that log (its channelAccess), so a user who
/// is not one sees less, and is told so instead of seeing nothing.
pub(crate) fn operational_note<T>(read: &ProbeResult<T>) -> Option<(Text, String)> {
    match read {
        Ok(_) => None,
        Err(ProbeError::AccessDenied) => Some((Text::new("gpo.operational.denied"), String::new())),
        Err(err) => Some((Text::new("gpo.operational.failed"), err.to_string())),
    }
}

pub(crate) async fn state_key(ctx: &Ctx, scope: Scope) -> ProbeResult<String> {
    match scope {
        Scope::Computer => Ok("Machine".to_owned()),
        Scope::User => ctx.probes.system.user_sid().await,
    }
}

/// The last processing of one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Processing {
    /// FILETIME (100 ns since 1601, UTC).
    pub start: u64,
    pub end: u64,
    /// Win32 error code of the result; 0 is success.
    pub status: u32,
}

impl Processing {
    /// End, seconds since 1970 (UTC).
    pub(crate) fn end_seconds(&self) -> i64 {
        filetime_seconds(self.end)
    }

    pub(crate) fn duration_ms(&self) -> u64 {
        self.end.saturating_sub(self.start) / 10_000
    }
}

pub(crate) fn filetime_seconds(filetime: u64) -> i64 {
    i64::try_from(filetime / 10_000_000).unwrap_or(i64::MAX) - FILETIME_EPOCH_SECONDS
}

/// The last processing recorded under `State\<key>`; `None` when there
/// is none (the key or its values are missing).
pub(crate) async fn last_processing(ctx: &Ctx, key: &str) -> ProbeResult<Option<Processing>> {
    let path = format!(r"{STATE}\{key}\Extension-List\{CORE_EXTENSION}");
    let Some(values) = ctx
        .probes
        .registry
        .values(Hive::LocalMachine, &path)
        .await?
    else {
        return Ok(None);
    };
    let dword = |name: &str| {
        values
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.as_u64())
    };
    let time = |prefix: &str| -> Option<u64> {
        Some((dword(&format!("{prefix}Hi"))? << 32) | dword(&format!("{prefix}Lo"))?)
    };
    let (Some(start), Some(end), Some(status)) =
        (time("StartTime"), time("EndTime"), dword("Status"))
    else {
        return Ok(None);
    };
    Ok(Some(Processing {
        start,
        end,
        status: u32::try_from(status).unwrap_or(u32::MAX),
    }))
}

#[cfg(test)]
pub(crate) mod testing {
    /// The healthy lab client (`fixtures/gpo/lab_ok.json`).
    pub(crate) const LAB_OK: &str = include_str!("../../../../fixtures/gpo/lab_ok.json");

    /// The lab client with `fs01` gone from DNS, after a.nowak logged on
    /// again (`fixtures/gpo/lab_no_fs01.json`): Drive Maps could not map
    /// Z: to \\fs01\dane.
    pub(crate) const LAB_NO_FS01: &str = include_str!("../../../../fixtures/gpo/lab_no_fs01.json");

    /// The lab client with "Authenticated Users" taken off the SYSVOL
    /// folder of "Ksiegowosc - dyski", after a.nowak's gpupdate
    /// (`fixtures/gpo/lab_no_gpt.json`): 1058, access denied.
    pub(crate) const LAB_NO_GPT: &str = include_str!("../../../../fixtures/gpo/lab_no_gpt.json");

    /// The lab client logging a.nowak on with DC01 turned off
    /// (`fixtures/gpo/lab_no_dc.json`): 1053 after 96 s, error 1355.
    pub(crate) const LAB_NO_DC: &str = include_str!("../../../../fixtures/gpo/lab_no_dc.json");

    /// `LAB_OK` with `edit` applied to its JSON.
    pub(crate) fn lab_with(edit: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut json: serde_json::Value = serde_json::from_str(LAB_OK).unwrap();
        edit(&mut json);
        json.to_string()
    }

    /// The registry key of `json` at `path` (exact spelling).
    pub(crate) fn key<'a>(
        json: &'a mut serde_json::Value,
        path: &str,
    ) -> &'a mut serde_json::Value {
        json["registry"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|k| k["path"] == path)
            .unwrap_or_else(|| panic!("no key {path}"))
    }

    /// What a user who is not an administrator gets: the Group Policy
    /// Operational log refuses to be read (its channelAccess allows
    /// SYSTEM, administrators and service accounts only; lab, a.nowak).
    pub(crate) fn as_plain_user(json: &mut serde_json::Value) {
        json["event_errors"] = serde_json::json!({
            "Microsoft-Windows-GroupPolicy/Operational": {"kind": "access_denied"}
        });
    }

    /// The last detail of `result`, by key.
    pub(crate) fn last_detail(result: &pcdiag_core::CheckResult) -> &str {
        result.details().last().map_or("", |d| d.label.key.as_str())
    }

    pub(crate) fn in_domain() -> pcdiag_core::Environment {
        pcdiag_core::Environment {
            domain: Some("firma.local".into()),
            ..pcdiag_core::Environment::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetimes_from_the_lab() {
        // State\Machine of the lab client; gpresult said "Last time Group
        // Policy was applied: 12/19/2026 at 7:17:43 PM" (UTC+1).
        let p = Processing {
            start: 0x01dd_8fe5_3d9b_27c1,
            end: 0x01dd_8fe5_3dc7_0c04,
            status: 0,
        };
        let end = p.end_seconds();
        assert_eq!(
            pcdiag_core::probe::events::format_system_time(end),
            "2026-12-19T18:17:43.000Z"
        );
        assert_eq!(p.duration_ms(), 287);
    }
}
