//! `gpo.applied`: which GPOs apply to the computer and the user, and why
//! the others were filtered out (PLAN.md section 5.2).
//!
//! Source: `State\<Machine|SID>\GPO-List\<n>`, the list the last
//! processing worked from, readable without administrator rights (the
//! plan named RSoP, which needs them for the computer). Per GPO:
//! `AccessDenied` 1 = security filtering ("Denied (Security)" in
//! gpresult), `WQLFilterPass` 0 = WMI filter false, `GPO-Disabled` 1 =
//! this half of the GPO is disabled, and a zero `Version` word of this
//! side (low for the computer, high for the user) = no settings, "Not
//! Applied (Empty)". `Version` is not the version in gpt.ini (user in
//! the high word, computer in the low one): in the lab an applied GPO
//! had the version of its own side in both words ("komputery"
//! 0x00010001, gpt.ini 1; "dyski" 0x00020002, gpt.ini 0x00020000), the
//! denied one 0xFFFF0001 and Local Group Policy 0. Either word of the
//! own side is then right. A GPO with settings only for the other side
//! is not in the list at all, only its link is (lab 2026-12-21: a GPO
//! with one user setting linked to the computers' OU); gpresult does not
//! show it either, so neither does this check. Checked against gpresult
//! in the lab: two applied and two filtered for the computer, one
//! applied for a.nowak.
//! Disabled links come from `GPLink-List` (`Enabled` 0); the GPO itself
//! is then not in the list, so only its path is known.

use async_trait::async_trait;
use pcdiag_core::probe::{Hive, RegValue};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeResult, Severity,
    Text,
};

use super::{STATE, Scope, state_key};
use crate::common::probe_failed;

pub struct Applied;

fn key(suffix: &str) -> Text {
    Text::new(format!("gpo.applied.{suffix}"))
}

/// Why a GPO from the list does or does not apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Applied,
    Security,
    WmiFilter,
    Disabled,
    Empty,
}

impl State {
    fn text_key(self) -> &'static str {
        match self {
            Self::Applied => "gpo.applied.state.applied",
            Self::Security => "gpo.applied.state.security",
            Self::WmiFilter => "gpo.applied.state.wmi",
            Self::Disabled => "gpo.applied.state.disabled",
            Self::Empty => "gpo.applied.state.empty",
        }
    }
}

/// One entry of `GPO-List`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Gpo {
    pub scope: Scope,
    /// `{GUID}`, or "Local Group Policy".
    pub id: String,
    pub name: String,
    pub state: State,
}

impl Gpo {
    pub(crate) fn is_domain(&self) -> bool {
        self.id.starts_with('{')
    }
}

fn number(values: &[(String, RegValue)], name: &str) -> Option<u64> {
    values
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_u64())
}

fn text(values: &[(String, RegValue)], name: &str) -> Option<String> {
    values
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_str())
        .map(str::to_owned)
}

/// Numbered subkeys of `path` in numeric order.
async fn numbered(ctx: &Ctx, path: &str) -> ProbeResult<Vec<String>> {
    let mut keys = ctx
        .probes
        .registry
        .subkeys(Hive::LocalMachine, path)
        .await?;
    keys.sort_by_key(|k| k.parse::<u32>().unwrap_or(u32::MAX));
    Ok(keys)
}

/// The GPO list of one scope, in the order processing used.
pub(crate) async fn gpo_list(ctx: &Ctx, scope: Scope, name: &str) -> ProbeResult<Vec<Gpo>> {
    let base = format!(r"{STATE}\{name}\GPO-List");
    let mut list = Vec::new();
    for sub in numbered(ctx, &base).await? {
        let Some(values) = ctx
            .probes
            .registry
            .values(Hive::LocalMachine, &format!(r"{base}\{sub}"))
            .await?
        else {
            continue;
        };
        let Some(id) = text(&values, "GPOID") else {
            continue;
        };
        let version = number(&values, "Version").unwrap_or(0);
        let half = match scope {
            Scope::Computer => version & 0xFFFF,
            Scope::User => version >> 16,
        };
        let state = if number(&values, "AccessDenied") == Some(1) {
            State::Security
        } else if number(&values, "WQLFilterPass") == Some(0) {
            State::WmiFilter
        } else if number(&values, "GPO-Disabled") == Some(1) {
            State::Disabled
        } else if half == 0 {
            State::Empty
        } else {
            State::Applied
        };
        list.push(Gpo {
            scope,
            name: text(&values, "DisplayName").unwrap_or_else(|| id.clone()),
            id,
            state,
        });
    }
    Ok(list)
}

/// `DsPath` and `SOM` of the disabled links of one scope.
async fn disabled_links(ctx: &Ctx, name: &str) -> ProbeResult<Vec<(String, String)>> {
    let base = format!(r"{STATE}\{name}\GPLink-List");
    let mut links = Vec::new();
    for sub in numbered(ctx, &base).await? {
        let Some(values) = ctx
            .probes
            .registry
            .values(Hive::LocalMachine, &format!(r"{base}\{sub}"))
            .await?
        else {
            continue;
        };
        if number(&values, "Enabled") == Some(0) {
            links.push((
                text(&values, "DsPath").unwrap_or_default(),
                text(&values, "SOM").unwrap_or_default(),
            ));
        }
    }
    Ok(links)
}

#[async_trait]
impl Check for Applied {
    fn id(&self) -> CheckId {
        CheckId::new("gpo.applied")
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
        let mut gpos = Vec::new();
        let mut links = Vec::new();
        for scope in [Scope::Computer, Scope::User] {
            let Ok(name) = state_key(ctx, scope).await else {
                continue;
            };
            match tokio::join!(gpo_list(ctx, scope, &name), disabled_links(ctx, &name)) {
                (Ok(list), Ok(disabled)) => {
                    gpos.extend(list);
                    links.extend(disabled.into_iter().map(|l| (scope, l)));
                }
                (Err(err), _) | (_, Err(err)) if scope == Scope::Computer => {
                    return probe_failed(self.id(), self.category(), &err);
                }
                _ => {}
            }
        }

        let applied = |scope: Scope| {
            gpos.iter()
                .filter(|g| g.scope == scope && g.state == State::Applied)
                .count()
        };
        let filtered = gpos
            .iter()
            .filter(|g| !matches!(g.state, State::Applied | State::Empty))
            .count();
        let computer_domain = gpos
            .iter()
            .filter(|g| g.scope == Scope::Computer && g.is_domain())
            .count();
        let mut findings = Vec::new();
        if computer_domain > 0
            && !gpos
                .iter()
                .any(|g| g.scope == Scope::Computer && g.is_domain() && g.state == State::Applied)
        {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("none.title"),
                    key("none.what").arg("count", computer_domain),
                )
                .cause(key("none.cause"))
                .step(key("step.gpresult")),
            );
        }

        let summary = key("summary")
            .arg("computer", applied(Scope::Computer))
            .arg("user", applied(Scope::User))
            .arg("filtered", filtered);
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for gpo in &gpos {
            result = result.detail(
                key("detail.gpo")
                    .arg("scope", gpo.scope.text_key())
                    .arg("name", &gpo.name)
                    .arg("state", gpo.state.text_key()),
                gpo.id.clone(),
            );
        }
        for (scope, (path, som)) in links {
            result = result.detail(
                key("detail.link_disabled")
                    .arg("scope", scope.text_key())
                    .arg("som", som),
                path,
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Status;

    use super::*;
    use crate::common::testing::run_with;
    use crate::gpo::testing::{LAB_OK, in_domain, key as reg_key, lab_with};

    #[tokio::test]
    async fn lab_matches_gpresult() {
        let r = run_with(&Applied, LAB_OK, in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        let rows: Vec<(&str, &str)> = r
            .details()
            .iter()
            .map(|d| (d.label.get("name").unwrap(), d.label.get("state").unwrap()))
            .collect();
        // gpresult /r: computer Applied "Ksiegowosc - komputery" and
        // "Default Domain Policy", filtered "Local Group Policy" (Not
        // Applied (Empty)) and "Ksiegowosc - odfiltrowane" (Denied
        // (Security)); a.nowak: "Ksiegowosc - dyski".
        assert_eq!(
            rows,
            [
                ("Local Group Policy", "gpo.applied.state.empty"),
                ("Ksiegowosc - komputery", "gpo.applied.state.applied"),
                ("Ksiegowosc - odfiltrowane", "gpo.applied.state.security"),
                ("Default Domain Policy", "gpo.applied.state.applied"),
                ("Local Group Policy", "gpo.applied.state.empty"),
                ("Ksiegowosc - dyski", "gpo.applied.state.applied"),
            ]
        );
        assert_eq!(r.summary().get("computer"), Some("2"));
        assert_eq!(r.summary().get("user"), Some("1"));
        assert_eq!(r.summary().get("filtered"), Some("1"));
    }

    const MACHINE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine";

    #[tokio::test]
    async fn wmi_filter_and_disabled_link() {
        let fixture = lab_with(|json| {
            let gpo = reg_key(json, &format!(r"{MACHINE}\GPO-List\1"));
            gpo["values"]["WQLFilterPass"] = serde_json::json!({"dword": 0});
            let link = reg_key(json, &format!(r"{MACHINE}\GPLink-List\2"));
            link["values"]["Enabled"] = serde_json::json!({"dword": 0});
        });
        let r = run_with(&Applied, &fixture, in_domain()).await;
        let states: Vec<&str> = r
            .details()
            .iter()
            .map(|d| d.label.get("state").unwrap_or(d.label.key.as_str()))
            .collect();
        assert_eq!(states[1], "gpo.applied.state.wmi");
        assert_eq!(states.last(), Some(&"gpo.applied.detail.link_disabled"));
        assert_eq!(
            r.details().last().unwrap().value,
            "cn={d10b37e3-134a-4ca5-b2eb-565d606955f8},cn=policies,cn=system,DC=firma,DC=local"
        );
    }

    #[tokio::test]
    async fn no_domain_gpo_applies_to_the_computer() {
        let fixture = lab_with(|json| {
            for n in ["1", "3"] {
                let gpo = reg_key(json, &format!(r"{MACHINE}\GPO-List\{n}"));
                gpo["values"]["AccessDenied"] = serde_json::json!({"dword": 1});
            }
        });
        let r = run_with(&Applied, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.findings()[0].what.get("count"), Some("3"));
    }
}
