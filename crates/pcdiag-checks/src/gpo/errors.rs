//! `gpo.errors`: Group Policy errors of the last seven days, grouped and
//! explained (PLAN.md section 5.2).
//!
//! Sources:
//! - System log, source GroupPolicy, errors and warnings: the events a
//!   service desk knows (1058, 1129...). `Security/@UserID` tells the
//!   computer (`S-1-5-18`) from a user; events of other users are left
//!   out, they are not this user's ticket.
//! - `Microsoft-Windows-GroupPolicy/Operational`, only the IDs mapped in
//!   `gpo_events.toml`: they say which call failed against which server
//!   and are added to the System error they explain.
//!
//! The texts come from `gpo_events.toml`; an unmapped error still shows,
//! with its ID and a general text.
//!
//! An error followed by a successful processing of the same scope that
//! reached a domain controller (1500-1503 with a `DCName`) is over: a
//! warning when it came back three times or more, otherwise only a
//! detail. A success without `DCName` does not count: after 1129 Windows
//! writes 1500/1501 for the cached policy in the same second (lab).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use async_trait::async_trait;
use pcdiag_core::probe::{Event, EventFilter};
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, Severity, Text,
};
use serde::Deserialize;

use super::Scope;
use crate::common::{Clock, probe_failed};

pub(crate) const PROVIDER: &str = "Microsoft-Windows-GroupPolicy";
pub(crate) const OPERATIONAL: &str = "Microsoft-Windows-GroupPolicy/Operational";
const COMPUTER_SID: &str = "S-1-5-18";
const DAYS: i64 = 7;
const MAX_EVENTS: usize = 500;
/// Operational details are written before the System error they explain
/// (lab: 7017 21 s and 7326 0 s before 1129).
const EXPLAIN_WINDOW_SECONDS: i64 = 120;
/// Comes back this often after recovering: worth a warning.
const RECURRING: usize = 3;
/// System events of a successful processing: computer/user, no changes
/// or new settings.
const SUCCESS_IDS: [u32; 4] = [1500, 1501, 1502, 1503];

const SOURCE: &str = include_str!("gpo_events.toml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventFile {
    event: Vec<Mapping>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub(crate) enum Log {
    System,
    Operational,
}

impl Log {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Operational => OPERATIONAL,
        }
    }
}

/// One entry of `gpo_events.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mapping {
    pub log: Log,
    pub id: u32,
    #[serde(default)]
    pub when: BTreeMap<String, String>,
    pub text: String,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub args: BTreeMap<String, String>,
    #[allow(dead_code)] // documentation for people, checked by a test
    pub seen: String,
}

impl Mapping {
    fn matches(&self, log: Log, event: &Event) -> bool {
        self.log == log
            && self.id == event.id
            && self
                .when
                .iter()
                .all(|(name, value)| event.data.get(name) == Some(value))
    }

    fn text(&self, suffix: &str, event: &Event) -> Text {
        let mut text = Text::new(format!("{}.{suffix}", self.text));
        for (arg, field) in &self.args {
            if let Some(value) = event.data.get(field) {
                text = text.arg(arg, value);
            }
        }
        text
    }
}

/// The parsed mapping; empty if the file does not parse (a test makes
/// sure it does).
pub(crate) fn mappings() -> &'static [Mapping] {
    static MAPPINGS: OnceLock<Vec<Mapping>> = OnceLock::new();
    MAPPINGS.get_or_init(|| {
        toml::from_str::<EventFile>(SOURCE)
            .map(|f| f.event)
            .unwrap_or_default()
    })
}

fn mapping(log: Log, event: &Event) -> Option<&'static Mapping> {
    mappings().iter().find(|m| m.matches(log, event))
}

pub struct GpoErrors;

fn key(suffix: &str) -> Text {
    Text::new(format!("gpo.errors.{suffix}"))
}

/// Errors of one kind: one mapping, or one unmapped ID.
struct Group<'a> {
    mapping: Option<&'static Mapping>,
    log: Log,
    /// Newest first.
    events: Vec<(Option<Scope>, &'a Event)>,
    explained_by: Vec<&'a Event>,
}

impl Group<'_> {
    fn newest(&self) -> &Event {
        self.events[0].1
    }

    fn scopes(&self) -> BTreeSet<&'static str> {
        self.events
            .iter()
            .filter_map(|(scope, _)| scope.map(Scope::text_key))
            .collect()
    }

    /// Separate incidents: events in the same minute are one (1129 is
    /// written for the computer and the user at once).
    fn occurrences(&self) -> usize {
        self.events
            .iter()
            .map(|(_, e)| e.time / 60)
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// Every scope it hit later processed successfully with a controller.
    fn resolved(&self, successes: &[(Scope, i64)]) -> Option<i64> {
        let mut latest_fix = None;
        let scopes: BTreeSet<Option<Scope>> = self.events.iter().map(|(s, _)| *s).collect();
        for scope in scopes {
            let last_error = self
                .events
                .iter()
                .filter(|(s, _)| *s == scope)
                .map(|(_, e)| e.time)
                .max()?;
            let fix = successes
                .iter()
                .filter(|(s, t)| scope.is_none_or(|scope| scope == *s) && *t > last_error)
                .map(|(_, t)| *t)
                .min()?;
            latest_fix = latest_fix.max(Some(fix));
        }
        latest_fix
    }
}

/// Whose event: `Some(Some(scope))` for the computer or this user,
/// `Some(None)` without an account, `None` for another user.
pub(crate) fn scope_of(event: &Event, user_sid: Option<&str>) -> Option<Option<Scope>> {
    match event.user.as_deref() {
        Some(COMPUTER_SID) => Some(Some(Scope::Computer)),
        Some(sid) if user_sid.is_none_or(|u| u.eq_ignore_ascii_case(sid)) => {
            Some(Some(Scope::User))
        }
        Some(_) => None,
        None => Some(None),
    }
}

#[async_trait]
impl Check for GpoErrors {
    fn id(&self) -> CheckId {
        CheckId::new("gpo.errors")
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
        let since = clock.now - DAYS * 86_400;
        let user_sid = ctx.probes.system.user_sid().await.ok();
        let events = &ctx.probes.events;
        let system_filter = EventFilter {
            ids: vec![],
            providers: vec![PROVIDER.into()],
            since,
            max_events: MAX_EVENTS,
            max_level: Some(3),
        };
        let success_filter = EventFilter {
            ids: SUCCESS_IDS.to_vec(),
            max_level: None,
            ..system_filter.clone()
        };
        let operational_ids: Vec<u32> = mappings()
            .iter()
            .filter(|m| m.log == Log::Operational)
            .map(|m| m.id)
            .collect();
        let operational_filter = EventFilter {
            ids: operational_ids,
            max_level: None,
            ..system_filter.clone()
        };
        let (system, successes, operational) = tokio::join!(
            events.read("System", &system_filter),
            events.read("System", &success_filter),
            events.read(OPERATIONAL, &operational_filter),
        );
        let (system, successes) = match (system, successes) {
            (Ok(s), Ok(ok)) => (s, ok),
            (Err(err), _) | (_, Err(err)) => {
                return probe_failed(self.id(), self.category(), &err);
            }
        };
        // Without the Operational log (disabled, or no access) the System
        // errors still say most of it.
        let note = super::operational_note(&operational);
        let operational = operational.unwrap_or_default();

        let successes: Vec<(Scope, i64)> = successes
            .iter()
            .filter(|e| e.data.get("DCName").is_some_and(|dc| !dc.is_empty()))
            .filter_map(|e| Some((scope_of(e, user_sid.as_deref())??, e.time)))
            .collect();

        let mut groups: Vec<Group> = Vec::new();
        for event in &system {
            let Some(scope) = scope_of(event, user_sid.as_deref()) else {
                continue;
            };
            if SUCCESS_IDS.contains(&event.id) {
                continue;
            }
            let mapping = mapping(Log::System, event);
            let same = |g: &Group| match (g.mapping, mapping) {
                (Some(a), Some(b)) => std::ptr::eq(a, b),
                (None, None) => g.newest().id == event.id,
                _ => false,
            };
            match groups.iter_mut().find(|g| same(g)) {
                Some(group) => group.events.push((scope, event)),
                None => groups.push(Group {
                    mapping,
                    log: Log::System,
                    events: vec![(scope, event)],
                    explained_by: Vec::new(),
                }),
            }
        }
        // Operational details: attached to the System error right after
        // them, or a group of their own.
        let mut alone: Vec<Group> = Vec::new();
        for event in &operational {
            let Some(mapping) = mapping(Log::Operational, event) else {
                continue;
            };
            let explained = groups.iter_mut().find(|g| {
                g.events.iter().any(|(_, e)| {
                    e.level <= 2
                        && e.time >= event.time
                        && e.time - event.time <= EXPLAIN_WINDOW_SECONDS
                })
            });
            if let Some(group) = explained {
                if !group
                    .explained_by
                    .iter()
                    .any(|e| mapping.matches(Log::Operational, e))
                {
                    group.explained_by.push(event);
                }
                continue;
            }
            match alone
                .iter_mut()
                .find(|g| g.mapping.is_some_and(|m| std::ptr::eq(m, mapping)))
            {
                Some(group) => group.events.push((None, event)),
                None => alone.push(Group {
                    mapping: Some(mapping),
                    log: Log::Operational,
                    events: vec![(None, event)],
                    explained_by: Vec::new(),
                }),
            }
        }
        groups.extend(alone);

        let mut findings = Vec::new();
        let mut result_details = Vec::new();
        let mut open = 0;
        for group in &groups {
            let newest = group.newest();
            let when = clock.local_text(newest.time);
            let fixed = group.resolved(&successes);
            let count = group.occurrences();
            let scopes: Vec<&str> = group.scopes().into_iter().collect();
            let detail_state = if fixed.is_some() {
                "state.over"
            } else {
                "state.open"
            };
            result_details.push((
                key("detail")
                    .arg("id", newest.id)
                    .arg("count", count)
                    .arg("when", &when)
                    .arg("state", format!("gpo.errors.{detail_state}")),
                newest.id.to_string(),
            ));
            let severity = match fixed {
                None if newest.level <= 2 => Severity::Fail,
                None => Severity::Warning,
                Some(_) if count >= RECURRING => Severity::Warning,
                Some(_) => continue,
            };
            if fixed.is_none() {
                open += 1;
            }
            let mut meta = key(if fixed.is_some() { "meta_over" } else { "meta" })
                .arg("count", count)
                .arg("when", &when);
            if !scopes.is_empty() {
                meta = meta.arg("scopes", scopes.join(","));
            }
            if let Some(fix) = fixed {
                meta = meta.arg("fixed", clock.local_text(fix));
            }
            let mut finding = match group.mapping {
                Some(m) => {
                    let mut f =
                        Finding::new(severity, m.text("title", newest), m.text("what", newest))
                            .cause(m.text("cause", newest));
                    for step in &m.steps {
                        f = f.step(Text::new(step.clone()));
                    }
                    f
                }
                None => Finding::new(
                    severity,
                    key("unknown.title").arg("id", newest.id),
                    key("unknown.what").arg("id", newest.id),
                )
                .cause(key("unknown.cause"))
                .step(key("step.event_viewer").arg("id", newest.id)),
            }
            .meta(meta)
            .tech(
                key("tech.event"),
                format!("{} {}", group.log.name(), newest.id),
            );
            for (name, label) in [
                ("ErrorCode", "tech.code"),
                ("ErrorDescription", "tech.description"),
            ] {
                if let Some(value) = newest.data.get(name).filter(|v| !v.trim().is_empty()) {
                    finding = finding.tech(key(label), value.trim());
                }
            }
            for detail in &group.explained_by {
                if let Some(m) = mapping(Log::Operational, detail) {
                    finding = finding.tech(
                        m.text("tech", detail),
                        format!("{OPERATIONAL} {}", detail.id),
                    );
                }
            }
            findings.push(finding);
        }

        let summary = if open > 0 {
            key("summary_open").arg("count", open)
        } else if groups.is_empty() {
            key("summary").arg("days", DAYS)
        } else {
            key("summary_over").arg("count", groups.len())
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
    use pcdiag_core::locale::Catalog;

    use super::*;
    use crate::common::testing::run_with;
    use crate::gpo::testing::{
        LAB_NO_DC, LAB_NO_GPT, LAB_OK, as_plain_user, in_domain, lab_with, last_detail,
    };

    #[test]
    fn mapping_file_parses_and_has_texts() {
        let parsed: EventFile = toml::from_str(SOURCE).unwrap();
        assert_eq!(parsed.event.len(), mappings().len());
        let catalog = Catalog::polish();
        let mut seen = BTreeSet::new();
        for m in mappings() {
            assert!(
                seen.insert((m.id, m.log.name(), format!("{:?}", m.when))),
                "{} listed twice",
                m.id
            );
            assert!(
                !m.seen.trim().is_empty(),
                "{}: say where it was verified",
                m.id
            );
            let mut suffixes = vec!["title", "what", "cause"];
            if m.log == Log::Operational {
                suffixes.push("tech");
            }
            for suffix in suffixes {
                let text = format!("{}.{suffix}", m.text);
                assert!(catalog.contains(&text), "no text {text}");
                for arg in catalog.required_args(&text) {
                    assert!(
                        m.args.contains_key(&arg)
                            || ["count", "when", "scopes"].contains(&arg.as_str()),
                        "{text}: {arg} comes from nowhere"
                    );
                }
            }
            for step in &m.steps {
                assert!(catalog.contains(step), "no step {step}");
                assert!(
                    catalog.required_args(step).is_empty(),
                    "{step} needs arguments"
                );
            }
        }
    }

    #[tokio::test]
    async fn lab_blocked_port_is_over_after_gpupdate() {
        // 1129 at 18:59 (computer and user), explained by 7017 and 7326;
        // gpupdate at 19:17 reached DC01 for both.
        let r = run_with(&GpoErrors, LAB_OK, in_domain()).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().key, "gpo.errors.summary_over");
        let d = &r.details()[0];
        assert_eq!(d.value, "1129");
        assert_eq!(d.label.get("count"), Some("1"));
        assert_eq!(d.label.get("when"), Some("2026-12-19 18:59"));
        assert_eq!(d.label.get("state"), Some("gpo.errors.state.over"));
    }

    #[tokio::test]
    async fn plain_user_is_told_the_details_need_an_administrator() {
        let fixture = lab_with(|json| {
            before_gpupdate(json);
            as_plain_user(json);
        });
        let r = run_with(&GpoErrors, &fixture, in_domain()).await;
        // The System log is enough for the error itself.
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.findings()[0].title.key, "gpo.event.no_dc_network.title");
        assert_eq!(last_detail(&r), "gpo.operational.denied");
    }

    #[tokio::test]
    async fn lab_gpt_ini_access_denied() {
        // 2026-12-21 18:15: a.nowak may not read gpt.ini of "Ksiegowosc -
        // dyski" (System 1058, ErrorCode 5), and the Operational 7017
        // says which read failed.
        const GPT: &str = r"\\firma.local\SysVol\firma.local\Policies\{E2D63B14-49C6-4B82-93FD-442EA6BAD621}\gpt.ini";
        let r = run_with(&GpoErrors, LAB_NO_GPT, in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        let f = &r.findings()[0];
        assert_eq!(f.title.key, "gpo.event.gpo_file_unreadable.title");
        assert_eq!(f.what.get("path"), Some(GPT));
        assert_eq!(f.what.get("code"), Some("5"));
        let meta = f.meta.as_ref().unwrap();
        assert_eq!(meta.get("scopes"), Some("gpo.scope.user"));
        let read = f
            .tech
            .iter()
            .find(|t| t.label.key == "gpo.event.file_read_failed.tech")
            .expect("7017 attached");
        assert_eq!(read.label.get("target"), Some(GPT));
    }

    #[tokio::test]
    async fn lab_logon_without_a_domain_controller() {
        // 2026-12-21 18:25: a.nowak logs on with DC01 off; after 96 s
        // Windows gives up with System 1053 (ErrorCode 1355), and the
        // Operational 7017 says it was the lookup of her account.
        let r = run_with(&GpoErrors, LAB_NO_DC, in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        let f = &r.findings()[0];
        assert_eq!(f.title.key, "gpo.event.account_lookup_failed.title");
        assert_eq!(f.what.get("code"), Some("1355"));
        assert_eq!(
            f.meta.as_ref().unwrap().get("scopes"),
            Some("gpo.scope.user")
        );
        let lookup = f
            .tech
            .iter()
            .find(|t| t.label.key == "gpo.event.account_query_failed.tech")
            .expect("7017 attached");
        assert_eq!(lookup.label.get("ms"), Some("96156"));
    }

    /// The lab fixture up to the blocked port: no gpupdate afterwards.
    fn before_gpupdate(json: &mut serde_json::Value) {
        json["events"]
            .as_array_mut()
            .unwrap()
            .retain(|e| e["time"].as_str().unwrap() < "2026-12-19T18:00:00Z");
    }

    #[tokio::test]
    async fn lab_blocked_port_while_it_lasts() {
        let r = run_with(&GpoErrors, &lab_with(before_gpupdate), in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.summary().get("count"), Some("1"));
        let f = &r.findings()[0];
        assert_eq!(f.title.key, "gpo.event.no_dc_network.title");
        assert_eq!(f.what.get("code"), Some("1222"));
        let meta = f.meta.as_ref().unwrap();
        assert_eq!(
            meta.get("scopes"),
            Some("gpo.scope.computer,gpo.scope.user")
        );
        // 7017 (LDAP bind to DC01) and 7326 explain it, once each.
        let tech: Vec<&str> = f.tech.iter().map(|t| t.label.key.as_str()).collect();
        assert_eq!(
            tech,
            [
                "gpo.errors.tech.event",
                "gpo.errors.tech.code",
                "gpo.errors.tech.description",
                "gpo.event.ldap_bind_failed.tech",
                "gpo.event.dc_discovery_failed.tech",
            ]
        );
        let ldap = &f.tech[3].label;
        assert_eq!(ldap.get("target"), Some("DC01.firma.local"));
        assert_eq!(ldap.get("code"), Some("58"));
    }

    #[tokio::test]
    async fn cached_success_does_not_end_the_error() {
        // Keep the 1500/1501 written with the 1129 (no DCName): still open.
        let fixture = lab_with(|json| {
            json["events"]
                .as_array_mut()
                .unwrap()
                .retain(|e| e["time"].as_str().unwrap() <= "2026-12-19T17:59:38Z");
        });
        let r = run_with(&GpoErrors, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
    }

    #[tokio::test]
    async fn unmapped_error_is_reported_with_its_id() {
        let fixture = lab_with(|json| {
            json["events"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "log": "System", "provider": PROVIDER, "id": 1096, "level": 2,
                    "time": "2026-12-19T18:19:00Z", "user": "S-1-5-18",
                    "data": {"ErrorCode": "13", "ErrorDescription": "The data is invalid. "}
                }));
        });
        let r = run_with(&GpoErrors, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        let f = &r.findings()[0];
        assert_eq!(f.title.key, "gpo.errors.unknown.title");
        assert_eq!(f.title.get("id"), Some("1096"));
        assert_eq!(f.tech[2].value, "The data is invalid.");
    }

    #[tokio::test]
    async fn other_users_errors_are_not_this_ticket() {
        let fixture = lab_with(|json| {
            before_gpupdate(json);
            for e in json["events"].as_array_mut().unwrap() {
                if e["user"] == "S-1-5-21-1000-1000-1000-1101" {
                    e["user"] = "S-1-5-21-1000-1000-1000-1102".into();
                }
            }
        });
        let r = run_with(&GpoErrors, &fixture, in_domain()).await;
        let meta = r.findings()[0].meta.as_ref().unwrap();
        assert_eq!(meta.get("scopes"), Some("gpo.scope.computer"));
    }

    #[tokio::test]
    async fn recurring_error_stays_a_warning() {
        let fixture = lab_with(|json| {
            let events = json["events"].as_array_mut().unwrap();
            let error = events.iter().find(|e| e["id"] == 1129).unwrap().clone();
            for time in ["2026-12-18T09:00:00Z", "2026-12-18T12:00:00Z"] {
                let mut e = error.clone();
                e["time"] = time.into();
                events.push(e);
            }
        });
        let r = run_with(&GpoErrors, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Warning);
        let meta = r.findings()[0].meta.as_ref().unwrap();
        assert_eq!(meta.key, "gpo.errors.meta_over");
        assert_eq!(meta.get("count"), Some("3"));
        assert_eq!(meta.get("fixed"), Some("2026-12-19 19:17"));
    }

    #[tokio::test]
    async fn quiet_week() {
        let fixture = lab_with(|json| {
            json["events"] = serde_json::json!([]);
        });
        let r = run_with(&GpoErrors, &fixture, in_domain()).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "gpo.errors.summary");
    }
}
