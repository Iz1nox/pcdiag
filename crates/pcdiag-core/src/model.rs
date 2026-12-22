//! Result model (PLAN.md section 3.1): what a check returns.
//!
//! One check can report many independent problems (`Finding`s), e.g. one
//! GPO check finds both a failing drive map and a skipped printer policy.
//! The status of the whole check is derived from its findings, so the two
//! can never disagree.

use serde::{Deserialize, Serialize};

use crate::id::{CheckId, FixId};
use crate::redact::scan::Rewrite;
use crate::text::Text;

/// Outcome of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Checked, no problems.
    Ok,
    /// Checked, at least one warning and no failure.
    Warning,
    /// Checked, at least one problem.
    Fail,
    /// Not checked on purpose (no admin rights, not in a domain, offline).
    Skipped,
    /// The check itself failed or timed out: the diagnosis is incomplete.
    Error,
}

/// Severity of a single finding. A finding is always a problem, so it is
/// either a warning or a failure; "OK" findings do not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warning,
    Fail,
}

impl From<Severity> for Status {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Warning => Status::Warning,
            Severity::Fail => Status::Fail,
        }
    }
}

/// Area a check belongs to. Used for grouping in the UI and reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    System,
    Storage,
    Performance,
    Security,
    Updates,
    Stability,
    Network,
    Power,
    Time,
    Domain,
    Gpo,
    Profile,
    Certificates,
    Printing,
}

/// Program mode (PLAN.md section 1). Service desk runs the home checks too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Mode {
    #[serde(rename = "home")]
    Home,
    #[serde(rename = "desk")]
    ServiceDesk,
}

/// One labelled value, e.g. `Kod` → `0x80070035`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detail {
    pub label: Text,
    pub value: String,
}

/// One concrete problem found by a check (one row in the results list).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    /// "Dysk H: nie podłącza się"
    pub title: Text,
    /// "Mapowanie dysków · 3× dziś, ostatnio 20:59"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Text>,
    /// What happened ("Co się stało").
    pub what: Text,
    /// Likely cause ("Prawdopodobna przyczyna").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<Text>,
    /// What to check, in order ("Co sprawdzić").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Text>,
    /// Technical block: event, code, GPO, item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tech: Vec<Detail>,
    /// Fixes that can be run locally.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixes: Vec<FixId>,
    /// Why there is no local fix, e.g. "requires a change in AD".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_note: Option<Text>,
}

impl Finding {
    #[must_use]
    pub fn new(severity: Severity, title: Text, what: Text) -> Self {
        Self {
            severity,
            title,
            meta: None,
            what,
            cause: None,
            steps: Vec::new(),
            tech: Vec::new(),
            fixes: Vec::new(),
            fix_note: None,
        }
    }

    #[must_use]
    pub fn warning(title: Text, what: Text) -> Self {
        Self::new(Severity::Warning, title, what)
    }

    #[must_use]
    pub fn fail(title: Text, what: Text) -> Self {
        Self::new(Severity::Fail, title, what)
    }

    #[must_use]
    pub fn meta(mut self, meta: Text) -> Self {
        self.meta = Some(meta);
        self
    }

    #[must_use]
    pub fn cause(mut self, cause: Text) -> Self {
        self.cause = Some(cause);
        self
    }

    #[must_use]
    pub fn step(mut self, step: Text) -> Self {
        self.steps.push(step);
        self
    }

    #[must_use]
    pub fn tech(mut self, label: Text, value: impl Into<String>) -> Self {
        self.tech.push(Detail {
            label,
            value: value.into(),
        });
        self
    }

    #[must_use]
    pub fn fix(mut self, fix: FixId) -> Self {
        self.fixes.push(fix);
        self
    }

    #[must_use]
    pub fn fix_note(mut self, note: Text) -> Self {
        self.fix_note = Some(note);
        self
    }
}

/// Result of one check.
///
/// Built only through constructors, which keep the invariants:
/// - `Ok` / `Warning` / `Fail` is the worst severity among `findings`
///   (no findings = `Ok`);
/// - `Skipped` and `Error` carry no findings, the reason is in `summary`.
///
/// The same invariants are checked when reading a result back from JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawCheckResult")]
pub struct CheckResult {
    id: CheckId,
    category: Category,
    status: Status,
    summary: Text,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    details: Vec<Detail>,
    duration_ms: u64,
}

impl CheckResult {
    /// The check ran; its status follows from the findings.
    #[must_use]
    pub fn evaluated(
        id: CheckId,
        category: Category,
        summary: Text,
        findings: Vec<Finding>,
    ) -> Self {
        let status = worst_status(&findings);
        Self {
            id,
            category,
            status,
            summary,
            findings,
            details: Vec::new(),
            duration_ms: 0,
        }
    }

    /// The check was not run on purpose; `reason` explains why.
    #[must_use]
    pub fn skipped(id: CheckId, category: Category, reason: Text) -> Self {
        Self::without_findings(id, category, Status::Skipped, reason)
    }

    /// The check failed or timed out; `reason` explains what went wrong.
    #[must_use]
    pub fn error(id: CheckId, category: Category, reason: Text) -> Self {
        Self::without_findings(id, category, Status::Error, reason)
    }

    fn without_findings(id: CheckId, category: Category, status: Status, summary: Text) -> Self {
        Self {
            id,
            category,
            status,
            summary,
            findings: Vec::new(),
            details: Vec::new(),
            duration_ms: 0,
        }
    }

    /// Adds a fact for the technician (versions, DC name...).
    #[must_use]
    pub fn detail(mut self, label: Text, value: impl Into<String>) -> Self {
        self.details.push(Detail {
            label,
            value: value.into(),
        });
        self
    }

    /// Sets the run time. Called by the runner, not by checks.
    #[must_use]
    pub fn with_duration_ms(mut self, duration_ms: u64) -> Self {
        self.duration_ms = duration_ms;
        self
    }

    #[must_use]
    pub fn id(&self) -> &CheckId {
        &self.id
    }

    #[must_use]
    pub fn category(&self) -> Category {
        self.category
    }

    #[must_use]
    pub fn status(&self) -> Status {
        self.status
    }

    #[must_use]
    pub fn summary(&self) -> &Text {
        &self.summary
    }

    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    #[must_use]
    pub fn details(&self) -> &[Detail] {
        &self.details
    }

    /// Lets `rewrite` change every word that came from the computer.
    pub(crate) fn rewrite(&mut self, rewrite: &mut impl Rewrite) {
        let detail = |rewrite: &mut _, detail: &mut Detail| {
            Rewrite::text(rewrite, &mut detail.label);
            Rewrite::value(rewrite, &detail.label.key, &mut detail.value);
        };
        rewrite.text(&mut self.summary);
        for finding in &mut self.findings {
            rewrite.text(&mut finding.title);
            rewrite.text(&mut finding.what);
            for text in finding
                .meta
                .iter_mut()
                .chain(&mut finding.cause)
                .chain(&mut finding.steps)
                .chain(&mut finding.fix_note)
            {
                rewrite.text(text);
            }
            for line in &mut finding.tech {
                detail(rewrite, line);
            }
        }
        for line in &mut self.details {
            detail(rewrite, line);
        }
    }

    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        self.duration_ms
    }
}

fn worst_status(findings: &[Finding]) -> Status {
    findings
        .iter()
        .map(|f| f.severity)
        .max()
        .map_or(Status::Ok, Status::from)
}

/// Shape of a result as stored in JSON, before the invariants are checked.
#[derive(Deserialize)]
struct RawCheckResult {
    id: CheckId,
    category: Category,
    status: Status,
    summary: Text,
    #[serde(default)]
    findings: Vec<Finding>,
    #[serde(default)]
    details: Vec<Detail>,
    duration_ms: u64,
}

impl TryFrom<RawCheckResult> for CheckResult {
    type Error = String;

    fn try_from(raw: RawCheckResult) -> Result<Self, Self::Error> {
        let consistent = match raw.status {
            Status::Skipped | Status::Error => raw.findings.is_empty(),
            Status::Ok | Status::Warning | Status::Fail => {
                raw.status == worst_status(&raw.findings)
            }
        };
        if !consistent {
            return Err(format!(
                "check {}: status {:?} does not match its findings",
                raw.id, raw.status
            ));
        }
        Ok(Self {
            id: raw.id,
            category: raw.category,
            status: raw.status,
            summary: raw.summary,
            findings: raw.findings,
            details: raw.details,
            duration_ms: raw.duration_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(key: &str) -> Text {
        Text::new(key)
    }

    fn warning() -> Finding {
        Finding::warning(t("x.warn.title"), t("x.warn.what"))
    }

    fn fail() -> Finding {
        Finding::fail(t("x.fail.title"), t("x.fail.what"))
    }

    fn evaluated(findings: Vec<Finding>) -> CheckResult {
        CheckResult::evaluated(
            CheckId::new("gpo.cse_failures"),
            Category::Gpo,
            t("s.s"),
            findings,
        )
    }

    /// The "Dysk H:" problem from docs/design/wyniki-gpo.png.
    fn drive_h_result() -> CheckResult {
        let finding = Finding::fail(
            t("gpo.drive_map.title").arg("drive", "H:"),
            t("gpo.drive_map.what").arg("drive", "H:"),
        )
        .meta(t("gpo.drive_map.meta").arg("count", 3).arg("last", "20:59"))
        .cause(t("gpo.drive_map.cause").arg("path", r"\\fs01\home$"))
        .step(t("gpo.drive_map.step_ping").arg("server", "fs01"))
        .step(t("gpo.drive_map.step_open").arg("path", r"\\fs01\home$"))
        .tech(t("tech.event"), "4098 · Group Policy Drive Maps")
        .tech(t("tech.code"), "0x80070035")
        .fix(FixId::new("gpo.gpupdate_force"));
        evaluated(vec![warning(), finding])
            .detail(t("detail.dc"), "DC01")
            .with_duration_ms(412)
    }

    #[test]
    fn status_is_derived_from_findings() {
        assert_eq!(evaluated(vec![]).status(), Status::Ok);
        assert_eq!(evaluated(vec![warning()]).status(), Status::Warning);
        assert_eq!(
            evaluated(vec![warning(), warning()]).status(),
            Status::Warning
        );
        assert_eq!(evaluated(vec![warning(), fail()]).status(), Status::Fail);
        assert_eq!(evaluated(vec![fail(), warning()]).status(), Status::Fail);
    }

    #[test]
    fn skipped_and_error_carry_reason_and_no_findings() {
        let id = CheckId::new("domain.kerberos");
        let skipped = CheckResult::skipped(id.clone(), Category::Domain, t("skip.not_in_domain"));
        assert_eq!(skipped.status(), Status::Skipped);
        assert_eq!(skipped.summary().key, "skip.not_in_domain");
        assert!(skipped.findings().is_empty());

        let error = CheckResult::error(id, Category::Domain, t("error.timeout").arg("seconds", 10));
        assert_eq!(error.status(), Status::Error);
        assert_eq!(error.summary().get("seconds"), Some("10"));
    }

    #[test]
    fn json_round_trip_keeps_everything() {
        let result = drive_h_result();
        let json = serde_json::to_string_pretty(&result).unwrap();
        let back: CheckResult = serde_json::from_str(&json).unwrap();
        assert_eq!(back, result);
    }

    #[test]
    fn json_uses_stable_lowercase_names() {
        let value = serde_json::to_value(drive_h_result()).unwrap();
        assert_eq!(value["id"], "gpo.cse_failures");
        assert_eq!(value["category"], "gpo");
        assert_eq!(value["status"], "fail");
        assert_eq!(value["duration_ms"], 412);
        assert_eq!(value["findings"][1]["severity"], "fail");
        assert_eq!(value["findings"][1]["fixes"][0], "gpo.gpupdate_force");
        assert_eq!(value["findings"][1]["tech"][1]["value"], "0x80070035");
        // Empty optional parts are left out instead of being null.
        assert!(value["findings"][0].get("cause").is_none());
        assert!(value["findings"][0].get("steps").is_none());

        assert_eq!(serde_json::to_value(Mode::Home).unwrap(), "home");
        assert_eq!(serde_json::to_value(Mode::ServiceDesk).unwrap(), "desk");
        assert_eq!(serde_json::to_value(Status::Skipped).unwrap(), "skipped");
    }

    #[test]
    fn json_with_inconsistent_status_is_rejected() {
        let mut value = serde_json::to_value(drive_h_result()).unwrap();
        value["status"] = "ok".into();
        let err = serde_json::from_value::<CheckResult>(value).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");

        let mut skipped_with_findings = serde_json::to_value(drive_h_result()).unwrap();
        skipped_with_findings["status"] = "skipped".into();
        assert!(serde_json::from_value::<CheckResult>(skipped_with_findings).is_err());
    }

    #[test]
    fn json_without_optional_lists_is_accepted() {
        let json = r#"{
            "id": "sys.info",
            "category": "system",
            "status": "ok",
            "summary": {"key": "sys.info.summary"},
            "duration_ms": 5
        }"#;
        let result: CheckResult = serde_json::from_str(json).unwrap();
        assert_eq!(result.status(), Status::Ok);
        assert!(result.findings().is_empty() && result.details().is_empty());
    }
}
