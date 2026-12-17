//! JSON report (PLAN.md section 9): full data with a stable schema.
//!
//! Each result keeps its text keys and arguments (for programs) and adds
//! the Polish text (for people reading a ticket).

use std::time::{SystemTime, UNIX_EPOCH};

use pcdiag_core::locale::Catalog;
use pcdiag_core::{CheckResult, Environment, Mode, Registry, Status, Text};
use serde::Serialize;

/// Bumped on any incompatible change of the layout below.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize)]
pub struct Report<'a> {
    pub schema_version: u32,
    pub tool: &'static str,
    pub version: &'static str,
    /// UTC, RFC 3339.
    pub generated_at: String,
    pub computer: &'a str,
    pub mode: Mode,
    pub environment: EnvironmentInfo<'a>,
    pub exit_code: u8,
    pub counts: Counts,
    pub results: Vec<ReportResult<'a>>,
}

#[derive(Debug, Serialize)]
pub struct EnvironmentInfo<'a> {
    pub domain: Option<&'a str>,
    pub is_admin: bool,
    pub offline: bool,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct Counts {
    pub ok: usize,
    pub warning: usize,
    pub fail: usize,
    pub skipped: usize,
    pub error: usize,
}

#[derive(Debug, Serialize)]
pub struct ReportResult<'a> {
    #[serde(flatten)]
    pub result: &'a CheckResult,
    pub text: Rendered,
}

/// The same result as Polish sentences.
#[derive(Debug, Serialize)]
pub struct Rendered {
    pub title: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<RenderedFinding>,
}

#[derive(Debug, Serialize)]
pub struct RenderedFinding {
    pub title: String,
    pub what: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
}

/// Title of a check by id; the id itself for an unknown one.
pub fn title_of(registry: &Registry, result: &CheckResult) -> Text {
    registry
        .all()
        .iter()
        .find(|c| &c.id() == result.id())
        .map_or_else(|| Text::new(result.id().as_str()), |c| c.title())
}

/// "Label: value" for plain labels, the label alone when its template
/// already shows the value through placeholders.
pub fn detail_line(catalog: &Catalog, detail: &pcdiag_core::Detail) -> String {
    let label = catalog.render(&detail.label);
    let shows_value = catalog
        .template(&detail.label.key)
        .is_some_and(|t| t.contains('{'));
    if shows_value || detail.value.is_empty() {
        label
    } else {
        format!("{label}: {}", detail.value)
    }
}

impl<'a> Report<'a> {
    pub fn new(
        results: &'a [CheckResult],
        registry: &Registry,
        catalog: &Catalog,
        mode: Mode,
        env: &'a Environment,
        computer: &'a str,
        exit_code: u8,
    ) -> Self {
        let mut counts = Counts::default();
        for r in results {
            *match r.status() {
                Status::Ok => &mut counts.ok,
                Status::Warning => &mut counts.warning,
                Status::Fail => &mut counts.fail,
                Status::Skipped => &mut counts.skipped,
                Status::Error => &mut counts.error,
            } += 1;
        }
        let render = |t: &Text| catalog.render(t);
        let results = results
            .iter()
            .map(|r| ReportResult {
                result: r,
                text: Rendered {
                    title: render(&title_of(registry, r)),
                    summary: render(r.summary()),
                    details: r
                        .details()
                        .iter()
                        .map(|d| detail_line(catalog, d))
                        .collect(),
                    findings: r
                        .findings()
                        .iter()
                        .map(|f| RenderedFinding {
                            title: render(&f.title),
                            what: render(&f.what),
                            cause: f.cause.as_ref().map(render),
                            steps: f.steps.iter().map(render).collect(),
                        })
                        .collect(),
                },
            })
            .collect();
        Self {
            schema_version: SCHEMA_VERSION,
            tool: "pcdiag",
            version: pcdiag_core::VERSION,
            generated_at: rfc3339(SystemTime::now()),
            computer,
            mode,
            environment: EnvironmentInfo {
                domain: env.domain.as_deref(),
                is_admin: env.is_admin,
                offline: env.offline,
            },
            exit_code,
            counts,
            results,
        }
    }
}

/// `2026-12-17T21:42:17Z`.
fn rfc3339(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use pcdiag_core::{Category, CheckId, Finding, Severity};

    use super::*;

    #[test]
    fn timestamps() {
        let at = |s| rfc3339(UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_797_539_602), "2026-12-17T20:33:22Z");
    }

    #[test]
    fn report_layout() {
        let mut registry = Registry::new();
        pcdiag_checks::register_all(&mut registry).unwrap();
        let finding = Finding::new(
            Severity::Fail,
            Text::new("net.basics.no_link.title"),
            Text::new("net.basics.no_link.what"),
        )
        .cause(Text::new("net.basics.no_link.cause"));
        let results = vec![
            CheckResult::evaluated(
                CheckId::new("net.basics"),
                Category::Network,
                Text::new("net.basics.summary_offline"),
                vec![finding],
            ),
            CheckResult::skipped(
                CheckId::new("domain.membership"),
                Category::Domain,
                Text::new("skip.not_in_domain"),
            ),
        ];
        let env = Environment::default();
        let report = Report::new(
            &results,
            &registry,
            Catalog::polish(),
            Mode::Home,
            &env,
            "PC-DOM-01",
            2,
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["mode"], "home");
        assert_eq!(json["counts"]["fail"], 1);
        assert_eq!(json["counts"]["skipped"], 1);
        let net = &json["results"][0];
        // Machine part: ids, keys and statuses.
        assert_eq!(net["id"], "net.basics");
        assert_eq!(net["status"], "fail");
        assert_eq!(
            net["findings"][0]["title"]["key"],
            "net.basics.no_link.title"
        );
        // People part: Polish sentences.
        assert_eq!(net["text"]["title"], "Połączenie z siecią i internetem");
        assert_eq!(
            net["text"]["findings"][0]["title"],
            "Brak połączenia z siecią"
        );
        assert!(net["text"]["findings"][0]["cause"].is_string());
        assert_eq!(
            json["results"][1]["text"]["summary"],
            "Komputer nie należy do domeny"
        );
    }
}
