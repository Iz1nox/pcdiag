//! The whole scan in 10-15 lines of text, to paste into a ticket
//! (PLAN.md section 9): whose computer it is, then what is wrong.

use crate::locale::Catalog;
use crate::report::{Facts, Tally};
use crate::{CheckResult, Mode, Registry, Severity, Status, Text};

/// More findings than this are only counted.
const SHOWN: usize = 7;

#[must_use]
pub fn summary(
    facts: &Facts<'_>,
    results: &[&CheckResult],
    registry: &Registry,
    catalog: &Catalog,
) -> String {
    let render = |text: &Text| one_line(&catalog.render(text));
    let known = |text: &str| (!text.is_empty()).then(|| text.to_owned());
    // An argument that is missing hides its part of the template.
    let with = |text: Text, name: &'static str, value: Option<String>| match value {
        Some(value) => text.arg(name, value),
        None => text,
    };
    let mut lines = vec![render(&with(
        Text::new("summary.computer").arg("name", facts.computer),
        "system",
        known(facts.system),
    ))];
    if let Some(user) = known(facts.user) {
        lines.push(render(&Text::new("summary.user").arg("user", user)));
    }
    if let Some(domain) = facts.domain {
        let text = Text::new("summary.domain").arg("domain", domain);
        lines.push(render(&with(text, "dc", domain_controller(results))));
    }
    lines.push(render(
        &Text::new("summary.scan")
            .arg("time", facts.time)
            .arg(
                "mode",
                catalog.render(&Text::new(match facts.mode {
                    Mode::Home => "mode.home",
                    Mode::ServiceDesk => "mode.desk",
                })),
            )
            .arg("version", crate::VERSION),
    ));
    lines.extend(known(facts.notice).map(|notice| one_line(&notice)));
    if results.len() < facts.planned {
        lines.push(render(
            &Text::new("html.interrupted")
                .arg("done", results.len())
                .arg("count", facts.planned),
        ));
    }
    let tally = Tally::of(results);
    lines.push(render(
        &Text::new("summary.counts")
            .arg("fail", tally.problems)
            .arg("warning", tally.warnings)
            .arg("error", tally.errors)
            .arg("ok", tally.ok)
            .arg("skipped", tally.skipped),
    ));

    lines.push(String::new());
    let mut findings = Vec::new();
    for (severity, key) in [
        (Severity::Fail, "status.fail"),
        (Severity::Warning, "status.warning"),
    ] {
        for finding in results.iter().flat_map(|r| r.findings()) {
            if finding.severity == severity {
                let mut line = format!(
                    "[{}] {}",
                    render(&Text::new(key)),
                    render(&finding.title).trim_end_matches('.')
                );
                // A warning is clear enough from its title.
                if severity == Severity::Fail {
                    line = format!("{line}. {}", render(&finding.what));
                }
                findings.push(line);
            }
        }
    }
    let hidden = findings.len().saturating_sub(SHOWN);
    findings.truncate(SHOWN);
    if findings.is_empty() {
        lines.push(render(&Text::new(if tally.errors > 0 {
            "html.problems.unknown"
        } else {
            "html.problems.none"
        })));
    }
    lines.append(&mut findings);
    if hidden > 0 {
        lines.push(render(&Text::new("summary.more").arg("count", hidden)));
    }
    let failed: Vec<String> = results
        .iter()
        .filter(|r| r.status() == Status::Error)
        .map(|r| render(&registry.title(r.id())))
        .collect();
    if !failed.is_empty() {
        lines.push(render(
            &Text::new("summary.errors").arg("names", failed.join(", ")),
        ));
    }
    if facts.redacted {
        lines.push(render(&Text::new("summary.redacted")));
    }
    lines.join("\n")
}

/// The one that answered this computer, from the check that looks for it.
fn domain_controller(results: &[&CheckResult]) -> Option<String> {
    results
        .iter()
        .flat_map(|r| r.details())
        .find(|d| d.label.key == "domain.dc_discovery.detail.dc")
        .map(|d| d.value.clone())
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Category, CheckId, Finding};

    fn check(id: &str, findings: Vec<Finding>) -> CheckResult {
        CheckResult::evaluated(
            CheckId::new(id),
            Category::Domain,
            Text::new("summary"),
            findings,
        )
    }

    fn render(results: &[CheckResult], facts: &Facts<'_>) -> String {
        let results: Vec<_> = results.iter().collect();
        summary(facts, &results, &Registry::new(), Catalog::polish())
    }

    const FACTS: Facts<'static> = Facts {
        computer: "PC-KSIEGOWA-07",
        system: "Windows 11 Pro 24H2",
        user: "FIRMA\\a.nowak",
        domain: Some("firma.local"),
        notice: "",
        mode: Mode::ServiceDesk,
        time: "22.12.2026, 21:07",
        planned: 4,
        redacted: false,
    };

    #[test]
    fn a_ticket_in_a_few_lines() {
        let results = [
            check(
                "domain.dc_discovery",
                vec![Finding::warning(
                    Text::new("Daleki kontroler"),
                    Text::new("w"),
                )],
            )
            .detail(
                Text::new("domain.dc_discovery.detail.dc").arg("dc", "DC01"),
                "DC01.firma.local",
            ),
            check(
                "gpo.errors",
                vec![Finding::fail(
                    Text::new("Dysk H: nie podłącza się"),
                    Text::new("Serwer fs01\r\nnie odpowiada."),
                )],
            ),
            check("sys.info", vec![]),
            CheckResult::error(
                CheckId::new("net.basics"),
                Category::Network,
                Text::new("error.timeout"),
            ),
        ];
        let expected = format!(
            "Komputer: PC-KSIEGOWA-07 (Windows 11 Pro 24H2)
Użytkownik: FIRMA\\a.nowak
Domena: firma.local, kontroler: DC01.firma.local
Skan: 22.12.2026, 21:07, tryb: Service desk, pcdiag {}
Wynik: problemy 1, ostrzeżenia 1, nieudane testy 1, OK 1, pominięte 0

[PROBLEM] Dysk H: nie podłącza się. Serwer fs01 nie odpowiada.
[UWAGA] Daleki kontroler
Testy, które się nie wykonały: net.basics",
            crate::VERSION
        );
        assert_eq!(render(&results, &FACTS), expected);
    }

    #[test]
    fn a_long_list_is_cut_after_the_problems() {
        let many = |n: usize| {
            let warning = |n| Finding::warning(Text::new(format!("w{n}")), Text::new("w"));
            (0..n).map(warning).collect::<Vec<_>>()
        };
        let results = [
            check("a.b", many(9)),
            check("a.c", vec![Finding::fail(Text::new("p"), Text::new("w"))]),
        ];
        let text = render(&results, &FACTS);
        assert!(text.lines().count() <= 15, "{text}");
        assert!(text.contains("\n[PROBLEM] p. w\n[UWAGA] w0\n"));
        assert!(text.contains("\n[UWAGA] w5\nI jeszcze: 3."), "{text}");
        // No domain controller was found; the scan was interrupted.
        assert!(text.contains("\nDomena: firma.local\n"));
        assert!(text.contains("wykonano 2 z 4"));
    }

    #[test]
    fn a_healthy_home_computer() {
        let facts = Facts {
            system: "",
            user: "",
            domain: None,
            planned: 1,
            ..FACTS
        };
        let text = render(&[check("sys.info", vec![])], &facts);
        assert!(text.starts_with("Komputer: PC-KSIEGOWA-07\nSkan: "));
        assert!(text.ends_with("\n\nNie znaleziono żadnych problemów."));
    }
}
