//! HTML report (PLAN.md section 9): one file to send by mail or print,
//! the most important problems first.
//!
//! No scripts and nothing loaded from outside. Many texts come from the
//! examined computer (names of networks, event messages), so everything
//! goes through [`escape`].

use std::fmt::Write;

use crate::fix::Fix;
use crate::locale::Catalog;
use crate::{CheckResult, Detail, Finding, Mode, Registry, Severity, Status, Text};

const STYLE: &str = include_str!("report.css");

/// Where and when the scan ran. Empty texts are left out.
#[derive(Debug, Clone, Copy)]
pub struct Page<'a> {
    pub computer: &'a str,
    pub system: &'a str,
    pub user: &'a str,
    pub domain: Option<&'a str>,
    /// Something the reader has to know, like a scan as another account.
    pub notice: &'a str,
    pub mode: Mode,
    /// Local time.
    pub time: &'a str,
    /// How many checks the scan had; more than results when it was
    /// interrupted.
    pub planned: usize,
}

#[must_use]
pub fn page(
    page: &Page<'_>,
    results: &[&CheckResult],
    registry: &Registry,
    catalog: &Catalog,
) -> String {
    let html = Html { registry, catalog };
    let title = html.text(&Text::new("html.title").arg("computer", page.computer));
    let mut out = format!(
        "<!DOCTYPE html>\n<html lang=\"pl\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" \
         content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>\n{STYLE}</style>\n</head>\n<body>\n<main>\n"
    );
    html.header(&mut out, page, &title, results);
    html.problems(&mut out, results);
    html.checks(&mut out, results);
    let footer = Text::new("html.footer").arg("version", crate::VERSION);
    let _ = write!(
        out,
        "<footer>{}</footer>\n</main>\n</body>\n</html>\n",
        html.text(&footer)
    );
    out
}

struct Html<'a> {
    registry: &'a Registry,
    catalog: &'a Catalog,
}

impl Html<'_> {
    fn text(&self, text: &Text) -> String {
        escape(&self.catalog.render(text))
    }

    fn key(&self, key: &str) -> String {
        self.text(&Text::new(key))
    }

    fn header(&self, out: &mut String, page: &Page<'_>, title: &str, results: &[&CheckResult]) {
        let _ = writeln!(out, "<header>\n<h1>{title}</h1>\n<dl class=\"facts\">");
        let mode = self.catalog.render(&Text::new(match page.mode {
            Mode::Home => "mode.home",
            Mode::ServiceDesk => "mode.desk",
        }));
        for (label, value) in [
            ("html.time", page.time),
            ("html.system", page.system),
            ("html.user", page.user),
            ("html.domain", page.domain.unwrap_or_default()),
            ("html.mode", &mode),
        ] {
            if !value.is_empty() {
                let _ = writeln!(
                    out,
                    "<div><dt>{}</dt><dd>{}</dd></div>",
                    self.key(label),
                    escape(value)
                );
            }
        }
        out.push_str("</dl>\n<ul class=\"counts\">\n");
        let findings = |severity| {
            results
                .iter()
                .flat_map(|r| r.findings())
                .filter(|f| f.severity == severity)
                .count()
        };
        let checks = |status| results.iter().filter(|r| r.status() == status).count();
        for (class, label, count) in [
            ("fail", "html.count.fail", findings(Severity::Fail)),
            ("warning", "html.count.warning", findings(Severity::Warning)),
            ("error", "html.count.error", checks(Status::Error)),
            ("ok", "html.count.ok", checks(Status::Ok)),
            ("skipped", "html.count.skipped", checks(Status::Skipped)),
        ] {
            let class = if count == 0 { "none" } else { class };
            let _ = writeln!(
                out,
                "<li class=\"{class}\"><b>{count}</b> {}</li>",
                self.key(label)
            );
        }
        out.push_str("</ul>\n");
        if !page.notice.is_empty() {
            let _ = writeln!(out, "<p class=\"notice\">{}</p>", escape(page.notice));
        }
        if results.len() < page.planned {
            let interrupted = Text::new("html.interrupted")
                .arg("done", results.len())
                .arg("count", page.planned);
            let _ = writeln!(out, "<p class=\"notice\">{}</p>", self.text(&interrupted));
        }
        out.push_str("</header>\n");
    }

    fn problems(&self, out: &mut String, results: &[&CheckResult]) {
        let _ = writeln!(out, "<section>\n<h2>{}</h2>", self.key("html.problems"));
        let mut any = false;
        for severity in [Severity::Fail, Severity::Warning] {
            for result in results {
                for finding in result.findings() {
                    if finding.severity == severity {
                        any = true;
                        self.finding(out, result, finding);
                    }
                }
            }
        }
        if !any {
            let incomplete = results.iter().any(|r| r.status() == Status::Error);
            let _ = writeln!(
                out,
                "<p>{}</p>",
                self.key(if incomplete {
                    "html.problems.unknown"
                } else {
                    "html.problems.none"
                })
            );
        }
        out.push_str("</section>\n");
    }

    fn finding(&self, out: &mut String, result: &CheckResult, finding: &Finding) {
        let status = finding.severity.into();
        let _ = writeln!(
            out,
            "<article class=\"{}\">\n<h3>{} {}</h3>",
            class(status),
            self.badge(status),
            self.text(&finding.title)
        );
        let source = finding.meta.as_ref().map_or_else(
            || self.text(&self.registry.title(result.id())),
            |meta| self.text(meta),
        );
        let _ = writeln!(
            out,
            "<p class=\"meta\">{source}</p>\n<p>{}</p>",
            self.text(&finding.what)
        );
        if let Some(cause) = &finding.cause {
            let _ = writeln!(
                out,
                "<h4>{}</h4>\n<p>{}</p>",
                self.key("cli.cause"),
                self.text(cause)
            );
        }
        if !finding.steps.is_empty() {
            let _ = writeln!(out, "<h4>{}</h4>\n<ol>", self.key("cli.steps"));
            for step in &finding.steps {
                let _ = writeln!(out, "<li>{}</li>", self.text(step));
            }
            out.push_str("</ol>\n");
        }
        let fixes: Vec<String> = finding
            .fixes
            .iter()
            .filter_map(|id| Fix::find(id.as_str()))
            .map(|fix| format!("{} <code>{}</code>", self.text(&fix.title()), fix.id))
            .collect();
        if !fixes.is_empty() {
            let _ = writeln!(
                out,
                "<h4>{}</h4>\n<p>{}</p>",
                self.key("html.fixes"),
                fixes.join("<br>")
            );
        }
        if let Some(note) = &finding.fix_note {
            let _ = writeln!(out, "<p>{}</p>", self.text(note));
        }
        if !finding.tech.is_empty() {
            out.push_str("<dl class=\"tech\">\n");
            for Detail { label, value } in &finding.tech {
                let _ = writeln!(
                    out,
                    "<div><dt>{}</dt><dd>{}</dd></div>",
                    self.text(label),
                    escape(value)
                );
            }
            out.push_str("</dl>\n");
        }
        out.push_str("</article>\n");
    }

    fn checks(&self, out: &mut String, results: &[&CheckResult]) {
        let _ = writeln!(
            out,
            "<section>\n<h2>{}</h2>\n<ul class=\"checks\">",
            self.key("html.checks")
        );
        for result in results {
            let _ = writeln!(
                out,
                "<li>{}<div><h3>{}</h3>\n<p>{}</p>",
                self.badge(result.status()),
                self.text(&self.registry.title(result.id())),
                self.text(result.summary())
            );
            if !result.details().is_empty() {
                out.push_str("<ul class=\"details\">\n");
                for detail in result.details() {
                    let line = escape(&self.catalog.detail_line(detail));
                    let _ = writeln!(out, "<li>{line}</li>");
                }
                out.push_str("</ul>\n");
            }
            out.push_str("</div></li>\n");
        }
        out.push_str("</ul>\n</section>\n");
    }

    fn badge(&self, status: Status) -> String {
        let class = class(status);
        let name = self.key(&format!("status.{class}"));
        format!("<span class=\"badge {class}\">{name}</span>")
    }
}

/// The same words as in the catalog: `status.fail`.
fn class(status: Status) -> &'static str {
    match status {
        Status::Ok => "ok",
        Status::Warning => "warning",
        Status::Fail => "fail",
        Status::Skipped => "skipped",
        Status::Error => "error",
    }
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // Not allowed in HTML, and an event message may have them.
            c if c.is_control() && !matches!(c, '\n' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Category, CheckId, FixId};

    const EVIL: &str = "<script>alert('x')</script>\"&\u{1}";

    fn render(results: &[CheckResult], planned: usize) -> String {
        let facts = Page {
            computer: "PC-KSIEGOWA-07",
            system: "",
            user: EVIL,
            domain: Some("firma.local"),
            notice: EVIL,
            mode: Mode::ServiceDesk,
            time: "22.12.2026, 21:07",
            planned,
        };
        let results: Vec<_> = results.iter().collect();
        page(&facts, &results, &Registry::new(), Catalog::polish())
    }

    fn problem(severity: Severity, title: &str) -> CheckResult {
        let finding = Finding::new(severity, Text::new(title), Text::new(EVIL))
            .meta(Text::new(EVIL))
            .cause(Text::new(EVIL))
            .step(Text::new(EVIL))
            .tech(Text::new("tech.error"), EVIL)
            .fix(FixId::new("net.flush_dns"))
            .fix_note(Text::new(EVIL));
        CheckResult::evaluated(
            CheckId::new("net.basics"),
            Category::Network,
            Text::new(EVIL),
            vec![finding],
        )
        .detail(Text::new(EVIL), EVIL)
    }

    #[test]
    fn nothing_from_the_computer_becomes_markup() {
        let html = render(&[problem(Severity::Fail, EVIL)], 1);
        assert!(!html.contains("<script"), "{html}");
        assert!(!html.contains('\u{1}'));
        assert!(html.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&quot;&amp;"));
        // One file: nothing to load.
        for outside in ["http://", "https://", "src=", "url(", "@import"] {
            assert!(!html.contains(outside), "{outside}");
        }
    }

    #[test]
    fn problems_come_before_warnings_and_checks() {
        let html = render(
            &[
                problem(Severity::Warning, "ostrzeżenie-x"),
                problem(Severity::Fail, "problem-x"),
            ],
            2,
        );
        let at = |text: &str| html.find(text).unwrap_or_else(|| panic!("no {text}"));
        assert!(at("problem-x") < at("ostrzeżenie-x"));
        assert!(at("ostrzeżenie-x") < at("Wszystkie testy"));
        assert!(html.contains("<b>1</b> Problemy"));
        assert!(html.contains("Wyczyść pamięć DNS <code>net.flush_dns</code>"));
        // Unknown facts are left out, and no key shows through.
        assert!(!html.contains("<dt>System"));
        assert!(!html.contains("html."), "{html}");
        assert!(!html.contains("Skan przerwano"));
    }

    #[test]
    fn a_scan_without_problems() {
        let skipped = CheckResult::skipped(
            CheckId::new("net.basics"),
            Category::Network,
            Text::new("skip.offline"),
        );
        let html = render(std::slice::from_ref(&skipped), 3);
        assert!(html.contains("Nie znaleziono żadnych problemów."));
        assert!(html.contains("Skan przerwano: wykonano 1 z 3 testów."));
        let error = CheckResult::error(
            CheckId::new("net.basics"),
            Category::Network,
            Text::new("error.timeout"),
        );
        assert!(!render(&[error], 1).contains("Nie znaleziono żadnych problemów."));
    }
}
