//! Text output for people: one block per check, problems first in each.

use std::fmt::Write;

use pcdiag_core::fix::FIXES;
use pcdiag_core::locale::Catalog;
use pcdiag_core::{CheckResult, Mode, Registry, Status, Text};

fn status_text(status: Status) -> Text {
    Text::new(match status {
        Status::Ok => "status.ok",
        Status::Warning => "status.warning",
        Status::Fail => "status.fail",
        Status::Skipped => "status.skipped",
        Status::Error => "status.error",
    })
}

/// Results in run order, then the counts.
pub fn results(results: &[CheckResult], registry: &Registry, catalog: &Catalog) -> String {
    let mut out = String::new();
    let width = [
        Status::Ok,
        Status::Warning,
        Status::Fail,
        Status::Skipped,
        Status::Error,
    ]
    .into_iter()
    .map(|s| catalog.render(&status_text(s)).chars().count())
    .max()
    .unwrap_or(0);
    let mut counts = [0usize; 5];
    for r in results {
        counts[match r.status() {
            Status::Ok => 0,
            Status::Warning => 1,
            Status::Fail => 2,
            Status::Error => 3,
            Status::Skipped => 4,
        }] += 1;
        let status = catalog.render(&status_text(r.status()));
        let _ = writeln!(
            out,
            "\n[{status:<width$}] {}: {}",
            catalog.render(&registry.title(r.id())),
            catalog.render(r.summary())
        );
        for f in r.findings() {
            let mark = catalog.render(&status_text(f.severity.into()));
            let _ = writeln!(out, "    * {mark}: {}", catalog.render(&f.title));
            let _ = writeln!(out, "      {}", catalog.render(&f.what));
            if let Some(cause) = &f.cause {
                let _ = writeln!(
                    out,
                    "      {}: {}",
                    catalog.render(&Text::new("cli.cause")),
                    catalog.render(cause)
                );
            }
            if !f.steps.is_empty() {
                let _ = writeln!(out, "      {}:", catalog.render(&Text::new("cli.steps")));
                for (n, step) in f.steps.iter().enumerate() {
                    let _ = writeln!(out, "        {}. {}", n + 1, catalog.render(step));
                }
            }
            for tech in &f.tech {
                let _ = writeln!(out, "      {}: {}", catalog.render(&tech.label), tech.value);
            }
            for fix in &f.fixes {
                let _ = writeln!(
                    out,
                    "      {}: pcdiag-cli fix {}",
                    catalog.render(&Text::new("cli.fixes")),
                    fix.as_str()
                );
            }
        }
        for d in r.details() {
            let _ = writeln!(out, "    - {}", catalog.detail_line(d));
        }
    }
    let [ok, warning, fail, error, skipped] = counts;
    let _ = writeln!(
        out,
        "\n{}",
        catalog.render(
            &Text::new("cli.counts")
                .arg("ok", ok)
                .arg("warning", warning)
                .arg("fail", fail)
                .arg("error", error)
                .arg("skipped", skipped)
        )
    );
    out
}

/// `list`: id, modes, admin/domain needs and the Polish title.
pub fn list(registry: &Registry, catalog: &Catalog) -> String {
    let mut out = String::new();
    let width = registry
        .all()
        .iter()
        .map(|c| c.id().as_str().len())
        .max()
        .unwrap_or(0);
    for check in registry.all() {
        let modes = if check.modes().contains(&Mode::Home) {
            "home,desk"
        } else {
            "desk"
        };
        let mut needs = Vec::new();
        if check.requires_admin() {
            needs.push("admin");
        }
        if check.requires_domain() {
            needs.push("domain");
        }
        let _ = writeln!(
            out,
            "{:width$}  {modes:9}  {:12}  {}",
            check.id().as_str(),
            needs.join(","),
            catalog.render(&check.title())
        );
    }
    out
}

/// The other half of `list`: id, needs and the Polish title.
pub fn fixes(catalog: &Catalog) -> String {
    let mut out = format!("\n{}\n", catalog.render(&Text::new("cli.fix.list")));
    let width = FIXES.iter().map(|fix| fix.id.len()).max().unwrap_or(0);
    for fix in &FIXES {
        let mut needs = Vec::new();
        if fix.requires_admin {
            needs.push("admin");
        }
        if fix.needs_domain() {
            needs.push("domain");
        }
        let _ = writeln!(
            out,
            "{:width$}  {:12}  {}",
            fix.id,
            needs.join(","),
            catalog.render(&fix.title())
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use pcdiag_core::{Category, CheckId, Finding, FixId, Severity};

    use super::*;

    fn registry() -> Registry {
        let mut registry = Registry::new();
        pcdiag_checks::register_all(&mut registry).unwrap();
        registry
    }

    #[test]
    fn results_show_findings_steps_and_fixes() {
        let finding = Finding::new(
            Severity::Fail,
            Text::new("net.basics.dns_failed.title"),
            Text::new("net.basics.dns_failed.what").arg("servers", "192.0.2.1"),
        )
        .step(Text::new("net.basics.step.restart_router"))
        .tech(Text::new("tech.error"), "timeout")
        .fix(FixId::new("net.flush_dns"));
        let r = CheckResult::evaluated(
            CheckId::new("net.basics"),
            Category::Network,
            Text::new("net.basics.summary")
                .arg("adapter", "Ethernet")
                .arg("address", "192.0.2.10"),
            vec![finding],
        )
        .detail(
            Text::new("detail.adapter").arg("adapter", "Ethernet"),
            "192.0.2.10",
        )
        .detail(Text::new("detail.domain_dns"), "firma.local");
        let text = results(&[r], &registry(), Catalog::polish());
        let expected = "
[PROBLEM  ] Połączenie z siecią i internetem: Ethernet, adres 192.0.2.10
    * PROBLEM: Nie działa rozwiązywanie nazw (DNS)
      Komputer nie potrafi zamienić nazw stron na adresy. Serwery DNS: 192.0.2.1.
      Co sprawdzić:
        1. Uruchom ponownie router (odłącz zasilanie na 30 sekund).
      Błąd: timeout
      Naprawa: pcdiag-cli fix net.flush_dns
    - Karta sieciowa: Ethernet
    - Domena (DNS): firma.local

Wynik: OK 0, ostrzeżenia 0, problemy 1, błędy 0, pominięte 0
";
        assert_eq!(text, expected);
    }

    #[test]
    fn list_has_every_check() {
        let text = list(&registry(), Catalog::polish());
        // Column widths follow the longest values, so compare fields.
        let line = text
            .lines()
            .find(|l| l.starts_with("domain.membership "))
            .unwrap_or_else(|| panic!("{text}"));
        assert_eq!(
            line.split_whitespace().collect::<Vec<_>>(),
            [
                "domain.membership",
                "desk",
                "domain",
                "Przynależność",
                "do",
                "domeny"
            ]
        );
        assert_eq!(text.lines().count(), registry().all().len());
    }
}
