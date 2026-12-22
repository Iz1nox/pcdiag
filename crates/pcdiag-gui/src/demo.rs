//! The computer and the scan of the mockups (docs/design), for the
//! screenshots and the tests. All names are invented: the pictures may
//! be shown to others.

use pcdiag_checks::followup::Verdict;
use pcdiag_core::fix::{End, Fix, LogEntry, Outcome};
use pcdiag_core::locale::Catalog;
use pcdiag_core::{Category, CheckId, CheckResult, Finding, Text};
use pcdiag_scan::Message;

use crate::computer::{Computer, Rights};
use crate::fixes::FixesScreen;
use crate::start::StartScreen;

pub fn computer() -> Computer {
    Computer {
        name: Some("PC-KSIEGOWA-07".into()),
        system: Some("Windows 11 Pro 24H2".into()),
        user: Some("FIRMA\\a.nowak".into()),
        network: Some("firma.local".into()),
        in_domain: true,
        admin: Some(Rights::Standard),
        other_account: None,
    }
}

/// Plays a scan in the current mode: the first `finished` checks have
/// results and the next three run. With all of them the scan ends.
pub fn play(screen: &StartScreen, finished: usize) {
    let Some((checks, _)) = screen.begin() else {
        return;
    };
    for check in checks.iter().take(finished.saturating_add(3)) {
        screen.receive(Message::Started(check.id()));
    }
    for check in checks.iter().take(finished) {
        screen.receive(Message::Finished(result(
            check.id().as_str(),
            check.category(),
        )));
    }
    if finished >= checks.len() {
        screen.finish();
    }
}

/// The log, and the card of the pages `fix-...`.
pub fn fixes(screen: &FixesScreen, page: &str) {
    if page == "fixes-empty" {
        return;
    }
    let done = Outcome {
        end: End::Exited(0),
        output: "Current LogonId is 0:0x4d277\n\tDeleting all tickets:\n\tTicket(s) purged!".into(),
    };
    let failed = Outcome {
        end: End::Exited(-2_147_023_834),
        output: "Usługa nie została uruchomiona. (0x80070426)".into(),
    };
    let opened = Outcome {
        end: End::Opened,
        output: String::new(),
    };
    let mut log: Vec<LogEntry> = [
        ("2026-12-18T13:42:00Z", "storage.open_disk_cleanup", &opened),
        ("2026-12-21T07:15:00Z", "time.resync", &failed),
        ("2026-12-21T07:18:00Z", "domain.klist_purge", &done),
    ]
    .into_iter()
    .filter_map(|(time, id, outcome)| {
        Some(LogEntry::new(
            time.into(),
            "FIRMA\\a.nowak",
            Fix::find(id)?,
            outcome,
        ))
    })
    .collect();
    let dns = Fix::find("net.register_dns");
    if let (Some(dns), "fix-wait" | "fix-note") = (dns, page) {
        screen.wait_for(dns);
        let seen = Text::new("followup.dns.no_pointer")
            .arg("name", "PC-KSIEGOWA-07.firma.local")
            .arg("address", "192.0.2.50");
        if page == "fix-note" {
            let text = Catalog::polish().render(&seen);
            log.push(LogEntry::checked(
                "2026-12-21T07:21:00Z".into(),
                "FIRMA\\a.nowak",
                dns,
                "note",
                &text,
            ));
            screen.answered(dns, &Verdict::Note(seen));
        }
    } else if page.starts_with("fix-") {
        screen.open(if page == "fix-uac" {
            "time.resync"
        } else if matches!(page, "fix-long" | "fix-stopped") {
            "integrity.sfc"
        } else {
            "domain.klist_purge"
        });
        if page == "fix-uac" {
            screen.begin();
            screen.declined();
        } else if page != "fix-confirm" {
            screen.begin();
        }
        match page {
            "fix-done" => _ = screen.finish(&done),
            "fix-failed" => _ = screen.finish(&failed),
            "fix-long" => screen.running(Some(41)),
            "fix-stopped" => {
                _ = screen.finish(&Outcome {
                    end: End::Cancelled,
                    output: String::new(),
                });
            }
            _ => {}
        }
    }
    screen.show_entries(&log);
}

/// Three saved scans for the screen of the reports.
pub fn reports(screen: &StartScreen) {
    let mut entries = Vec::new();
    for (time, finished) in [
        ("21.12.2026, 21:07", usize::MAX),
        ("21.12.2026, 08:15", 21),
        ("18.12.2026, 14:42", usize::MAX),
    ] {
        play(screen, finished);
        screen.finish();
        if let Some(mut scan) = screen.last_scan() {
            time.clone_into(&mut scan.finished_at);
            entries.push((std::path::PathBuf::new(), scan));
        }
    }
    screen.reports().set(entries);
}

/// Plain texts: the catalog shows an unknown key as it is.
fn t(text: &str) -> Text {
    Text::new(text)
}

pub fn result(id: &str, category: Category) -> CheckResult {
    let evaluated = |findings| {
        CheckResult::evaluated(
            CheckId::new(id),
            category,
            t("Wszystko działa prawidłowo"),
            findings,
        )
    };
    match id {
        "gpo.cse_failures" => evaluated(vec![
            Finding::fail(
                t("Dysk H: nie podłącza się"),
                t(
                    "Przy logowaniu zasada próbuje podłączyć dysk H:, ale serwer nie odpowiada. Użytkownik nie widzi swojego folderu domowego.",
                ),
            )
            .meta(t("Mapowanie dysków · 3× dziś, ostatnio 20:59"))
            .cause(t(
                "Ścieżka \\\\fs01\\home$ jest nieosiągalna z tego komputera: serwer nie działa, nazwa fs01 nie rozwiązuje się w DNS albo port 445 jest zablokowany.",
            ))
            .step(t("Sprawdź, czy fs01 odpowiada: ping fs01 i nslookup fs01."))
            .step(t("Otwórz \\\\fs01\\home$ w Eksploratorze plików."))
            .step(t("Jeśli działa, odśwież zasady i wyloguj użytkownika."))
            .tech(t("Zdarzenie"), "4098 · Group Policy Drive Maps")
            .tech(t("Kod"), "0x80070035 · nie znaleziono ścieżki sieciowej")
            .tech(t("GPO"), "Dyski sieciowe – Księgowość")
            .tech(t("Element"), "H: → \\\\fs01\\home$\\%USERNAME%"),
            Finding::warning(
                t("Zasada z drukarkami pominięta"),
                t("Zasada „Drukarki – Księgowość” nie dotyczy tego użytkownika, więc drukarki się nie pojawiły."),
            )
            .meta(t("Drukarki – Księgowość · filtr zabezpieczeń"))
            .cause(t("Użytkownik nie należy do grupy, dla której zasada jest przeznaczona."))
            .step(t("Sprawdź w AD, czy użytkownik jest w grupie z filtra zabezpieczeń."))
            .fix_note(t("Tego nie da się naprawić na tym komputerze: potrzebna jest zmiana w AD.")),
        ]),
        "gpo.duration" => evaluated(vec![
            Finding::warning(
                t("Logowanie trwa 48 sekund"),
                t("Zasady użytkownika przetwarzały się 48 sekund."),
            )
            .meta(t("Zasady użytkownika · zwykle 6–9 s")),
        ]),
        "domain.dns_srv" => evaluated(vec![Finding::fail(
            t("Nie znaleziono rekordów DNS domeny"),
            t("Serwer DNS 192.0.2.53 nie zna kontrolerów domeny firma.local."),
        )]),
        "sys.uptime" => evaluated(vec![Finding::warning(
            t("Komputer działa bez przerwy od 21 dni"),
            t("Od ostatniego uruchomienia minęło 21 dni."),
        )]),
        "power.battery" => {
            CheckResult::skipped(CheckId::new(id), category, t("Ten komputer nie ma baterii"))
        }
        "domain.kerberos" => CheckResult::error(
            CheckId::new(id),
            category,
            Text::new("error.timeout").arg("seconds", 10),
        ),
        _ => evaluated(Vec::new()),
    }
}
