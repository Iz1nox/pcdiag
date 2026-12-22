//! Saved scans: one JSON file each, the same as `pcdiag-cli --json`
//! writes, the last 20 of them (PLAN.md sections 3.5 and 7).

use std::cell::{Cell, RefCell};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pcdiag_core::html;
use pcdiag_core::locale::Catalog;
use pcdiag_core::report::{Report, Saved};
use pcdiag_core::{CheckResult, Environment, Mode, Registry, Text, exit};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::results::ResultsScreen;
use crate::scan::Scan;
use crate::text::{ERRORS, OK, PROBLEMS, SKIPPED, WARNINGS, copy, counted, text};
use crate::{AppWindow, Computer, ReportEntry, Reports, Rights, UiStatus, data, settings};

const KEPT: usize = 20;
/// Length of `pcdiag-20261221-200733`.
const STAMP: usize = 22;
/// Real reports have some 60 KB. Anything much larger is something else.
const LARGEST: u64 = 5 * 1024 * 1024;

pub struct ReportsScreen {
    app: slint::Weak<AppWindow>,
    registry: Rc<Registry>,
    results: Rc<ResultsScreen>,
    /// `None`: no data folder, nothing is saved.
    dir: Option<PathBuf>,
    offline: Cell<bool>,
    entries: RefCell<Vec<(PathBuf, Scan)>>,
}

pub fn connect(
    app: &AppWindow,
    registry: Rc<Registry>,
    results: Rc<ResultsScreen>,
    dir: Option<PathBuf>,
) -> Rc<ReportsScreen> {
    let screen = Rc::new(ReportsScreen {
        app: app.as_weak(),
        registry,
        results,
        dir,
        offline: Cell::new(false),
        entries: RefCell::default(),
    });
    let reports = app.global::<Reports>();
    let this = screen.clone();
    reports.on_shown(move || this.read_in_background());
    let this = screen.clone();
    reports.on_open(move |index| {
        if let Some((_, scan)) = this.entry(index) {
            this.results.open_report(scan);
        }
    });
    let this = screen.clone();
    reports.on_reveal(move |index| {
        let shown = this
            .entry(index)
            .is_some_and(|(path, _)| data::reveal(&path).is_ok());
        this.say(if shown { "" } else { "gui.reports.not_found" });
    });
    let this = screen.clone();
    reports.on_html(move |index| this.export(index));
    let this = screen.clone();
    reports.on_copy(move |index| {
        if let (Some(app), Some((_, scan))) = (this.app.upgrade(), this.entry(index)) {
            let copied = copy(
                &scan
                    .outgoing(settings::redact(&app))
                    .summary(&this.registry),
            );
            let reports = app.global::<Reports>();
            reports.set_copied_text(copied.into());
            reports.set_copied(index);
        }
    });
    let this = screen.clone();
    reports.on_delete(move |index| this.delete(index));
    screen
}

impl ReportsScreen {
    /// Whether the next scan runs in the offline mode; reports say so.
    pub fn set_offline(&self, offline: bool) {
        self.offline.set(offline);
    }

    /// Writes a finished scan to its file. One without any answer is not
    /// worth a file.
    pub fn keep(&self, scan: &Scan) {
        let Some(dir) = self.dir.clone() else { return };
        let results: Vec<CheckResult> = scan.results(None).cloned().collect();
        if results.is_empty() {
            return;
        }
        let Some(json) = self.json(scan, &results) else {
            return self.say("gui.reports.not_saved");
        };
        let name = file_name(&scan.finished_utc, &scan.source.computer);
        let app = self.app.clone();
        // The disk may be a slow pendrive.
        std::thread::spawn(move || {
            let saved = data::write_whole(&dir.join(name), &json).is_ok();
            if saved {
                forget_oldest(&dir);
            }
            let _ = app.upgrade_in_event_loop(move |app| {
                app.global::<Reports>().set_error(if saved {
                    slint::SharedString::default()
                } else {
                    text("gui.reports.not_saved").into()
                });
            });
        });
    }

    fn json(&self, scan: &Scan, results: &[CheckResult]) -> Option<Vec<u8>> {
        let app = self.app.upgrade()?;
        let env = Environment {
            is_admin: app.global::<Computer>().get_rights() == Rights::Administrator,
            domain: scan.source.domain.clone(),
            offline: self.offline.get(),
        };
        let mut report = Report::new(
            results,
            &self.registry,
            Catalog::polish(),
            scan.mode,
            &env,
            &scan.source.computer,
            exit::code(results),
        );
        report.generated_at.clone_from(&scan.finished_utc);
        report.planned = scan.planned();
        let known = |text: &'_ String| !text.is_empty();
        report.environment.user = Some(&scan.source.user)
            .filter(|t| known(t))
            .map(String::as_str);
        report.environment.system = Some(&scan.source.system)
            .filter(|t| known(t))
            .map(String::as_str);
        serde_json::to_vec_pretty(&report).ok()
    }

    /// Writes the report as HTML next to its JSON file and opens it.
    fn export(&self, index: i32) {
        let (Some((_, scan)), Some(dir)) = (self.entry(index), self.dir.clone()) else {
            return;
        };
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let scan = scan.outgoing(settings::redact(&app));
        let page = self.html(&scan);
        let name = html_name(&scan);
        let app = app.as_weak();
        std::thread::spawn(move || {
            let path = dir.join(&name);
            let error = if data::write_whole(&path, page.as_bytes()).is_err() {
                "gui.reports.html.failed"
            } else if data::open_file(&path).is_err() {
                "gui.reports.html.not_opened"
            } else {
                ""
            };
            let _ = app.upgrade_in_event_loop(move |app| {
                let reports = app.global::<Reports>();
                let (error, saved) = if error.is_empty() {
                    let saved = Text::new("gui.reports.html.saved").arg("name", name);
                    (String::new(), Catalog::polish().render(&saved))
                } else {
                    (text(error), String::new())
                };
                reports.set_error(error.into());
                reports.set_saved(saved.into());
            });
        });
    }

    fn html(&self, scan: &Scan) -> String {
        let results: Vec<&CheckResult> = scan.results(None).collect();
        html::page(&scan.facts(), &results, &self.registry, Catalog::polish())
    }

    /// Reads the folder without stopping the window.
    fn read_in_background(self: &Rc<Self>) {
        let Some(dir) = self.dir.clone() else {
            return self.show(Vec::new());
        };
        let (sender, receiver) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let _ = sender.send(read(&dir));
        });
        let this = self.clone();
        let _ = slint::spawn_local(async move {
            if let Ok(found) = receiver.await {
                this.show(found);
            }
        });
    }

    fn show(&self, found: Vec<(PathBuf, Saved)>) {
        self.set(
            found
                .into_iter()
                .map(|(path, saved)| (path, Scan::from_report(saved, &self.registry)))
                .collect(),
        );
    }

    pub fn set(&self, entries: Vec<(PathBuf, Scan)>) {
        *self.entries.borrow_mut() = entries;
        self.draw();
    }

    fn draw(&self) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let entries = self.entries.borrow();
        let reports = app.global::<Reports>();
        let rows: Vec<ReportEntry> = entries.iter().map(|(_, scan)| row(scan)).collect();
        reports.set_entries(ModelRc::new(VecModel::from(rows)));
        reports.set_empty_text(if !entries.is_empty() {
            slint::SharedString::default()
        } else if self.dir.is_none() {
            text("gui.reports.off").into()
        } else {
            text("gui.reports.none").into()
        });
    }

    fn entry(&self, index: i32) -> Option<(PathBuf, Scan)> {
        let index = usize::try_from(index).ok()?;
        self.entries.borrow().get(index).cloned()
    }

    fn delete(&self, index: i32) {
        let Some((path, scan)) = self.entry(index) else {
            return;
        };
        // The HTML copies first: once the row is gone, nothing in the
        // window would lead to them.
        let gone = remove(&path.with_file_name(html_name(&scan)))
            && remove(&path.with_file_name(redacted_name(&scan.finished_utc)))
            && remove(&path);
        if gone {
            self.entries.borrow_mut().retain(|(p, _)| *p != path);
            self.draw();
        }
        self.say(if gone { "" } else { "gui.reports.not_deleted" });
    }

    /// Shows an error by its key; an empty one takes the last one away.
    fn say(&self, key: &str) {
        if let Some(app) = self.app.upgrade() {
            let message = if key.is_empty() {
                String::new()
            } else {
                text(key)
            };
            app.global::<Reports>().set_error(message.into());
        }
    }
}

fn row(scan: &Scan) -> ReportEntry {
    let tally = scan.tally(None);
    let mut meta = vec![scan.source.computer.clone()];
    if tally.done < tally.checks {
        meta.push(
            Catalog::polish().render(
                &Text::new("gui.reports.interrupted")
                    .arg("done", tally.done)
                    .arg("count", tally.checks),
            ),
        );
    }
    for (count, forms) in [
        (tally.problems, PROBLEMS),
        (tally.warnings, WARNINGS),
        (tally.errors, ERRORS),
        (tally.ok, OK),
        (tally.skipped, SKIPPED),
    ] {
        if count > 0 {
            meta.push(counted(count, forms));
        }
    }
    let mode = text(match scan.mode {
        Mode::Home => "mode.home",
        Mode::ServiceDesk => "mode.desk",
    });
    ReportEntry {
        title: Catalog::polish()
            .render(
                &Text::new("gui.reports.title")
                    .arg("time", &scan.finished_at)
                    .arg("mode", mode),
            )
            .into(),
        meta: meta.join(" · ").into(),
        status: if tally.problems > 0 {
            UiStatus::Fail
        } else if tally.warnings > 0 {
            UiStatus::Warning
        } else if tally.errors > 0 || tally.done < tally.checks {
            UiStatus::Error
        } else {
            UiStatus::Ok
        },
    }
}

/// Whether the file is not there any more.
fn remove(file: &Path) -> bool {
    match std::fs::remove_file(file) {
        Ok(()) => true,
        Err(err) => err.kind() == io::ErrorKind::NotFound,
    }
}

/// The name of the HTML copy: always one that [`file_name`] gives, so it
/// never replaces a file of someone else.
fn html_name(scan: &Scan) -> String {
    if scan.redacted {
        return redacted_name(&scan.finished_utc);
    }
    file_name(&scan.finished_utc, &scan.source.computer).replace(".json", ".html")
}

/// The name of the copy without names: it cannot have the computer's.
fn redacted_name(utc: &str) -> String {
    file_name(utc, "anonim").replace(".json", ".html")
}

/// `pcdiag-20261221-200733-PC-KSIEGOWA-07.json`: sorts by time.
fn file_name(utc: &str, computer: &str) -> String {
    let digits: String = utc.chars().filter(char::is_ascii_digit).collect();
    let (date, time) = digits.split_at_checked(8).unwrap_or((&digits, ""));
    let computer: String = computer
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(63)
        .collect();
    format!("pcdiag-{date}-{time}-{computer}.json")
}

/// A name that [`file_name`] gives. Other files in the folder were put
/// there by someone and are never deleted by themselves.
fn is_own(name: &str) -> bool {
    let digits = |text: Option<&str>, count| {
        text.is_some_and(|t| t.len() == count && t.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut parts = name.splitn(4, '-');
    parts.next() == Some("pcdiag")
        && digits(parts.next(), 8)
        && digits(parts.next(), 6)
        && parts.next().is_some_and(|rest| rest.ends_with(".json"))
}

fn forget_oldest(dir: &Path) {
    let Ok(files) = std::fs::read_dir(dir) else {
        return;
    };
    let mut own: Vec<String> = files
        .filter_map(|file| file.ok()?.file_name().into_string().ok())
        .filter(|name| is_own(name))
        .collect();
    own.sort_unstable_by(|a, b| b.cmp(a));
    for name in own.iter().skip(KEPT) {
        let file = dir.join(name);
        remove(&file.with_extension("html"));
        let time = name.get(..STAMP).unwrap_or_default();
        remove(&dir.join(format!("{time}-anonim.html")));
        remove(&file);
    }
}

/// Every report of the folder, the newest first. Reports of other
/// computers may have been copied there.
fn read(dir: &Path) -> Vec<(PathBuf, Saved)> {
    let Ok(files) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<(PathBuf, Saved)> = files
        .filter_map(|file| {
            let file = file.ok()?;
            let path = file.path();
            let small = file.metadata().ok()?.len() <= LARGEST;
            let json = path.extension().is_some_and(|e| e == "json");
            if !small || !json {
                return None;
            }
            let saved = Saved::parse(&std::fs::read(&path).ok()?)?;
            Some((path, saved))
        })
        .collect();
    found.sort_by(|(_, a), (_, b)| b.generated_at.cmp(&a.generated_at));
    found
}

#[cfg(test)]
mod tests {
    use slint::Model;

    use super::*;
    use crate::data::TestDir;
    use crate::headless::Headless;
    use crate::{Results, demo};

    #[test]
    fn names_of_files() {
        let name = file_name("2026-12-21T20:07:33Z", "PC-KSIEGOWA-07");
        assert_eq!(name, "pcdiag-20261221-200733-PC-KSIEGOWA-07.json");
        assert!(is_own(&name));
        assert_eq!(
            file_name("2026-12-21T20:07:33Z", r"..\ą b"),
            "pcdiag-20261221-200733-_____b.json"
        );
        for other in [
            "raport.json",
            "pcdiag-raport-dla-szefa.json",
            "pcdiag-20261221-200733-PC.txt",
        ] {
            assert!(!is_own(other), "{other}");
        }
    }

    #[test]
    fn only_the_last_twenty_own_reports_stay() {
        let dir = TestDir::new("kept");
        for second in 0..23 {
            let name = file_name(&format!("2026-12-21T20:07:{second:02}Z"), "PC");
            std::fs::write(dir.0.join(name), "{}").unwrap();
        }
        std::fs::write(dir.0.join("od-klienta.json"), "{}").unwrap();
        for second in ["01", "22"] {
            for computer in ["PC", "anonim"] {
                let name = format!("pcdiag-20261221-2007{second}-{computer}.html");
                std::fs::write(dir.0.join(name), "").unwrap();
            }
        }
        forget_oldest(&dir.0);
        let left: Vec<String> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left.len(), 23);
        assert!(left.contains(&"pcdiag-20261221-200722-anonim.html".to_owned()));
        assert!(left.contains(&"pcdiag-20261221-200722-PC.html".to_owned()));
        assert!(left.contains(&"od-klienta.json".to_owned()));
        assert!(!left.contains(&"pcdiag-20261221-200702-PC.json".to_owned()));
        assert!(left.contains(&"pcdiag-20261221-200703-PC.json".to_owned()));
    }

    #[test]
    fn a_scan_comes_back_from_its_file() {
        let dir = TestDir::new("reports");
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        let settings = crate::settings::Store::load(None);
        let start =
            crate::start::connect(&app, crate::registry().unwrap(), crate::scan::run, settings);
        crate::window::show_computer(&app, &demo::computer());
        demo::play(&start, usize::MAX);

        // The same results as the window shows now.
        let results = app.global::<Results>();
        let titles = || {
            let rows: Vec<String> = results.get_rows().iter().map(|r| r.title.into()).collect();
            rows
        };
        let before = titles();
        let registry = Rc::new(crate::registry().unwrap());
        let shown = crate::results::connect(&app, registry.clone());
        let screen = connect(&app, registry, shown.clone(), Some(dir.0.clone()));
        let scan = start.last_scan().unwrap();
        let answers: Vec<CheckResult> = scan.results(None).cloned().collect();
        let json = screen.json(&scan, &answers).unwrap();
        let file = dir.0.join(file_name(&scan.finished_utc, "PC-KSIEGOWA-07"));
        std::fs::write(&file, &json).unwrap();
        std::fs::write(dir.0.join("zepsuty.json"), &json[..json.len() / 2]).unwrap();
        std::fs::write(dir.0.join("notatki.txt"), "tekst").unwrap();

        let found = read(&dir.0);
        assert_eq!(found.len(), 1, "only the whole report");
        screen.show(found);
        let reports = app.global::<Reports>();
        let entry = reports.get_entries().row_data(0).unwrap();
        assert!(entry.title.ends_with(" · Service desk"), "{}", entry.title);
        assert_eq!(
            entry.meta,
            "PC-KSIEGOWA-07 · 2 problemy · 3 ostrzeżenia · 1 nieudany · 29 OK · 1 pominięty"
        );
        assert_eq!(entry.status, UiStatus::Fail);

        reports.invoke_open(0);
        assert_eq!(titles(), before);
        assert!(results.get_report_notice().contains("PC-KSIEGOWA-07"));
        assert_eq!(results.get_incomplete(), "");

        // "Wyniki" in the menu leads back to the last scan. Without one
        // the report stays.
        app.set_screen(crate::Screen::Results);
        headless.settle();
        headless.click(128.0, 121.0);
        assert_ne!(results.get_report_notice(), "");
        shown.load(scan);
        reports.invoke_open(0);
        assert_ne!(results.get_report_notice(), "");
        headless.click(128.0, 121.0);
        assert_eq!(results.get_report_notice(), "");

        // The HTML copy has the same facts, and goes with the report.
        let (_, saved) = screen.entry(0).unwrap();
        let html = screen.html(&saved);
        assert!(html.contains("PC-KSIEGOWA-07") && html.contains("firma.local"));
        assert!(html.contains("<b>2</b> Problemy"));
        let summary = saved.summary(&screen.registry);
        assert!(summary.contains("Komputer: PC-KSIEGOWA-07 (Windows 11 Pro 24H2)"));
        assert!(summary.contains("[PROBLEM] Dysk H: nie podłącza się. "));
        assert!(summary.lines().count() <= 15, "{summary}");
        let copy = file.with_file_name(html_name(&saved));
        assert_eq!(copy, file.with_extension("html"));
        std::fs::write(&copy, html).unwrap();
        let clean = saved.outgoing(true);
        let redacted = file.with_file_name(html_name(&clean));
        assert!(redacted.ends_with(redacted_name(&saved.finished_utc)));
        for text in [screen.html(&clean), clean.summary(&screen.registry)] {
            for name in ["KSIEGOWA", "a.nowak", "firma", "FIRMA", "fs01"] {
                assert!(!text.contains(name), "{name}: {text}");
            }
            assert!(text.contains("PC-DOM-01") && text.contains("zmyślonymi"));
        }
        assert_eq!(saved.outgoing(false).source, saved.source);
        std::fs::write(&redacted, "x").unwrap();

        reports.invoke_delete(0);
        assert!(!file.exists());
        assert!(!copy.exists() && !redacted.exists());
        assert_eq!(reports.get_entries().row_count(), 0);
        assert_ne!(reports.get_empty_text(), "");
        assert!(
            dir.0.join("zepsuty.json").exists(),
            "nothing else is touched"
        );
    }

    #[test]
    fn an_interrupted_scan_stays_interrupted() {
        let _headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        let registry = Rc::new(crate::registry().unwrap());
        let start = crate::start::connect(
            &app,
            crate::registry().unwrap(),
            crate::scan::run,
            crate::settings::Store::load(None),
        );
        demo::play(&start, 5);
        start.finish();
        let scan = start.last_scan().unwrap();
        let results = crate::results::connect(&app, registry.clone());
        let screen = connect(&app, registry.clone(), results, None);
        let answers: Vec<CheckResult> = scan.results(None).cloned().collect();
        let json = screen.json(&scan, &answers).unwrap();
        let back = Scan::from_report(Saved::parse(&json).unwrap(), &registry);
        assert_eq!(back.tally(None), scan.tally(None));
        assert!(row(&back).meta.contains("przerwany (5 z 18)"));
    }
}
