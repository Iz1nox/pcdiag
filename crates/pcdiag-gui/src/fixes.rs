//! Fixes: the card that asks before each one, the run itself, `fixes.log`
//! and the screen "Naprawy".

use std::cell::Cell;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use pcdiag_core::Text;
use pcdiag_core::fix::{End, FIXES, Fix, LogEntry, Outcome};
use pcdiag_core::locale::Catalog;
use pcdiag_core::report::rfc3339;
use slint::{ComponentHandle, ModelRc, VecModel};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use crate::scan::local_time;
use crate::text::text;
use crate::{AppWindow, Computer, FixCard, FixEntry, FixInfo, FixPhase, Fixes, LogRow, Rights};

/// Entries of the log on the screen.
const SHOWN: usize = 20;
/// Lines of the output on the card.
const OUTPUT_LINES: usize = 8;
/// The wait is shown at least this long: a card that only flashes looks
/// broken, and a double click on "Wykonaj" would close the result.
const SHORTEST: Duration = Duration::from_millis(700);

/// Starts a fix; its outcome comes through the channel.
pub type RunFix = fn(&'static Fix) -> UnboundedReceiver<Outcome>;

/// Really runs it, on a thread of its own.
#[cfg(windows)]
pub fn run(fix: &'static Fix) -> UnboundedReceiver<Outcome> {
    let (sender, receiver) = unbounded_channel();
    std::thread::spawn(move || {
        let started = Instant::now();
        let outcome = pcdiag_scan::apply(fix);
        std::thread::sleep(SHORTEST.saturating_sub(started.elapsed()));
        let _ = sender.send(outcome);
    });
    receiver
}

/// Changes nothing: for pictures and tests.
pub fn pretend(_: &'static Fix) -> UnboundedReceiver<Outcome> {
    unbounded_channel().1
}

pub struct FixesScreen {
    app: slint::Weak<AppWindow>,
    /// `None`: no data folder.
    log: Option<PathBuf>,
    /// What the card is about.
    current: Cell<Option<&'static Fix>>,
}

pub fn connect(app: &AppWindow, log: Option<PathBuf>, run: RunFix) -> Rc<FixesScreen> {
    let screen = Rc::new(FixesScreen {
        app: app.as_weak(),
        log,
        current: Cell::new(None),
    });
    let catalog = Catalog::polish();
    let entries: Vec<FixEntry> = FIXES
        .iter()
        .map(|fix| FixEntry {
            id: fix.id.into(),
            title: catalog.render(&fix.title()).into(),
            effect: catalog.render(&fix.effect()).into(),
            command: fix.command_line().into(),
            admin: fix.requires_admin,
        })
        .collect();
    let panel = app.global::<Fixes>();
    panel.set_entries(ModelRc::from(Rc::new(VecModel::from(entries))));
    let weak = app.as_weak();
    panel.on_copy(move |index| {
        let Some(app) = weak.upgrade() else { return };
        let Some(fix) = usize::try_from(index).ok().and_then(|n| FIXES.get(n)) else {
            return;
        };
        let copied = arboard::Clipboard::new().and_then(|mut c| c.set_text(fix.command_line()));
        let panel = app.global::<Fixes>();
        panel.set_copied(if copied.is_ok() { index } else { -1 });
        panel.set_copy_failed(copied.is_err());
    });

    let card = app.global::<FixCard>();
    card.on_available(|id, admin| Fix::find(&id).is_some_and(|fix| available(fix, admin)));
    let this = screen.clone();
    card.on_open(move |id| this.open(&id));
    let this = screen.clone();
    card.on_close(move || this.close());
    let this = screen.clone();
    card.on_run(move || {
        let Some(fix) = this.begin() else { return };
        let mut outcome = run(fix);
        let this = this.clone();
        let _ = slint::spawn_local(async move {
            let outcome = outcome.recv().await.unwrap_or_else(|| Outcome {
                end: End::Failed("no answer".into()),
                output: String::new(),
            });
            this.finish(&outcome);
        });
    });
    screen.show_log();
    screen
}

fn available(fix: &Fix, admin: bool) -> bool {
    fix.ready() && (admin || !fix.requires_admin)
}

impl FixesScreen {
    /// Shows what the fix would do. Nothing runs before the user agrees.
    pub fn open(&self, id: &str) {
        let (Some(app), Some(fix)) = (self.app.upgrade(), Fix::find(id)) else {
            return;
        };
        let card = app.global::<FixCard>();
        let admin = app.global::<Computer>().get_rights() == Rights::Administrator;
        if card.get_phase() != FixPhase::Closed || !available(fix, admin) {
            return;
        }
        let catalog = Catalog::polish();
        self.current.set(Some(fix));
        card.set_info(FixInfo {
            title: catalog.render(&fix.title()).into(),
            effect: catalog.render(&fix.effect()).into(),
            command: fix.command_line().into(),
            time: catalog.render(&fix.time()).into(),
            undo: catalog.render(&fix.undo()).into(),
            rights: text(if fix.requires_admin {
                "gui.fix.rights.admin"
            } else {
                "gui.fix.rights.user"
            })
            .into(),
            warning: if fix.id == "domain.klist_purge" {
                // Tickets belong to a logon session, and this one may not
                // be the session with the problem.
                if admin {
                    text("gui.fix.klist_admin").into()
                } else {
                    app.global::<Computer>().get_account_notice()
                }
            } else {
                slint::SharedString::default()
            },
        });
        card.set_phase(FixPhase::Confirm);
    }

    /// `None` when there is nothing to run, or it runs already.
    pub fn begin(&self) -> Option<&'static Fix> {
        let app = self.app.upgrade()?;
        let card = app.global::<FixCard>();
        if card.get_phase() != FixPhase::Confirm {
            return None;
        }
        let fix = self.current.get()?;
        card.set_phase(FixPhase::Running);
        Some(fix)
    }

    pub fn finish(&self, outcome: &Outcome) {
        let (Some(app), Some(fix)) = (self.app.upgrade(), self.current.get()) else {
            return;
        };
        let user = app.global::<Computer>().get_user();
        let entry = LogEntry::new(rfc3339(SystemTime::now()), &user, fix, outcome);
        let logged = self
            .log
            .as_deref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
            .and_then(|log| append(log, &entry));

        let catalog = Catalog::polish();
        let result = match &outcome.end {
            End::Exited(0) => Text::new("gui.fix.result.done"),
            End::Opened => Text::new("gui.fix.result.opened"),
            End::Exited(code) => Text::new("gui.fix.result.code").arg("code", code),
            End::TimedOut => {
                Text::new("gui.fix.result.timeout").arg("seconds", fix.limit().as_secs())
            }
            End::Failed(why) => Text::new("gui.fix.result.error").arg("error", why),
        };
        let card = app.global::<FixCard>();
        card.set_success(outcome.success());
        card.set_result(catalog.render(&result).into());
        card.set_next(if outcome.success() {
            catalog.render(&fix.done()).into()
        } else {
            slint::SharedString::default()
        });
        card.set_output(shorten(&outcome.output).into());
        card.set_log_error(if logged.is_ok() {
            slint::SharedString::default()
        } else {
            text("gui.fix.log_failed").into()
        });
        card.set_phase(FixPhase::Done);
        self.show_log();
    }

    fn close(&self) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let card = app.global::<FixCard>();
        // A running fix cannot be left unseen.
        if card.get_phase() != FixPhase::Running {
            card.set_phase(FixPhase::Closed);
            self.current.set(None);
        }
    }

    fn show_log(&self) {
        let bytes = self
            .log
            .as_deref()
            .and_then(|log| std::fs::read(log).ok())
            .unwrap_or_default();
        self.show_entries(
            &String::from_utf8_lossy(&bytes)
                .lines()
                .filter_map(LogEntry::parse)
                .collect::<Vec<_>>(),
        );
    }

    /// The last entries, the newest first.
    pub fn show_entries(&self, entries: &[LogEntry]) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let catalog = Catalog::polish();
        let rows: Vec<LogRow> = entries
            .iter()
            .rev()
            .take(SHOWN)
            .map(|entry| LogRow {
                time: local_time(&entry.time)
                    .unwrap_or_else(|| entry.time.clone())
                    .into(),
                title: Fix::find(&entry.id)
                    .map_or_else(|| entry.id.clone(), |fix| catalog.render(&fix.title()))
                    .into(),
                result: catalog.render(&log_result(&entry.result)).into(),
                success: entry.success(),
            })
            .collect();
        app.global::<Fixes>()
            .set_log(ModelRc::from(Rc::new(VecModel::from(rows))));
    }
}

fn log_result(result: &str) -> Text {
    match result {
        "0" => Text::new("gui.fixes.log.done"),
        "opened" => Text::new("gui.fixes.log.opened"),
        "timeout" => Text::new("gui.fixes.log.timeout"),
        code if code.parse::<i32>().is_ok() => Text::new("gui.fixes.log.code").arg("code", code),
        _ => Text::new("gui.fixes.log.error"),
    }
}

fn append(log: &Path, entry: &LogEntry) -> io::Result<()> {
    if let Some(dir) = log.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)?;
    file.write_all(format!("{}\r\n", entry.line()).as_bytes())
}

/// The first lines, without empty ones and indents.
fn shorten(output: &str) -> String {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let mut short = lines[..lines.len().min(OUTPUT_LINES)].join("\n");
    if lines.len() > OUTPUT_LINES {
        short.push_str("\n…");
    }
    short
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Screen;
    use crate::data::TestDir;
    use crate::headless::Headless;

    fn screen(dir: Option<&TestDir>) -> (Headless, AppWindow, Rc<FixesScreen>) {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        // Never the real thing: a test must not change the computer.
        let screen = connect(&app, dir.map(|dir| dir.0.join("fixes.log")), pretend);
        crate::window::show_computer(&app, &crate::demo::computer());
        app.show().unwrap();
        app.set_screen(Screen::Fixes);
        headless.settle();
        (headless, app, screen)
    }

    fn phase(app: &AppWindow) -> FixPhase {
        app.global::<FixCard>().get_phase()
    }

    fn key(headless: &Headless, key: slint::platform::Key) {
        let text: slint::SharedString = key.into();
        headless.type_text(&text);
        headless.settle();
    }

    #[test]
    fn a_fix_runs_only_after_the_user_agrees_and_leaves_a_trace() {
        let dir = TestDir::new("fix");
        let (headless, app, screen) = screen(Some(&dir));
        let card = app.global::<FixCard>();
        card.invoke_run();
        assert_eq!(phase(&app), FixPhase::Closed, "nothing to agree to");

        card.invoke_open("domain.klist_purge".into());
        assert_eq!(phase(&app), FixPhase::Confirm);
        assert_eq!(card.get_info().command, "klist purge");
        card.invoke_close();
        assert_eq!(phase(&app), FixPhase::Closed);
        assert!(!dir.0.join("fixes.log").exists(), "cancelled: no trace");

        card.invoke_open("domain.klist_purge".into());
        card.invoke_run();
        assert_eq!(phase(&app), FixPhase::Running);
        card.invoke_close();
        card.invoke_open("sys.open_device_manager".into());
        assert_eq!(phase(&app), FixPhase::Running, "one at a time, to its end");
        headless.settle();

        screen.finish(&Outcome {
            end: End::Exited(0),
            output: "\n\tTicket(s) purged!".into(),
        });
        assert_eq!(phase(&app), FixPhase::Done);
        assert!(card.get_success());
        assert_eq!(card.get_output(), "Ticket(s) purged!");
        assert!(!card.get_next().is_empty());
        assert!(card.get_log_error().is_empty());
        let log = std::fs::read_to_string(dir.0.join("fixes.log")).unwrap();
        let entry = LogEntry::parse(&log).unwrap();
        assert_eq!(entry.user, "FIRMA\\a.nowak");
        assert_eq!(entry.command, "klist purge");

        card.invoke_close();
        card.invoke_open("storage.open_disk_cleanup".into());
        card.invoke_run();
        screen.finish(&Outcome {
            end: End::Exited(5),
            output: String::new(),
        });
        assert!(!card.get_success());
        assert!(card.get_next().is_empty());
        use slint::Model;
        let rows: Vec<LogRow> = app.global::<Fixes>().get_log().iter().collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].result, "błąd, kod 5");
        assert_eq!(rows[1].result, "wykonano");
    }

    #[test]
    fn the_card_answers_the_keyboard_and_covers_the_window() {
        use slint::platform::Key;
        let (headless, app, screen) = screen(None);
        screen.open("domain.klist_purge");
        headless.settle();
        key(&headless, Key::Return);
        assert_eq!(phase(&app), FixPhase::Confirm, "no accidental agreement");
        // The menu entry "Start" under the card.
        headless.click(100.0, 80.0);
        headless.settle();
        assert_eq!(app.get_screen(), Screen::Fixes);
        headless.ctrl("k");
        headless.type_text("d");
        headless.settle();
        assert_eq!(app.global::<crate::Search>().get_query(), "");

        key(&headless, Key::Escape);
        assert_eq!(phase(&app), FixPhase::Closed);

        screen.open("domain.klist_purge");
        headless.settle();
        headless.tab();
        headless.settle();
        key(&headless, Key::Return);
        assert_eq!(phase(&app), FixPhase::Closed, "the first stop is Anuluj");

        screen.open("domain.klist_purge");
        headless.settle();
        headless.tab();
        headless.tab();
        headless.settle();
        key(&headless, Key::Return);
        assert_eq!(phase(&app), FixPhase::Running, "the second is Wykonaj");
        key(&headless, Key::Escape);
        assert_eq!(phase(&app), FixPhase::Running);
        screen.finish(&Outcome {
            end: End::TimedOut,
            output: String::new(),
        });
        headless.settle();
        assert!(!app.global::<FixCard>().get_log_error().is_empty());
        headless.tab();
        key(&headless, Key::Space);
        assert_eq!(phase(&app), FixPhase::Closed);
        // The keyboard works in the window again.
        headless.ctrl("k");
        headless.settle();
        headless.type_text("d");
        assert_eq!(app.global::<crate::Search>().get_query(), "d");
    }

    #[test]
    fn a_fix_for_administrators_needs_one() {
        let (_headless, app, screen) = screen(None);
        screen.open("net.flush_dns");
        assert_eq!(phase(&app), FixPhase::Closed);
        // Known, but not run by the program yet.
        app.global::<Computer>().set_rights(Rights::Administrator);
        screen.open("integrity.sfc");
        assert_eq!(phase(&app), FixPhase::Closed);
        screen.open("net.flush_dns");
        assert_eq!(phase(&app), FixPhase::Confirm);
        app.global::<FixCard>().invoke_close();
        screen.open("domain.klist_purge");
        assert!(!app.global::<FixCard>().get_info().warning.is_empty());
    }

    #[test]
    fn quick_actions_open_the_card() {
        let (headless, app, _screen) = screen(None);
        let _start = crate::start::connect(
            &app,
            crate::registry().unwrap(),
            crate::scan::run,
            crate::settings::Store::load(None),
        );
        app.global::<crate::Start>()
            .invoke_choose_mode(crate::ScanMode::Desk);
        app.set_screen(Screen::Start);
        headless.settle();
        // "Wymuś odświeżenie GPO": not run by the program yet.
        headless.click(400.0, 660.0);
        assert_eq!(phase(&app), FixPhase::Closed);
        headless.click(620.0, 660.0);
        assert_eq!(phase(&app), FixPhase::Confirm);
        assert_eq!(app.global::<FixCard>().get_info().command, "klist purge");
    }

    #[test]
    fn long_output_is_cut() {
        assert_eq!(shorten("\r\n a\r\n\r\n\tb \r\n"), "a\nb");
        let long = "x\n".repeat(30);
        assert_eq!(shorten(&long).lines().count(), OUTPUT_LINES + 1);
    }
}
