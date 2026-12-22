//! Fixes: the card that asks before each one, the run itself, `fixes.log`
//! and the screen "Naprawy".

use std::cell::{Cell, RefCell};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pcdiag_checks::followup::{Plan, Verdict, plan};
use pcdiag_core::Text;
use pcdiag_core::fix::{Action, End, FIXES, Fix, LogEntry, Outcome};
use pcdiag_core::locale::Catalog;
use pcdiag_core::report::rfc3339;
use pcdiag_scan::Control;
use slint::{ComponentHandle, ModelRc, VecModel};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use crate::scan::local_time;
use crate::text::text;
use crate::{
    AppWindow, Computer, FixCard, FixEntry, FixInfo, FixPhase, Fixes, FollowUp, LogRow, Rights,
    Settings, UiStatus,
};
use crate::{elevated, followup};

/// Entries of the log on the screen.
const SHOWN: usize = 20;
/// Lines of the output on the card.
const OUTPUT_LINES: usize = 8;
/// The wait is shown at least this long: a card that only flashes looks
/// broken, and a double click on "Wykonaj" would close the result.
const SHORTEST: Duration = Duration::from_millis(700);

/// Starts a fix; its end comes through the channel. With a folder the
/// fix goes through UAC, and its result through a file there. The flag
/// stops a long one.
pub type RunFix = fn(&'static Fix, Option<PathBuf>, Arc<AtomicBool>) -> UnboundedReceiver<Answer>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The command runs, with its percentage when it says one.
    Running(Option<u8>),
    Ended(Outcome),
    /// The user said no in the UAC window: nothing ran.
    Declined,
}

/// Really runs it, on a thread of its own.
#[cfg(windows)]
pub fn run(
    fix: &'static Fix,
    elevate: Option<PathBuf>,
    stop: Arc<AtomicBool>,
) -> UnboundedReceiver<Answer> {
    let (sender, receiver) = unbounded_channel();
    std::thread::spawn(move || {
        let started = Instant::now();
        let tell = |answer| _ = sender.send(answer);
        let answer = if let Some(folder) = elevate {
            elevated::run(fix, &folder, &stop, &tell)
        } else {
            tell(Answer::Running(None));
            Answer::Ended(pcdiag_scan::apply(
                fix,
                &mut Control {
                    progress: &mut |percent| tell(Answer::Running(Some(percent))),
                    stopped: &|| stop.load(Ordering::Relaxed),
                },
            ))
        };
        std::thread::sleep(SHORTEST.saturating_sub(started.elapsed()));
        let _ = sender.send(answer);
    });
    receiver
}

/// Changes nothing: for pictures and tests.
pub fn pretend(
    _: &'static Fix,
    _: Option<PathBuf>,
    _: Arc<AtomicBool>,
) -> UnboundedReceiver<Answer> {
    unbounded_channel().1
}

pub struct FixesScreen {
    app: slint::Weak<AppWindow>,
    /// `None`: no data folder.
    log: Option<PathBuf>,
    /// What the card is about.
    current: Cell<Option<&'static Fix>>,
    /// Stops the fix that runs now.
    stop: RefCell<Arc<AtomicBool>>,
    /// Fixes with a wait or a result for the bar, in the order they ended.
    followed: RefCell<Vec<Followed>>,
}

struct Followed {
    fix: &'static Fix,
    /// `None`: still waiting.
    answer: Option<(UiStatus, String)>,
    /// The user closed the bar during the wait; the result still comes.
    hidden: bool,
    /// The wait itself, to give it up.
    task: Option<slint::JoinHandle<()>>,
}

impl Drop for Followed {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub fn connect(app: &AppWindow, log: Option<PathBuf>, run: RunFix) -> Rc<FixesScreen> {
    let screen = Rc::new(FixesScreen {
        app: app.as_weak(),
        log,
        current: Cell::new(None),
        stop: RefCell::default(),
        followed: RefCell::default(),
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
    card.on_available(|id, in_domain, offline| {
        Fix::find(&id).is_some_and(|fix| available(fix, in_domain, offline))
    });
    let this = screen.clone();
    card.on_open(move |id| this.open(&id));
    let this = screen.clone();
    card.on_close(move || this.close());
    let this = screen.clone();
    card.on_stop(move || this.stop());
    let this = screen.clone();
    app.global::<FollowUp>().on_close(move || this.close_bar());
    let this = screen.clone();
    card.on_run(move || {
        let Some(fix) = this.begin() else { return };
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| i64::try_from(time.as_secs()).unwrap_or(0));
        let mut answers = run(
            fix,
            this.needs_uac(fix).then(|| this.folder()),
            this.stop.borrow().clone(),
        );
        let this = this.clone();
        let _ = slint::spawn_local(async move {
            let mut answer = answers.recv().await;
            while let Some(Answer::Running(percent)) = answer {
                this.running(percent);
                answer = answers.recv().await;
            }
            match answer {
                Some(Answer::Ended(outcome)) => {
                    if let Some(plan) = this.finish(&outcome) {
                        this.follow(fix, plan, since);
                    }
                }
                Some(Answer::Declined) => this.declined(),
                Some(Answer::Running(_)) | None => {
                    this.finish(&Outcome {
                        end: End::Failed("no answer".into()),
                        output: String::new(),
                    });
                }
            }
        });
    });
    screen.show_log();
    screen
}

fn available(fix: &Fix, in_domain: bool, offline: bool) -> bool {
    (in_domain || !fix.needs_domain()) && !(offline && fix.uses_internet(in_domain))
}

impl FixesScreen {
    fn needs_uac(&self, fix: &Fix) -> bool {
        fix.requires_admin
            && self
                .app
                .upgrade()
                .is_none_or(|app| app.global::<Computer>().get_rights() != Rights::Administrator)
    }

    /// For the result of an elevated fix: next to the log.
    fn folder(&self) -> PathBuf {
        self.log
            .as_deref()
            .and_then(Path::parent)
            .map_or_else(std::env::temp_dir, Path::to_owned)
    }

    /// Shows what the fix would do. Nothing runs before the user agrees.
    pub fn open(&self, id: &str) {
        let (Some(app), Some(fix)) = (self.app.upgrade(), Fix::find(id)) else {
            return;
        };
        let card = app.global::<FixCard>();
        let admin = app.global::<Computer>().get_rights() == Rights::Administrator;
        let in_domain = !app.global::<Computer>().get_domain().is_empty();
        let offline = app.global::<Settings>().get_offline();
        if card.get_phase() != FixPhase::Closed || !available(fix, in_domain, offline) {
            return;
        }
        let catalog = Catalog::polish();
        self.current.set(Some(fix));
        card.set_info(FixInfo {
            title: catalog.render(&fix.title()).into(),
            effect: catalog.render(&fix.effect()).into(),
            command_label: text(if matches!(fix.action, Action::RestartService(_)) {
                "gui.fix.command.same"
            } else {
                "gui.fix.command"
            })
            .into(),
            command: fix.command_line().into(),
            time: catalog.render(&fix.time()).into(),
            undo: catalog.render(&fix.undo()).into(),
            rights: text(if self.needs_uac(fix) {
                "gui.fix.rights.uac"
            } else if fix.requires_admin {
                "gui.fix.rights.admin"
            } else {
                "gui.fix.rights.user"
            })
            .into(),
            running: text(if self.needs_uac(fix) {
                "gui.fix.running.uac"
            } else {
                "gui.fix.running"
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
        card.set_declined(false);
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
        self.stop.replace(Arc::default());
        card.set_long(false);
        card.set_stopping(false);
        card.set_percent(-1);
        card.set_phase(FixPhase::Running);
        Some(fix)
    }

    /// The command itself has started, or has got further.
    pub fn running(&self, percent: Option<u8>) {
        if let (Some(app), Some(fix)) = (self.app.upgrade(), self.current.get()) {
            let card = app.global::<FixCard>();
            card.set_long(fix.long());
            if let Some(percent) = percent {
                card.set_percent(percent.into());
            }
        }
    }

    fn stop(&self) {
        if let Some(app) = self.app.upgrade() {
            let card = app.global::<FixCard>();
            if card.get_phase() == FixPhase::Running && card.get_long() {
                self.stop.borrow().store(true, Ordering::Relaxed);
                card.set_stopping(true);
            }
        }
    }

    /// Nothing ran, so nothing goes to the log.
    pub fn declined(&self) {
        if let Some(app) = self.app.upgrade() {
            let card = app.global::<FixCard>();
            card.set_declined(true);
            card.set_phase(FixPhase::Confirm);
        }
    }

    /// Shows the end of the fix. With a plan its effect is still to be
    /// looked at.
    pub fn finish(&self, outcome: &Outcome) -> Option<Plan> {
        let (app, fix) = (self.app.upgrade()?, self.current.get()?);
        let user = app.global::<Computer>().get_user();
        let logged = self.write(&LogEntry::new(
            rfc3339(SystemTime::now()),
            &user,
            fix,
            outcome,
        ));
        let in_domain = !app.global::<Computer>().get_domain().is_empty();
        let plan = plan(fix, in_domain).filter(|_| {
            // The code of sfc does not tell damaged files from a failure.
            outcome.success() || (fix.long() && matches!(outcome.end, End::Exited(_)))
        });

        let catalog = Catalog::polish();
        let result = match &outcome.end {
            End::Exited(0) => Text::new("gui.fix.result.done"),
            End::Opened => Text::new("gui.fix.result.opened"),
            End::Cancelled => Text::new("gui.fix.result.cancelled"),
            _ if outcome.success() => Text::new("gui.fix.result.done"),
            End::Exited(code) => Text::new("gui.fix.result.code").arg("code", readable(*code)),
            End::TimedOut => {
                if fix.long() {
                    Text::new("gui.fix.result.timeout_long")
                        .arg("hours", fix.limit().as_secs() / 3600)
                } else {
                    Text::new("gui.fix.result.timeout").arg("seconds", fix.limit().as_secs())
                }
            }
            End::Failed(why) => Text::new("gui.fix.result.error").arg("error", why),
        };
        let card = app.global::<FixCard>();
        card.set_success(outcome.success());
        card.set_cancelled(outcome.end == End::Cancelled);
        card.set_result(catalog.render(&result).into());
        card.set_next(if outcome.wants_restart() {
            text("gui.fix.next.restart").into()
        } else if outcome.success() {
            let mut next = catalog.render(&fix.done());
            if plan.is_some() {
                next.push(' ');
                next.push_str(&text("gui.fix.followup"));
            }
            next.into()
        } else if plan.is_some() {
            text("gui.fix.followup").into()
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
        plan
    }

    fn write(&self, entry: &LogEntry) -> io::Result<()> {
        self.log
            .as_deref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
            .and_then(|log| append(log, entry))
    }

    /// Looks in the background, until the program is closed.
    fn follow(self: &Rc<Self>, fix: &'static Fix, plan: Plan, since: i64) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        self.wait_for(fix);
        let offline = app.global::<Settings>().get_offline();
        let mut answer = followup::watch(fix, plan, since, offline);
        let this = self.clone();
        let task = slint::spawn_local(async move {
            let verdict = answer.recv().await;
            this.answered(
                fix,
                &verdict.unwrap_or_else(|| Verdict::Note(Text::new("followup.unknown"))),
            );
        });
        if let Some(followed) = self
            .followed
            .borrow_mut()
            .iter_mut()
            .find(|followed| followed.fix.id == fix.id)
        {
            followed.task = task.ok();
        }
    }

    /// The bar shows the wait. An earlier wait or result of the same fix
    /// says nothing any more.
    pub fn wait_for(&self, fix: &'static Fix) {
        let mut followed = self.followed.borrow_mut();
        followed.retain(|followed| followed.fix.id != fix.id);
        followed.push(Followed {
            fix,
            answer: None,
            hidden: false,
            task: None,
        });
        drop(followed);
        self.show_bar();
    }

    pub fn answered(&self, fix: &'static Fix, verdict: &Verdict) {
        let (status, state, text) = match verdict {
            Verdict::Waiting => return,
            Verdict::Good(text) => (UiStatus::Ok, "ok", text),
            Verdict::Note(text) => (UiStatus::Warning, "note", text),
            Verdict::Bad(text) => (UiStatus::Fail, "failed", text),
        };
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let text = Catalog::polish().render(text);
        let user = app.global::<Computer>().get_user();
        // The bar has the result also when the log cannot be written.
        let _ = self.write(&LogEntry::checked(
            rfc3339(SystemTime::now()),
            &user,
            fix,
            state,
            &text,
        ));
        if let Some(followed) = self
            .followed
            .borrow_mut()
            .iter_mut()
            .find(|followed| followed.fix.id == fix.id)
        {
            followed.answer = Some((status, text));
            followed.hidden = false;
        }
        self.show_log();
        self.show_bar();
    }

    /// Which one the bar shows: the oldest unread result, so none is
    /// missed, or else the newest wait.
    fn on_bar(&self) -> Option<usize> {
        let followed = self.followed.borrow();
        followed
            .iter()
            .position(|followed| followed.answer.is_some())
            .or_else(|| followed.iter().rposition(|followed| !followed.hidden))
    }

    fn show_bar(&self) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let bar = app.global::<FollowUp>();
        let shown = self.on_bar();
        if let Some(index) = shown {
            let followed = &self.followed.borrow()[index];
            let (status, message) = followed
                .answer
                .clone()
                .unwrap_or_else(|| (UiStatus::Running, text("gui.fix.followup.waiting")));
            bar.set_title(Catalog::polish().render(&followed.fix.title()).into());
            bar.set_status(status);
            bar.set_text(message.into());
        }
        bar.set_open(shown.is_some());
    }

    fn close_bar(&self) {
        if let Some(index) = self.on_bar() {
            let mut followed = self.followed.borrow_mut();
            if followed[index].answer.is_some() {
                followed.remove(index);
            } else {
                // All waits: the next one would only say the same.
                for followed in followed.iter_mut() {
                    followed.hidden = true;
                }
            }
        }
        self.show_bar();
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
                detail: if entry.result.starts_with(CHECKED) {
                    entry.summary.as_str().into()
                } else {
                    slint::SharedString::default()
                },
                status: match entry.result.strip_prefix(CHECKED) {
                    Some("ok") => UiStatus::Ok,
                    Some("note") => UiStatus::Warning,
                    None if entry.success() => UiStatus::Ok,
                    None if entry.result == "cancelled" => UiStatus::Skipped,
                    _ => UiStatus::Fail,
                },
            })
            .collect();
        app.global::<Fixes>()
            .set_log(ModelRc::from(Rc::new(VecModel::from(rows))));
    }
}

/// The result of a later look, in the log.
const CHECKED: &str = "checked: ";

fn log_result(result: &str) -> Text {
    match result {
        "checked: ok" => Text::new("gui.fixes.log.checked.ok"),
        "checked: note" => Text::new("gui.fixes.log.checked.note"),
        "checked: failed" => Text::new("gui.fixes.log.checked.failed"),
        "0" | "3010" => Text::new("gui.fixes.log.done"),
        "cancelled" => Text::new("gui.fixes.log.cancelled"),
        "opened" => Text::new("gui.fixes.log.opened"),
        "timeout" => Text::new("gui.fixes.log.timeout"),
        code => match code.parse() {
            Ok(code) => Text::new("gui.fixes.log.code").arg("code", readable(code)),
            Err(_) => Text::new("gui.fixes.log.error"),
        },
    }
}

/// Windows errors as everybody writes them: 0x80070426, not a negative
/// number.
fn readable(code: i32) -> String {
    if code < 0 {
        pcdiag_scan::code_text(code)
    } else {
        code.to_string()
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
        let dir = TestDir::new("uac");
        let (_headless, app, screen) = screen(Some(&dir));
        let card = app.global::<FixCard>();
        let fix = Fix::find("net.flush_dns").unwrap();
        assert!(screen.needs_uac(fix));
        assert_eq!(screen.folder(), dir.0);
        assert!(!screen.needs_uac(Fix::find("domain.klist_purge").unwrap()));
        screen.open(fix.id);
        assert_eq!(card.get_info().rights, text("gui.fix.rights.uac"));
        screen.begin().unwrap();
        screen.declined();
        assert_eq!(phase(&app), FixPhase::Confirm, "it can be tried again");
        assert!(card.get_declined());
        assert!(!dir.0.join("fixes.log").exists(), "nothing ran");
        card.invoke_close();

        app.global::<Computer>().set_rights(Rights::Administrator);
        assert!(!screen.needs_uac(fix));
        screen.open(fix.id);
        assert!(!card.get_declined());
        assert_eq!(card.get_info().rights, text("gui.fix.rights.admin"));
        card.invoke_close();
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
        // "Kopiuj podsumowanie do zgłoszenia": not a fix.
        headless.click(1060.0, 660.0);
        assert_eq!(phase(&app), FixPhase::Closed);
        headless.click(620.0, 660.0);
        assert_eq!(phase(&app), FixPhase::Confirm);
        assert_eq!(app.global::<FixCard>().get_info().command, "klist purge");
    }

    #[test]
    fn a_refresh_of_policies_says_when_to_log_off() {
        let (_headless, app, screen) = screen(None);
        let card = app.global::<FixCard>();
        screen.open("gpo.gpupdate_force");
        screen.begin().unwrap();
        screen.finish(&Outcome {
            end: End::Exited(0),
            output: "OK to log off? (Y/N)".into(),
        });
        assert_eq!(card.get_next(), text("gui.fix.next.restart"));
    }

    #[test]
    fn a_long_fix_shows_progress_and_can_be_stopped() {
        use slint::platform::Key;
        let dir = TestDir::new("long");
        let (headless, app, screen) = screen(Some(&dir));
        let card = app.global::<FixCard>();
        screen.open("integrity.sfc");
        screen.begin().unwrap();
        headless.settle();
        assert!(!card.get_long(), "the UAC window is open: nothing to stop");
        card.invoke_stop();
        assert!(!card.get_stopping());
        screen.running(None);
        assert_eq!(card.get_percent(), -1);
        screen.running(Some(41));
        assert_eq!(card.get_percent(), 41);
        headless.settle();
        key(&headless, Key::Escape);
        assert!(!card.get_stopping(), "not by accident");
        headless.tab();
        headless.settle();
        key(&headless, Key::Return);
        assert!(card.get_stopping());
        assert!(screen.stop.borrow().load(Ordering::Relaxed));
        assert_eq!(phase(&app), FixPhase::Running, "until it has really ended");
        let plan = screen.finish(&Outcome {
            end: End::Cancelled,
            output: String::new(),
        });
        assert!(plan.is_none());
        assert!(card.get_cancelled());
        use slint::Model;
        let row = app.global::<Fixes>().get_log().row_data(0).unwrap();
        assert_eq!(row.status, UiStatus::Skipped);
        card.invoke_close();

        // sfc says "1" also when it has found something.
        screen.open("integrity.sfc");
        screen.begin().unwrap();
        assert!(!screen.stop.borrow().load(Ordering::Relaxed));
        let failed = Outcome {
            end: End::Exited(1),
            output: String::new(),
        };
        assert!(screen.finish(&failed).is_some());
    }

    #[test]
    fn offline_mode_stops_what_goes_to_the_internet() {
        let dism = Fix::find("integrity.dism").unwrap();
        let clock = Fix::find("time.resync").unwrap();
        assert!(available(dism, true, false));
        assert!(!available(dism, true, true));
        assert!(available(clock, true, true), "the domain has a clock");
        assert!(!available(clock, false, true));
        let (_headless, app, screen) = screen(None);
        app.global::<Settings>().set_offline(true);
        screen.open(dism.id);
        assert_eq!(phase(&app), FixPhase::Closed);
    }

    #[test]
    fn netlogon_is_for_a_domain() {
        let (_headless, app, screen) = screen(None);
        app.global::<Computer>().set_domain("".into());
        screen.open("service.netlogon");
        assert_eq!(phase(&app), FixPhase::Closed);
        app.global::<Computer>().set_domain("firma.local".into());
        screen.open("service.netlogon");
        assert_eq!(phase(&app), FixPhase::Confirm);
    }

    #[test]
    fn the_bar_shows_whether_a_fix_has_worked() {
        use slint::Model;
        let dir = TestDir::new("follow");
        let (headless, app, screen) = screen(Some(&dir));
        let (card, bar) = (app.global::<FixCard>(), app.global::<FollowUp>());
        let done = Outcome {
            end: End::Exited(0),
            output: String::new(),
        };
        let end = |id: &str, outcome: &Outcome| {
            screen.open(id);
            screen.begin().unwrap();
            let plan = screen.finish(outcome);
            card.invoke_close();
            plan
        };
        assert!(end("domain.klist_purge", &done).is_none());
        let failed = Outcome {
            end: End::Exited(1),
            output: String::new(),
        };
        assert!(end("net.register_dns", &failed).is_none());
        assert!(!card.get_next().contains(&text("gui.fix.followup")));
        assert!(end("net.register_dns", &done).is_some());
        assert!(card.get_next().contains(&text("gui.fix.followup")));

        let dns = Fix::find("net.register_dns").unwrap();
        let spooler = Fix::find("service.print_spooler").unwrap();
        let runs = Verdict::Good(Text::new("followup.service.runs").arg("name", "Spooler"));
        let refused = Verdict::Bad(Text::new("followup.dns.refused").arg("event", 8018));
        assert!(!bar.get_open());
        screen.wait_for(dns);
        screen.wait_for(spooler);
        assert!(bar.get_open());
        assert_eq!(bar.get_status(), UiStatus::Running);
        bar.invoke_close();
        assert!(!bar.get_open(), "closed for the wait");
        screen.answered(spooler, &runs);
        screen.answered(dns, &refused);
        // The one waited for longer is first; closing it shows the other.
        assert_eq!(bar.get_status(), UiStatus::Fail);
        assert!(bar.get_text().contains("8018"));
        headless.settle();
        bar.invoke_close();
        assert_eq!(bar.get_status(), UiStatus::Ok);
        // Run again: the old answer is gone.
        screen.wait_for(spooler);
        assert_eq!(bar.get_status(), UiStatus::Running);
        screen.answered(spooler, &runs);
        bar.invoke_close();
        assert!(!bar.get_open());

        let rows: Vec<LogRow> = app.global::<Fixes>().get_log().iter().collect();
        assert_eq!(rows[1].status, UiStatus::Fail);
        assert_eq!(rows[1].result, "sprawdzono: nie działa");
        assert!(rows[1].detail.contains("8018"));
        assert_eq!(rows[3].detail, "", "the fix itself");
    }

    #[test]
    fn the_bar_closes_with_a_click_and_gives_the_keyboard_back() {
        let (headless, app, screen) = screen(None);
        screen.wait_for(Fix::find("net.register_dns").unwrap());
        headless.settle();
        headless.click(1210.0, 760.0);
        headless.settle();
        assert!(!app.global::<FollowUp>().get_open());
        headless.ctrl("k");
        headless.settle();
        headless.type_text("d");
        assert_eq!(app.global::<crate::Search>().get_query(), "d");
    }

    #[test]
    fn codes_are_written_as_windows_does() {
        assert_eq!(readable(1), "1");
        assert_eq!(readable(-2_147_023_834), "0x80070426");
    }

    #[test]
    fn long_output_is_cut() {
        assert_eq!(shorten("\r\n a\r\n\r\n\tb \r\n"), "a\nb");
        let long = "x\n".repeat(30);
        assert_eq!(shorten(&long).lines().count(), OUTPUT_LINES + 1);
    }
}
