//! The start screen: mode, tiles, and the scan with its progress.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use pcdiag_core::locale::Catalog;
use pcdiag_core::{CancelToken, Check, Mode, Registry, Text};
use pcdiag_scan::Message;
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::areas::{self, Area, Icon};
use crate::data::DataDir;
use crate::reports::{self, ReportsScreen};
use crate::results::{self, ResultsScreen};
use crate::scan::{Scan, Source, Tally};
use crate::search;
use crate::settings::{self, Settings, Store};
use crate::text::{
    ERRORS, FOUND_PROBLEMS, FOUND_WARNINGS, OK_LONG, PROBLEMS, SKIPPED, TESTS, WARNINGS, copy,
    counted, plural, text, with_count,
};
use crate::{AppWindow, AreaTile, Computer, Icons, ScanMode, ScanPhase, Screen, Start, UiStatus};

/// Starts a scan and returns its messages; `scan::run`, or a fake in the
/// tests.
pub type RunScan = fn(Vec<Arc<dyn Check>>, CancelToken, Settings) -> UnboundedReceiver<Message>;

pub struct StartScreen {
    app: slint::Weak<AppWindow>,
    registry: Rc<Registry>,
    results: Rc<ResultsScreen>,
    reports: Rc<ReportsScreen>,
    /// Kept for the life of the window, so a changed tile animates
    /// instead of being made anew.
    tiles: Rc<VecModel<AreaTile>>,
    state: RefCell<State>,
}

struct State {
    mode: Mode,
    /// The computer suggests a mode (a domain means service desk) until
    /// the user chooses one or starts a scan.
    decided: bool,
    /// The last scan; shown when its mode is.
    scan: Option<Scan>,
}

/// Shows the home mode and answers the switch and the scan buttons.
pub fn connect(
    app: &AppWindow,
    registry: Registry,
    run: RunScan,
    settings: Rc<Store>,
) -> Rc<StartScreen> {
    let registry = Rc::new(registry);
    let results = results::connect(app, registry.clone());
    search::connect(app, registry.clone(), results.clone());
    let screen = Rc::new(StartScreen {
        app: app.as_weak(),
        reports: reports::connect(
            app,
            registry.clone(),
            results.clone(),
            settings.dir().map(DataDir::reports),
        ),
        results,
        registry,
        tiles: Rc::default(),
        state: RefCell::new(State {
            mode: settings.get().mode().unwrap_or(Mode::Home),
            decided: settings.get().mode().is_some(),
            scan: None,
        }),
    });
    let start = app.global::<Start>();
    start.set_tiles(ModelRc::from(screen.tiles.clone()));
    screen.refresh();

    let this = screen.clone();
    start.on_choose_mode(move |mode| this.choose(mode, true));
    let this = screen.clone();
    start.on_suggest_mode(move |mode| this.choose(mode, false));
    let this = screen.clone();
    start.on_start_scan(move || {
        if let Some(app) = this.app.upgrade() {
            settings::apply(&app, &settings.get());
        }
        let Some((checks, cancel)) = this.begin() else {
            return;
        };
        this.reports.set_offline(settings.get().offline);
        let mut messages = run(checks, cancel, settings.get());
        let this = this.clone();
        // Runs on the UI thread, woken by each message.
        let _ = slint::spawn_local(async move {
            while let Some(message) = messages.recv().await {
                this.receive(message);
            }
            this.finish();
        });
    });
    let this = screen.clone();
    start.on_cancel_scan(move || this.cancel());
    let this = screen.clone();
    start.on_copy_summary(move || {
        if let (Some(app), Some(scan)) = (this.app.upgrade(), this.last_scan()) {
            let copied = copy(
                &scan
                    .outgoing(settings::redact(&app))
                    .summary(&this.registry),
            );
            app.global::<Start>().set_copied(copied.into());
        }
    });
    let this = screen.clone();
    start.on_open_results(move || this.open_results(None));
    let this = screen.clone();
    start.on_open_area(move |index| {
        let mode = this.state.borrow().mode;
        this.open_results(results::area(mode, index));
    });
    screen
}

impl StartScreen {
    fn choose(&self, mode: ScanMode, by_user: bool) {
        {
            let mut state = self.state.borrow_mut();
            if state.scanning() || (state.decided && !by_user) {
                return;
            }
            state.decided |= by_user;
            state.mode = match mode {
                ScanMode::Home => Mode::Home,
                ScanMode::Desk => Mode::ServiceDesk,
            };
        }
        self.refresh();
    }

    /// Turns to the scanning state; `None` when a scan already runs.
    pub fn begin(&self) -> Option<(Vec<Arc<dyn Check>>, CancelToken)> {
        let started = {
            let mut state = self.state.borrow_mut();
            if state.scanning() {
                return None;
            }
            state.decided = true;
            let mode = state.mode;
            let scan = Scan::new(mode, &self.registry);
            let cancel = scan.cancel.clone();
            state.scan = Some(scan);
            (self.registry.for_mode(mode).cloned().collect(), cancel)
        };
        self.results.scanning();
        self.refresh();
        Some(started)
    }

    pub fn receive(&self, message: Message) {
        if let Some(scan) = &mut self.state.borrow_mut().scan {
            scan.receive(message);
        }
        self.refresh();
    }

    pub fn finish(&self) {
        if let Some(scan) = &mut self.state.borrow_mut().scan {
            scan.finish();
            if let Some(app) = self.app.upgrade() {
                scan.source = source(&app);
            }
            self.results.load(scan.clone());
            self.reports.keep(scan);
        }
        self.refresh();
    }

    /// For tests and screenshots.
    pub fn last_scan(&self) -> Option<Scan> {
        self.state.borrow().scan.clone()
    }

    #[cfg(test)]
    pub fn results(&self) -> &ResultsScreen {
        &self.results
    }

    pub fn reports(&self) -> &ReportsScreen {
        &self.reports
    }

    fn open_results(&self, area: Option<&'static Area>) {
        self.results.open_latest(area);
        if let Some(app) = self.app.upgrade() {
            app.set_screen(Screen::Results);
        }
    }

    pub fn cancel(&self) {
        if let Some(scan) = &self.state.borrow().scan {
            scan.cancel.cancel();
        }
        self.refresh();
    }

    /// Draws the state. Rows and properties that stay the same are left
    /// alone, so nothing is repainted for them.
    fn refresh(&self) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let state = self.state.borrow();
        let scan = state.scan.as_ref().filter(|scan| scan.mode == state.mode);
        let start = app.global::<Start>();
        start.set_mode(match state.mode {
            Mode::Home => ScanMode::Home,
            Mode::ServiceDesk => ScanMode::Desk,
        });

        for (row, area) in areas::areas(state.mode).iter().enumerate() {
            let (status, status_text) = tile_status(scan, |scan| scan.tally(Some(area)));
            let tile = AreaTile {
                title: text(area.title).into(),
                icon: icon(&app, area.icon),
                status,
                status_text: status_text.into(),
            };
            if row >= self.tiles.row_count() {
                self.tiles.push(tile);
            } else if self.tiles.row_data(row).as_ref() != Some(&tile) {
                self.tiles.set_row_data(row, tile);
            }
        }

        let count = self.registry.for_mode(state.mode).count();
        let hero = match scan {
            None => Hero::before(state.mode, count),
            Some(scan) if !scan.finished => Hero::scanning(scan, self.current_title(scan)),
            Some(scan) => Hero::done(scan),
        };
        start.set_phase(hero.phase);
        start.set_title(hero.title.into());
        start.set_lead(hero.lead.into());
        start.set_progress(hero.progress);
        start.set_ring_number(hero.number.to_string().into());
        start.set_ring_caption(hero.caption.into());
        start.set_cancelling(scan.is_some_and(|scan| scan.cancel.is_cancelled()));
    }

    fn current_title(&self, scan: &Scan) -> Option<String> {
        let id = scan.current()?;
        let check = self.registry.all().iter().find(|c| c.id() == *id)?;
        Some(Catalog::polish().render(&check.title()))
    }
}

/// This computer, as the side panel shows it.
fn source(app: &AppWindow) -> Source {
    let panel = app.global::<Computer>();
    let domain = panel.get_domain();
    Source {
        computer: panel.get_name().into(),
        system: panel.get_system().into(),
        user: panel.get_user().into(),
        domain: (!domain.is_empty()).then(|| domain.into()),
        notice: panel.get_account_notice().into(),
    }
}

impl State {
    fn scanning(&self) -> bool {
        self.scan.as_ref().is_some_and(|scan| !scan.finished)
    }
}

/// Texts and numbers of the main card.
struct Hero {
    phase: ScanPhase,
    title: String,
    lead: String,
    progress: f32,
    number: usize,
    caption: String,
}

impl Hero {
    fn before(mode: Mode, count: usize) -> Self {
        let (title, lead) = match mode {
            Mode::Home => ("gui.start.home.title", "gui.start.home.text"),
            Mode::ServiceDesk => ("gui.start.desk.title", "gui.start.desk.text"),
        };
        Self {
            phase: ScanPhase::Before,
            title: text(title),
            lead: text(lead),
            progress: 0.0,
            number: count,
            caption: text(plural(count, TESTS)),
        }
    }

    fn scanning(scan: &Scan, current: Option<String>) -> Self {
        let tally = scan.tally(None);
        Self {
            phase: ScanPhase::Scanning,
            title: text("gui.scan.title"),
            lead: match current {
                _ if scan.cancel.is_cancelled() => text("gui.scan.cancelling"),
                Some(title) => {
                    Catalog::polish().render(&Text::new("gui.scan.current").arg("title", title))
                }
                None => text("gui.scan.starting"),
            },
            progress: fraction(&tally),
            number: tally.done,
            caption: with_count("gui.scan.of", tally.checks),
        }
    }

    fn done(scan: &Scan) -> Self {
        let tally = scan.tally(None);
        let interrupted = tally.done < tally.checks;
        let title = if interrupted {
            text("gui.done.interrupted")
        } else if tally.problems > 0 {
            counted(tally.problems, FOUND_PROBLEMS)
        } else if tally.warnings > 0 {
            counted(tally.warnings, FOUND_WARNINGS)
        } else if tally.errors > 0 {
            text("gui.done.incomplete")
        } else {
            text("gui.done.ok")
        };
        // Everything the title does not say. Failed checks are always
        // named: without them the diagnosis is not complete.
        let mut parts = Vec::new();
        if interrupted && tally.problems > 0 {
            parts.push(counted(tally.problems, PROBLEMS));
        }
        if (interrupted || tally.problems > 0) && tally.warnings > 0 {
            parts.push(counted(tally.warnings, WARNINGS));
        }
        if tally.ok > 0 {
            parts.push(counted(tally.ok, OK_LONG));
        }
        if tally.skipped > 0 {
            parts.push(counted(tally.skipped, SKIPPED));
        }
        if tally.errors > 0 {
            parts.push(counted(tally.errors, ERRORS));
        }
        Self {
            phase: ScanPhase::Done,
            title,
            // A count stays on one line with its word.
            lead: parts
                .iter()
                .map(|part| part.replacen(' ', "\u{a0}", 1))
                .collect::<Vec<_>>()
                .join(" · "),
            progress: fraction(&tally),
            number: tally.done,
            caption: if interrupted {
                with_count("gui.scan.of", tally.checks)
            } else {
                text(plural(tally.done, TESTS))
            },
        }
    }
}

#[expect(clippy::cast_precision_loss, reason = "a few dozen checks")]
fn fraction(tally: &Tally) -> f32 {
    tally.done as f32 / tally.checks.max(1) as f32
}

/// Colour and text of one tile. The worst result decides; the text also
/// says when some of the area was not checked.
fn tile_status(scan: Option<&Scan>, tally: impl Fn(&Scan) -> Tally) -> (UiStatus, String) {
    let Some(scan) = scan else {
        return (UiStatus::Idle, text("gui.area.ready"));
    };
    let tally = tally(scan);
    if !scan.finished && tally.done < tally.checks {
        return if tally.done + tally.running == 0 {
            (UiStatus::Idle, text("gui.area.waiting"))
        } else {
            let progress = Text::new("gui.area.running")
                .arg("done", tally.done)
                .arg("count", tally.checks);
            (UiStatus::Running, Catalog::polish().render(&progress))
        };
    }
    let mut parts = Vec::new();
    if tally.problems > 0 {
        parts.push(counted(tally.problems, PROBLEMS));
    }
    if tally.warnings > 0 {
        parts.push(counted(tally.warnings, WARNINGS));
    }
    let incomplete = tally.errors > 0 || tally.done < tally.checks;
    if incomplete {
        parts.push(text("gui.area.incomplete"));
    }
    let status = if tally.problems > 0 {
        UiStatus::Fail
    } else if tally.warnings > 0 {
        UiStatus::Warning
    } else if tally.errors > 0 {
        UiStatus::Error
    } else if incomplete {
        UiStatus::Idle
    } else if tally.ok == 0 {
        parts.push(text("gui.area.skipped"));
        UiStatus::Skipped
    } else {
        parts.push(text("gui.area.ok"));
        if tally.skipped > 0 {
            parts.push(counted(tally.skipped, SKIPPED));
        }
        UiStatus::Ok
    };
    (status, parts.join(" · "))
}

fn icon(app: &AppWindow, icon: Icon) -> slint::Image {
    let icons = app.global::<Icons>();
    match icon {
        Icon::Alert => icons.get_triangle_alert(),
        Icon::Drive => icons.get_hard_drive(),
        Icon::Gauge => icons.get_gauge(),
        Icon::Globe => icons.get_globe(),
        Icon::Key => icons.get_key(),
        Icon::Monitor => icons.get_monitor(),
        Icon::Policy => icons.get_sliders_horizontal(),
        Icon::Server => icons.get_server(),
        Icon::Shield => icons.get_shield(),
        Icon::Wifi => icons.get_wifi(),
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::CheckResult;

    use super::*;
    use crate::demo;
    use crate::headless::Headless;

    /// Nothing answers: the tests send the messages themselves.
    fn silent(_: Vec<Arc<dyn Check>>, _: CancelToken, _: Settings) -> UnboundedReceiver<Message> {
        tokio::sync::mpsc::unbounded_channel().1
    }

    fn screen() -> (Headless, AppWindow, Rc<StartScreen>) {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        let screen = connect(&app, crate::registry().unwrap(), silent, Store::load(None));
        app.show().unwrap();
        headless.settle();
        (headless, app, screen)
    }

    fn tile(app: &AppWindow, row: usize) -> (UiStatus, String) {
        let tile = app.global::<Start>().get_tiles().row_data(row).unwrap();
        (tile.status, tile.status_text.into())
    }

    #[test]
    fn the_domain_suggests_a_mode_and_the_user_decides() {
        let (headless, app, _screen) = screen();
        let start = app.global::<Start>();
        assert_eq!(start.get_mode(), ScanMode::Home);
        assert_eq!(start.get_ring_number(), "18");

        start.invoke_suggest_mode(ScanMode::Desk);
        headless.settle();
        assert_eq!(start.get_mode(), ScanMode::Desk);
        assert_eq!(start.get_ring_number(), "35");
        assert_eq!(start.get_tiles().row_count(), 6);

        // The left half of the switch is "Dom".
        headless.click(378.0, 103.0);
        assert_eq!(start.get_mode(), ScanMode::Home);
        start.invoke_suggest_mode(ScanMode::Desk);
        assert_eq!(start.get_mode(), ScanMode::Home, "the user's choice stays");
    }

    #[test]
    fn a_scan_shows_its_progress_and_results() {
        let (headless, app, screen) = screen();
        let start = app.global::<Start>();
        start.invoke_suggest_mode(ScanMode::Desk);
        demo::play(&screen, 20);
        headless.settle();
        assert_eq!(start.get_phase(), ScanPhase::Scanning);
        assert_eq!(start.get_ring_number(), "20");
        assert_eq!(start.get_ring_caption(), "z 35 testów");
        assert!(
            start.get_lead().starts_with("Teraz: "),
            "{}",
            start.get_lead()
        );
        assert_eq!(tile(&app, 1), (UiStatus::Idle, "Czeka".into()));
        assert_eq!(tile(&app, 0).0, UiStatus::Running);

        // The mode cannot change under a running scan, nor a second scan
        // start.
        headless.click(378.0, 103.0);
        start.invoke_choose_mode(ScanMode::Home);
        assert_eq!(start.get_mode(), ScanMode::Desk);
        assert!(screen.begin().is_none());
    }

    #[test]
    fn after_a_scan_the_worst_result_decides() {
        let (_headless, app, screen) = screen();
        let start = app.global::<Start>();
        start.invoke_suggest_mode(ScanMode::Desk);
        demo::play(&screen, usize::MAX);
        assert_eq!(start.get_phase(), ScanPhase::Done);
        assert_eq!(start.get_title(), "Znaleziono 2 problemy");
        assert_eq!(
            start.get_lead(),
            "3\u{a0}ostrzeżenia · 29\u{a0}testów bez problemów · 1\u{a0}pominięty · 1\u{a0}nieudany"
        );
        assert_eq!(tile(&app, 0), (UiStatus::Ok, "Bez problemów".into()));
        assert_eq!(
            tile(&app, 1),
            (UiStatus::Fail, "1 problem · 2 ostrzeżenia".into())
        );
        assert_eq!(tile(&app, 2), (UiStatus::Error, "Niepełna diagnoza".into()));

        // The other mode was not scanned; coming back shows the results.
        start.invoke_choose_mode(ScanMode::Home);
        assert_eq!(start.get_phase(), ScanPhase::Before);
        assert_eq!(tile(&app, 0).0, UiStatus::Idle);
        start.invoke_choose_mode(ScanMode::Desk);
        assert_eq!(start.get_title(), "Znaleziono 2 problemy");
    }

    /// An interrupted scan must not look like a healthy computer.
    #[test]
    fn a_cancelled_scan_is_not_all_right() {
        let (headless, app, screen) = screen();
        let start = app.global::<Start>();
        let (checks, cancel) = screen.begin().unwrap();
        headless.settle();
        // The scan button has become "Przerwij skan".
        headless.click(390.0, 281.0);
        assert!(cancel.is_cancelled());
        assert!(start.get_cancelling());
        for (n, check) in checks.iter().enumerate() {
            let (id, category) = (check.id(), check.category());
            screen.receive(Message::Finished(if n < 2 {
                CheckResult::evaluated(id, category, Text::new("status.ok"), Vec::new())
            } else {
                CheckResult::error(id, category, Text::new("error.cancelled"))
            }));
        }
        screen.finish();
        assert_eq!(start.get_title(), "Skan przerwany");
        assert_eq!(start.get_lead(), "2\u{a0}testy bez problemów");
        assert_eq!(start.get_ring_number(), "2");
        assert_eq!(start.get_ring_caption(), "z 18 testów");
        for row in 0..6 {
            assert_eq!(
                tile(&app, row),
                (UiStatus::Idle, "Niepełna diagnoza".into())
            );
        }
        assert!(screen.begin().is_some(), "a new scan can start");
    }

    #[test]
    fn a_healthy_computer() {
        let (_headless, app, screen) = screen();
        let (checks, _) = screen.begin().unwrap();
        for check in checks {
            screen.receive(Message::Finished(CheckResult::evaluated(
                check.id(),
                check.category(),
                Text::new("status.ok"),
                Vec::new(),
            )));
        }
        screen.finish();
        assert_eq!(app.global::<Start>().get_title(), "Wszystko w porządku");
    }
}
