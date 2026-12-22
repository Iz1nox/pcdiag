//! The results screen: the list of what the last scan found, and the
//! details of one entry.

use std::cell::RefCell;
use std::rc::Rc;

use pcdiag_core::fix::Fix;
use pcdiag_core::locale::Catalog;
use pcdiag_core::{CheckId, CheckResult, Finding, Mode, Registry, Severity, Status, Text};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::areas::{self, Area};
use crate::scan::Scan;
use crate::text::{self, counted, text};
use crate::{AppWindow, Details, FixLink, Pill, ResultRow, Results, TechLine, UiStatus};

const ROW_HEIGHT: f32 = 72.0;
const GROUP_HEIGHT: f32 = 44.0;
const GAP: f32 = 9.0;

/// One line of the list. Numbers are positions in the shown results and
/// in the findings of one result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Finding(usize, usize),
    /// A check without findings: failed, or inside an open group.
    Check(usize),
    Group(Group),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Ok,
    Skipped,
}

pub struct ResultsScreen {
    app: slint::Weak<AppWindow>,
    registry: Rc<Registry>,
    state: RefCell<State>,
    /// The last scan of this computer; `state` may show a saved report.
    latest: RefCell<Option<Scan>>,
    /// What the detail panel shows: a check and the number of a finding.
    entry: RefCell<Option<(CheckId, Option<usize>)>>,
}

#[derive(Default)]
struct State {
    scan: Option<Scan>,
    /// `scan` is a saved report.
    report: bool,
    area: Option<&'static Area>,
    /// The results of the area, in the order of the registry.
    shown: Vec<CheckResult>,
    open_ok: bool,
    open_skipped: bool,
    /// Where the keyboard is.
    cursor: Option<Row>,
    /// Whose details are shown; stays when the cursor is on a group.
    detail: Option<Row>,
}

pub fn connect(app: &AppWindow, registry: Rc<Registry>) -> Rc<ResultsScreen> {
    let screen = Rc::new(ResultsScreen {
        app: app.as_weak(),
        registry,
        state: RefCell::default(),
        latest: RefCell::default(),
        entry: RefCell::default(),
    });
    let results = app.global::<Results>();
    results.set_empty_text(text("gui.results.none").into());
    let this = screen.clone();
    results.on_show_all(move || this.open(None));
    let this = screen.clone();
    results.on_show_latest(move || this.open_latest(None));
    let this = screen.clone();
    results.on_click(move |row| {
        if let Ok(row) = usize::try_from(row) {
            this.click(row);
        }
    });
    let this = screen.clone();
    results.on_move(move |by| this.step(by));
    let this = screen.clone();
    results.on_copy(move || this.copy());
    screen
}

impl ResultsScreen {
    /// A new scan has started: the old results no longer describe the
    /// computer.
    pub fn scanning(&self) {
        *self.state.borrow_mut() = State::default();
        *self.latest.borrow_mut() = None;
        if let Some(app) = self.app.upgrade() {
            let results = app.global::<Results>();
            results.set_ready(false);
            results.set_empty_text(text("gui.results.scanning").into());
        }
    }

    pub fn load(&self, scan: Scan) {
        *self.latest.borrow_mut() = Some(scan);
        self.open_latest(None);
    }

    pub fn with_latest<T>(&self, read: impl FnOnce(Option<&Scan>) -> T) -> T {
        read(self.latest.borrow().as_ref())
    }

    /// The last scan with one entry selected: a problem, or the result of
    /// a check.
    pub fn open_entry(&self, check: &CheckId, finding: Option<usize>) {
        self.open_latest(None);
        {
            let mut state = self.state.borrow_mut();
            let Some(index) = state.shown.iter().position(|r| r.id() == check) else {
                return;
            };
            let row = match (finding, state.shown[index].findings().is_empty()) {
                (Some(n), _) => Row::Finding(index, n),
                // A check with problems has no line of its own.
                (None, false) => Row::Finding(index, 0),
                (None, true) => Row::Check(index),
            };
            match state.shown[index].status() {
                Status::Ok => state.open_ok = true,
                Status::Skipped => state.open_skipped = true,
                _ => {}
            }
            state.cursor = Some(row);
            state.detail = state.cursor;
        }
        self.refresh();
        if let Some(app) = self.app.upgrade() {
            app.global::<Results>().set_reveal(true);
        }
    }

    /// Back from a saved report to the last scan, if there is one.
    pub fn open_latest(&self, area: Option<&'static Area>) {
        if let Some(scan) = &*self.latest.borrow() {
            let mut state = self.state.borrow_mut();
            state.scan = Some(scan.clone());
            state.report = false;
        }
        self.open(area);
    }

    pub fn open_report(&self, scan: Scan) {
        {
            let mut state = self.state.borrow_mut();
            state.scan = Some(scan);
            state.report = true;
        }
        self.open(None);
    }

    /// Shows one area, or everything.
    pub fn open(&self, area: Option<&'static Area>) {
        {
            let mut state = self.state.borrow_mut();
            let Some(scan) = &state.scan else { return };
            let shown = scan.results(area).cloned().collect();
            *state = State {
                scan: state.scan.take(),
                report: state.report,
                area,
                shown,
                ..State::default()
            };
            // The worst entry first; without any, what was checked.
            if !state.rows().iter().any(|row| !matches!(row, Row::Group(_))) {
                state.open_ok = true;
                state.open_skipped = state.shown.iter().all(|r| r.status() == Status::Skipped);
            }
            state.cursor = state
                .rows()
                .into_iter()
                .find(|row| !matches!(row, Row::Group(_)));
            state.detail = state.cursor;
        }
        self.refresh();
    }

    fn click(&self, index: usize) {
        {
            let mut state = self.state.borrow_mut();
            let Some(&row) = state.rows().get(index) else {
                return;
            };
            state.cursor = Some(row);
            match row {
                Row::Group(Group::Ok) => state.open_ok = !state.open_ok,
                Row::Group(Group::Skipped) => state.open_skipped = !state.open_skipped,
                Row::Finding(..) | Row::Check(_) => state.detail = Some(row),
            }
        }
        self.refresh();
    }

    fn step(&self, by: i32) {
        {
            let mut state = self.state.borrow_mut();
            let rows = state.rows();
            let now = state.position(&rows).unwrap_or(0);
            let next = now
                .saturating_add_signed(by.try_into().unwrap_or(0))
                .min(rows.len().saturating_sub(1));
            state.cursor = rows.get(next).copied();
            if let Some(row @ (Row::Finding(..) | Row::Check(_))) = state.cursor {
                state.detail = Some(row);
            }
        }
        self.refresh();
    }

    fn refresh(&self) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let state = self.state.borrow();
        let Some(scan) = &state.scan else { return };
        let results = app.global::<Results>();
        results.set_mode_text(
            text(match scan.mode {
                Mode::Home => "mode.home",
                Mode::ServiceDesk => "mode.desk",
            })
            .into(),
        );
        results.set_area(state.area.map(|a| text(a.title)).unwrap_or_default().into());
        results.set_scanned_at(
            Catalog::polish()
                .render(&Text::new("gui.results.scanned_at").arg("time", &scan.finished_at))
                .into(),
        );

        results.set_report_notice(if state.report {
            Catalog::polish()
                .render(
                    &Text::new("gui.results.report")
                        .arg("time", &scan.finished_at)
                        .arg("computer", &scan.source.computer),
                )
                .into()
        } else {
            SharedString::default()
        });

        let tally = scan.tally(state.area);
        let mut pills = Vec::new();
        for (count, forms, status) in [
            (tally.problems, text::PROBLEMS, UiStatus::Fail),
            (tally.warnings, text::WARNINGS, UiStatus::Warning),
            (tally.errors, text::ERRORS, UiStatus::Error),
            (tally.ok, text::OK, UiStatus::Ok),
        ] {
            if count > 0 {
                pills.push(Pill {
                    status,
                    text: counted(count, forms).into(),
                });
            }
        }
        results.set_pills(model(pills));
        results.set_incomplete(if tally.done < tally.checks {
            Catalog::polish()
                .render(
                    &Text::new("gui.results.interrupted")
                        .arg("done", tally.done)
                        .arg("count", tally.checks),
                )
                .into()
        } else {
            SharedString::default()
        });
        // Not for a report: a new start would not change it.
        let need_admin = state
            .shown
            .iter()
            .filter(|r| !state.report && r.summary().key == "skip.requires_admin")
            .count();
        results.set_admin_notice(if need_admin > 0 {
            counted(need_admin, text::NEED_ADMIN).into()
        } else {
            SharedString::default()
        });

        let rows = state.rows();
        let mut y = 0.0;
        let drawn: Vec<ResultRow> = rows
            .iter()
            .map(|row| {
                let mut drawn = self.draw(&state, *row);
                drawn.y = y;
                drawn.height = if drawn.group {
                    GROUP_HEIGHT
                } else {
                    ROW_HEIGHT
                };
                y += drawn.height + GAP;
                drawn
            })
            .collect();
        results.set_rows(model(drawn));
        results.set_rows_height((y - GAP).max(0.0));
        results.set_cursor(
            state
                .position(&rows)
                .and_then(|n| i32::try_from(n).ok())
                .unwrap_or(-1),
        );
        // The panel slides in for another entry, not for every redraw.
        let entry = state.detail.and_then(|row| match row {
            Row::Finding(check, n) => Some((state.shown[check].id().clone(), Some(n))),
            Row::Check(check) => Some((state.shown[check].id().clone(), None)),
            Row::Group(_) => None,
        });
        if *self.entry.borrow() != entry {
            *self.entry.borrow_mut() = entry;
            results.set_details_turn(results.get_details_turn().wrapping_add(1));
        }
        results.set_details(
            state
                .detail
                .map(|row| self.details(&state, row))
                .unwrap_or_default(),
        );
        results.set_copied(SharedString::default());
        results.set_ready(true);
    }

    fn draw(&self, state: &State, row: Row) -> ResultRow {
        let catalog = Catalog::polish();
        let selected = state.detail == Some(row);
        match row {
            Row::Finding(check, n) => {
                let result = &state.shown[check];
                let finding = &result.findings()[n];
                ResultRow {
                    title: catalog.render(&finding.title).into(),
                    meta: catalog
                        .render(
                            finding
                                .meta
                                .as_ref()
                                .unwrap_or(&self.registry.title(result.id())),
                        )
                        .into(),
                    status: severity_status(finding.severity),
                    selected,
                    ..ResultRow::default()
                }
            }
            Row::Check(check) => {
                let result = &state.shown[check];
                ResultRow {
                    title: catalog.render(&self.registry.title(result.id())).into(),
                    meta: catalog.render(result.summary()).into(),
                    status: check_status(result.status()),
                    selected,
                    ..ResultRow::default()
                }
            }
            Row::Group(group) => {
                let (key, status, expanded) = match group {
                    Group::Ok => ("gui.results.group.ok", Status::Ok, state.open_ok),
                    Group::Skipped => (
                        "gui.results.group.skipped",
                        Status::Skipped,
                        state.open_skipped,
                    ),
                };
                ResultRow {
                    title: text::with_count(key, state.with_status(status).count()).into(),
                    status: check_status(status),
                    group: true,
                    expanded,
                    ..ResultRow::default()
                }
            }
        }
    }

    fn details(&self, state: &State, row: Row) -> Details {
        let catalog = Catalog::polish();
        let render = |text: &Text| SharedString::from(text::breakable(&catalog.render(text)));
        let (check, finding) = match row {
            Row::Finding(check, n) => (&state.shown[check], Some(n)),
            Row::Check(check) => (&state.shown[check], None),
            Row::Group(_) => return Details::default(),
        };
        let data = model(
            check
                .details()
                .iter()
                .map(|d| text::breakable(&catalog.detail_line(d)).into())
                .collect::<Vec<SharedString>>(),
        );
        let Some(finding) = finding.map(|n| &check.findings()[n]) else {
            return Details {
                status: check_status(check.status()),
                status_text: text(match check.status() {
                    Status::Skipped => "gui.details.status.skipped",
                    Status::Error => "gui.details.status.error",
                    _ => "gui.details.status.ok",
                })
                .into(),
                title: render(&self.registry.title(check.id())),
                what_label: text(match check.status() {
                    Status::Skipped | Status::Error => "gui.details.reason",
                    _ => "gui.details.result",
                })
                .into(),
                what: render(check.summary()),
                data,
                ..Details::default()
            };
        };
        Details {
            status: severity_status(finding.severity),
            status_text: text(match finding.severity {
                Severity::Fail => "gui.details.status.problem",
                Severity::Warning => "gui.details.status.warning",
            })
            .into(),
            title: render(&finding.title),
            what_label: text("gui.details.what").into(),
            what: render(&finding.what),
            cause: finding.cause.as_ref().map(render).unwrap_or_default(),
            steps: model(finding.steps.iter().map(render).collect()),
            tech: model(
                finding
                    .tech
                    .iter()
                    .map(|d| TechLine {
                        label: render(&d.label),
                        value: text::breakable(&d.value).into(),
                    })
                    .collect(),
            ),
            // Not for a report: it may be about another computer.
            fixes: model(
                finding
                    .fixes
                    .iter()
                    .filter(|_| !state.report)
                    .filter_map(|id| Fix::find(id.as_str()))
                    .map(|fix| FixLink {
                        id: fix.id.into(),
                        title: render(&fix.title()),
                    })
                    .collect(),
            ),
            note: finding.fix_note.as_ref().map(render).unwrap_or_default(),
            data,
        }
    }

    /// Puts the shown entry on the clipboard, as text for a ticket.
    fn copy(&self) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let Some(ticket) = self.ticket() else {
            return;
        };
        let copied = arboard::Clipboard::new().and_then(|mut c| c.set_text(ticket));
        app.global::<Results>().set_copied(
            text(if copied.is_ok() {
                "gui.details.copied"
            } else {
                "gui.details.copy_failed"
            })
            .into(),
        );
    }

    fn ticket(&self) -> Option<String> {
        let state = self.state.borrow();
        let scan = state.scan.as_ref()?;
        let (check, finding) = match state.detail? {
            Row::Finding(check, n) => (&state.shown[check], Some(n)),
            Row::Check(check) => (&state.shown[check], None),
            Row::Group(_) => return None,
        };
        let source = &scan.source;
        let network = source
            .domain
            .clone()
            .unwrap_or_else(|| text("gui.computer.no_domain"));
        let catalog = Catalog::polish();
        let mut lines = vec![
            catalog.render(
                &Text::new("gui.ticket.computer")
                    .arg("name", &source.computer)
                    .arg("system", &source.system),
            ),
            catalog.render(
                &Text::new("gui.ticket.user")
                    .arg("user", &source.user)
                    .arg("network", network),
            ),
        ];
        if !source.notice.is_empty() {
            lines.push(source.notice.clone());
        }
        lines.push(
            catalog.render(
                &Text::new("gui.ticket.scan")
                    .arg("time", &scan.finished_at)
                    .arg("version", pcdiag_core::VERSION)
                    .arg("check", check.id().as_str()),
            ),
        );
        Some(ticket(
            &self.registry.title(check.id()),
            check,
            finding.map(|n| &check.findings()[n]),
            &lines,
        ))
    }
}

impl State {
    /// Failures, warnings, checks that failed, then the two groups.
    fn rows(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        for severity in [Severity::Fail, Severity::Warning] {
            for (check, result) in self.shown.iter().enumerate() {
                for (n, finding) in result.findings().iter().enumerate() {
                    if finding.severity == severity {
                        rows.push(Row::Finding(check, n));
                    }
                }
            }
        }
        rows.extend(self.with_status(Status::Error).map(Row::Check));
        for (group, status, open) in [
            (Group::Ok, Status::Ok, self.open_ok),
            (Group::Skipped, Status::Skipped, self.open_skipped),
        ] {
            if self.with_status(status).next().is_some() {
                rows.push(Row::Group(group));
                if open {
                    rows.extend(self.with_status(status).map(Row::Check));
                }
            }
        }
        rows
    }

    fn with_status(&self, status: Status) -> impl Iterator<Item = usize> {
        self.shown
            .iter()
            .enumerate()
            .filter(move |(_, result)| result.status() == status)
            .map(|(n, _)| n)
    }

    fn position(&self, rows: &[Row]) -> Option<usize> {
        rows.iter().position(|row| Some(*row) == self.cursor)
    }
}

/// The text of a ticket: what is wrong first, then where it was found.
fn ticket(
    title: &Text,
    check: &CheckResult,
    finding: Option<&Finding>,
    facts: &[String],
) -> String {
    let catalog = Catalog::polish();
    let mut out = Vec::new();
    let labelled = |label: &str, value: String| format!("{}: {value}", text(label));
    if let Some(finding) = finding {
        let status = text(match finding.severity {
            Severity::Fail => "status.fail",
            Severity::Warning => "status.warning",
        });
        out.push(format!("[{status}] {}", catalog.render(&finding.title)));
        if let Some(meta) = &finding.meta {
            out.push(catalog.render(meta));
        }
        out.push(String::new());
        out.push(labelled("gui.ticket.what", catalog.render(&finding.what)));
        if let Some(cause) = &finding.cause {
            out.push(labelled("cli.cause", catalog.render(cause)));
        }
        if !finding.steps.is_empty() {
            out.push(labelled("cli.steps", String::new()).trim_end().to_owned());
            for (n, step) in finding.steps.iter().enumerate() {
                out.push(format!("{}. {}", n + 1, catalog.render(step)));
            }
        }
        if !finding.tech.is_empty() {
            out.push(String::new());
            for line in &finding.tech {
                out.push(format!("{}: {}", catalog.render(&line.label), line.value));
            }
        }
        if let Some(note) = &finding.fix_note {
            out.push(catalog.render(note));
        }
    } else {
        let status = text(match check.status() {
            Status::Ok => "status.ok",
            Status::Warning => "status.warning",
            Status::Fail => "status.fail",
            Status::Skipped => "status.skipped",
            Status::Error => "status.error",
        });
        out.push(format!(
            "[{status}] {}: {}",
            catalog.render(title),
            catalog.render(check.summary())
        ));
    }
    if !check.details().is_empty() {
        out.push(String::new());
        for line in check.details() {
            out.push(format!("- {}", catalog.detail_line(line)));
        }
    }
    out.push(String::new());
    out.extend_from_slice(facts);
    // Windows programs expect these line ends on the clipboard.
    out.join("\r\n")
}

pub fn severity_status(severity: Severity) -> UiStatus {
    match severity {
        Severity::Fail => UiStatus::Fail,
        Severity::Warning => UiStatus::Warning,
    }
}

pub fn check_status(status: Status) -> UiStatus {
    match status {
        Status::Ok => UiStatus::Ok,
        Status::Warning => UiStatus::Warning,
        Status::Fail => UiStatus::Fail,
        Status::Skipped => UiStatus::Skipped,
        Status::Error => UiStatus::Error,
    }
}

fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(items))
}

/// The area shown in tile `index` of a mode.
pub fn area(mode: Mode, index: i32) -> Option<&'static Area> {
    areas::areas(mode).get(usize::try_from(index).ok()?)
}

#[cfg(test)]
mod tests {
    use slint::Model;

    use super::*;
    use crate::headless::Headless;
    use crate::{Screen, Start, demo};

    fn window(width: u32) -> (Headless, AppWindow) {
        let headless = Headless::install(width, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        let start = crate::start::connect(
            &app,
            crate::registry().unwrap(),
            crate::scan::run,
            crate::settings::Store::load(None),
        );
        crate::window::show_computer(&app, &demo::computer());
        demo::play(&start, usize::MAX);
        app.show().unwrap();
        headless.settle();
        (headless, app)
    }

    fn titles(app: &AppWindow) -> Vec<String> {
        app.global::<Results>()
            .get_rows()
            .iter()
            .map(|row| row.title.into())
            .collect()
    }

    fn key(headless: &Headless, key: slint::platform::Key) {
        headless.type_text(&SharedString::from(key));
    }

    #[test]
    fn a_problem_offers_its_fix_only_on_this_computer() {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        let _fixes = crate::fixes::connect(&app, None, crate::fixes::pretend);
        let start = crate::start::connect(
            &app,
            crate::registry().unwrap(),
            crate::scan::run,
            crate::settings::Store::load(None),
        );
        let (checks, _) = start.begin().unwrap();
        for check in checks {
            let findings = if check.id().as_str() == "storage.free_space" {
                vec![
                    Finding::new(Severity::Fail, Text::new("t"), Text::new("w"))
                        .fix(pcdiag_core::FixId::new("storage.open_disk_cleanup")),
                ]
            } else {
                Vec::new()
            };
            let result =
                CheckResult::evaluated(check.id(), check.category(), Text::new("s"), findings);
            start.receive(pcdiag_scan::Message::Finished(result));
        }
        start.finish();
        app.show().unwrap();
        app.set_screen(Screen::Results);
        headless.settle();
        let results = app.global::<Results>();
        let fixes: Vec<FixLink> = results.get_details().fixes.iter().collect();
        assert_eq!(fixes.len(), 1);
        assert_eq!(fixes[0].id, "storage.open_disk_cleanup");

        start.results().open_report(start.last_scan().unwrap());
        assert_eq!(results.get_details().title, "t");
        assert_eq!(results.get_details().fixes.row_count(), 0);
    }

    #[test]
    fn a_tile_opens_its_area() {
        let (headless, app) = window(1280);
        // "Zasady grupy (GPO)".
        headless.click(760.0, 445.0);
        headless.settle();
        assert_eq!(app.get_screen(), Screen::Results);
        let results = app.global::<Results>();
        assert_eq!(results.get_area(), "Zasady grupy (GPO)");
        assert_eq!(
            titles(&app),
            [
                "Dysk H: nie podłącza się",
                "Zasada z drukarkami pominięta",
                "Logowanie trwa 48 sekund",
                "Bez problemów (5)",
            ]
        );
        assert_eq!(results.get_details().title, "Dysk H: nie podłącza się");

        // The second row, then the group opens and closes.
        headless.click(400.0, 245.0);
        assert_eq!(results.get_details().title, "Zasada z drukarkami pominięta");
        headless.click(400.0, 400.0);
        headless.settle();
        assert_eq!(titles(&app).len(), 9);
        assert_eq!(
            results.get_details().title,
            "Zasada z drukarkami pominięta",
            "opening a group keeps the details"
        );
        headless.click(400.0, 400.0);
        assert_eq!(titles(&app).len(), 4);

        // Back to all areas: worst first, failed checks before the groups.
        headless.click(300.0, 60.0);
        assert_eq!(results.get_area(), "");
        let all = titles(&app);
        assert_eq!(all[0], "Nie znaleziono rekordów DNS domeny");
        assert_eq!(all[1], "Dysk H: nie podłącza się");
        assert_eq!(all[all.len() - 3], "Bilety Kerberos użytkownika");
        assert_eq!(all[all.len() - 1], "Pominięte (1)");
    }

    #[test]
    fn the_arrows_move_through_the_list() {
        let (headless, app) = window(1280);
        app.global::<Start>().invoke_open_area(1);
        headless.settle();
        let results = app.global::<Results>();
        headless.click(400.0, 160.0);
        key(&headless, slint::platform::Key::DownArrow);
        assert_eq!(results.get_cursor(), 1);
        assert_eq!(results.get_details().title, "Zasada z drukarkami pominięta");
        for _ in 0..5 {
            key(&headless, slint::platform::Key::DownArrow);
        }
        assert_eq!(results.get_cursor(), 3, "stops at the last row");
        assert_eq!(
            results.get_details().title,
            "Logowanie trwa 48 sekund",
            "a group has no details of its own"
        );
        headless.type_text("\n");
        assert_eq!(titles(&app).len(), 9);
        key(&headless, slint::platform::Key::DownArrow);
        assert_eq!(results.get_details().status, UiStatus::Ok);
        for _ in 0..12 {
            key(&headless, slint::platform::Key::UpArrow);
        }
        assert_eq!(results.get_cursor(), 0);
    }

    #[test]
    fn an_area_without_problems_opens_its_checks() {
        let (headless, app) = window(1280);
        app.global::<Start>().invoke_open_area(0);
        headless.settle();
        assert_eq!(titles(&app)[0], "Bez problemów (5)");
        assert_eq!(titles(&app).len(), 6);
        assert_eq!(app.global::<Results>().get_details().status, UiStatus::Ok);
    }

    /// A path or a package name has no spaces; it must still break
    /// instead of running out of its frame.
    #[test]
    fn long_names_stay_inside_the_panel() {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        let start = crate::start::connect(
            &app,
            crate::registry().unwrap(),
            crate::scan::run,
            crate::settings::Store::load(None),
        );
        let long = || {
            Text::new(
                r"Odczyt pliku \\firma.local\SYSVOL\firma.local\Policies\{00000000-0000-0000-0000-000000001234}\gpt.ini się nie powiódł.",
            )
        };
        let (checks, _) = start.begin().unwrap();
        start.receive(pcdiag_scan::Message::Finished(CheckResult::evaluated(
            checks[0].id(),
            checks[0].category(),
            Text::new("status.ok"),
            vec![
                Finding::fail(Text::new("x"), long())
                    .cause(long())
                    .step(long())
                    .tech(
                        Text::new("Pakiet"),
                        format!("Package_for_RollupFix~31bf3856ad364e35~{}", "a".repeat(90)),
                    ),
            ],
        )));
        start.finish();
        app.global::<Start>().invoke_open_results();
        app.show().unwrap();
        headless.settle();
        let pixels = headless.render();
        // Below the notice about the interrupted scan. The panel ends at 1248, its text at 1224; from there to the
        // border there is only the background.
        let background = pixels[400 * 1280 + 1236];
        for y in 240..480 {
            for x in 1226..1240 {
                assert_eq!(pixels[y * 1280 + x], background, "text at {x},{y}");
            }
        }
    }

    #[test]
    fn before_and_during_a_scan_there_is_nothing_to_show() {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        let start = crate::start::connect(
            &app,
            crate::registry().unwrap(),
            crate::scan::run,
            crate::settings::Store::load(None),
        );
        app.set_screen(Screen::Results);
        app.show().unwrap();
        headless.settle();
        let results = app.global::<Results>();
        assert!(!results.get_ready());
        demo::play(&start, 5);
        assert!(!results.get_ready());
        assert!(results.get_empty_text().contains("trwa"));
        start.finish();
        assert!(results.get_ready());
        assert_eq!(
            results.get_incomplete(),
            "Skan przerwany: sprawdzono 5 z 18 testów. Lista jest niepełna."
        );
        // "Start" in the side menu, then "Zobacz wyniki".
        app.set_screen(Screen::Start);
        headless.settle();
        headless.click(380.0, 281.0);
        assert_eq!(app.get_screen(), Screen::Results);
    }

    #[test]
    fn the_ticket_says_what_where_and_when() {
        let check = demo::result("gpo.cse_failures", pcdiag_core::Category::Gpo);
        let text = ticket(
            &Text::new("gpo.cse_failures.title"),
            &check,
            Some(&check.findings()[0]),
            &["Komputer: PC-KSIEGOWA-07 (Windows 11 Pro 24H2)".to_owned()],
        );
        assert_eq!(
            text.replace("\r\n", "\n"),
            "[PROBLEM] Dysk H: nie podłącza się
Mapowanie dysków · 3× dziś, ostatnio 20:59

Co się stało: Przy logowaniu zasada próbuje podłączyć dysk H:, ale serwer nie odpowiada. Użytkownik nie widzi swojego folderu domowego.
Prawdopodobna przyczyna: Ścieżka \\\\fs01\\home$ jest nieosiągalna z tego komputera: serwer nie działa, nazwa fs01 nie rozwiązuje się w DNS albo port 445 jest zablokowany.
Co sprawdzić:
1. Sprawdź, czy fs01 odpowiada: ping fs01 i nslookup fs01.
2. Otwórz \\\\fs01\\home$ w Eksploratorze plików.
3. Jeśli działa, odśwież zasady i wyloguj użytkownika.

Zdarzenie: 4098 · Group Policy Drive Maps
Kod: 0x80070035 · nie znaleziono ścieżki sieciowej
GPO: Dyski sieciowe – Księgowość
Element: H: → \\\\fs01\\home$\\%USERNAME%

Komputer: PC-KSIEGOWA-07 (Windows 11 Pro 24H2)"
        );
    }
}
