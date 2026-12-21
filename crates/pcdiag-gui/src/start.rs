//! The start screen before a scan: mode, tiles and the number of tests.

use std::cell::Cell;
use std::rc::Rc;

use pcdiag_core::locale::Catalog;
use pcdiag_core::{Mode, Registry, Text};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::areas::{self, Icon};
use crate::{AppWindow, AreaTile, Icons, ScanMode, Start, UiStatus};

/// Shows the home mode and answers the mode switch. The computer
/// suggests a mode (a domain means service desk) until the user chooses.
pub fn connect(app: &AppWindow, registry: Registry) {
    let registry = Rc::new(registry);
    let chosen_by_user = Rc::new(Cell::new(false));
    show(app, &registry, Mode::Home);

    let start = app.global::<Start>();
    start.on_choose_mode({
        let (app, registry, chosen) = (app.as_weak(), registry.clone(), chosen_by_user.clone());
        move |mode| {
            chosen.set(true);
            if let Some(app) = app.upgrade() {
                show(&app, &registry, model(mode));
            }
        }
    });
    let app = app.as_weak();
    start.on_suggest_mode(move |mode| {
        if !chosen_by_user.get()
            && let Some(app) = app.upgrade()
        {
            show(&app, &registry, model(mode));
        }
    });
}

fn model(mode: ScanMode) -> Mode {
    match mode {
        ScanMode::Home => Mode::Home,
        ScanMode::Desk => Mode::ServiceDesk,
    }
}

fn show(app: &AppWindow, registry: &Registry, mode: Mode) {
    let start = app.global::<Start>();
    start.set_mode(match mode {
        Mode::Home => ScanMode::Home,
        Mode::ServiceDesk => ScanMode::Desk,
    });
    let tiles: Vec<AreaTile> = areas::areas(mode)
        .iter()
        .map(|area| AreaTile {
            title: text(area.title).into(),
            icon: icon(app, area.icon),
            status: UiStatus::Idle,
            status_text: text("gui.area.ready").into(),
        })
        .collect();
    start.set_tiles(ModelRc::new(VecModel::from(tiles)));
    let count = registry.for_mode(mode).count();
    start.set_ring_number(count.to_string().into());
    start.set_ring_caption(text(plural_key(count)).into());
}

fn text(key: &str) -> String {
    Catalog::polish().render(&Text::new(key))
}

/// Polish has three forms: 1 test, 2-4 testy (also 22, 33...), 5 testów
/// (also 12-14).
fn plural_key(count: usize) -> &'static str {
    match (count, count % 10, count % 100) {
        (1, ..) => "gui.tests.one",
        (_, 2..=4, 12..=14) => "gui.tests.many",
        (_, 2..=4, _) => "gui.tests.few",
        _ => "gui.tests.many",
    }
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
    use slint::Model;

    use super::*;
    use crate::headless::Headless;

    #[test]
    fn plural_forms() {
        for (count, form) in [
            (0, "testów"),
            (1, "test"),
            (2, "testy"),
            (5, "testów"),
            (12, "testów"),
            (18, "testów"),
            (21, "testów"),
            (22, "testy"),
            (35, "testów"),
            (112, "testów"),
        ] {
            assert_eq!(text(plural_key(count)), form, "{count}");
        }
    }

    #[test]
    fn the_domain_suggests_a_mode_and_the_user_decides() {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        connect(&app, crate::registry().unwrap());
        app.show().unwrap();
        headless.settle();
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
}
