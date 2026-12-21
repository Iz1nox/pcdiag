//! What moves, when, and that it stops (PLAN.md section 8.3).

use std::rc::Rc;

use slint::ComponentHandle;

use crate::headless::Headless;
use crate::start::StartScreen;
use crate::{AppWindow, Prefs, Results, ScanMode, Start, demo};

fn window(reduce_motion: bool) -> (Headless, AppWindow, Rc<StartScreen>) {
    let headless = Headless::install(1280, 800).unwrap();
    let app = AppWindow::new().unwrap();
    crate::window::connect(&app);
    app.global::<Prefs>().set_reduce_motion(reduce_motion);
    let start = crate::start::connect(
        &app,
        crate::registry().unwrap(),
        crate::scan::run,
        crate::settings::Store::load(None),
    );
    app.show().unwrap();
    (headless, app, start)
}

#[test]
fn a_screen_enters_and_then_rests() {
    let (headless, _app, _start) = window(false);
    headless.advance(16);
    let first = headless.render();
    assert!(headless.moving());
    headless.advance(100);
    assert!(headless.render() != first, "the entry is animated");
    headless.settle();
    assert!(!headless.moving(), "an idle window must cost no CPU");
}

#[test]
fn a_running_scan_moves_and_a_finished_one_rests() {
    let (headless, _app, start) = window(false);
    headless.settle();
    // 18 checks in the home mode.
    demo::play(&start, 5);
    headless.settle();
    assert!(headless.moving());
    let before = headless.render();
    headless.advance(300);
    assert!(headless.render() != before, "nothing moves during a scan");

    start.finish();
    headless.settle();
    assert!(!headless.moving(), "the loops go on after the scan");
}

#[test]
fn reduced_motion_shows_the_end_at_once_and_has_no_loops() {
    let (headless, _app, start) = window(true);
    headless.advance(16);
    let first = headless.render();
    assert!(!headless.moving());
    headless.settle();
    assert!(headless.render() == first, "the entry was still animated");

    // 18 checks in the home mode.
    demo::play(&start, 5);
    headless.advance(16);
    assert!(!headless.moving());
    let before = headless.render();
    headless.advance(300);
    assert!(headless.render() == before, "a loop runs");
}

#[test]
fn the_details_slide_in_only_for_another_entry() {
    let (headless, app, start) = window(false);
    app.global::<Start>().invoke_choose_mode(ScanMode::Desk);
    demo::play(&start, usize::MAX);
    app.global::<Start>().invoke_open_results();
    headless.settle();
    assert!(!headless.moving());
    let results = app.global::<Results>();
    let turn = results.get_details_turn();

    // The entry whose details are already shown.
    results.invoke_click(0);
    assert_eq!(results.get_details_turn(), turn);
    results.invoke_click(1);
    assert_eq!(results.get_details_turn(), turn + 1);
    headless.advance(16);
    let first = headless.render();
    headless.advance(100);
    assert!(headless.render() != first);
    headless.settle();
    assert!(!headless.moving());
}
