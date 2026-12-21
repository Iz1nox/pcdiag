//! Mouse and keyboard on the components, through real window events.

use std::cell::Cell;
use std::rc::Rc;

use slint::ComponentHandle;

use crate::headless::Headless;

slint::slint! {
    #[edition = "1.19"]

    import { Button } from "../ui/components/button.slint";
    import { Tile } from "../ui/components/tile.slint";
    import { ModeSwitch, ScanMode } from "../ui/start/mode-switch.slint";

    export component TilePage inherits Window {
        in property <bool> tile-enabled: true;
        callback clicked;
        width: 340px;
        height: 120px;
        Tile {
            x: 10px;
            y: 20px;
            width: 316px;
            height: 82px;
            title: "Test";
            enabled: root.tile-enabled;
            clicked => { root.clicked(); }
        }
    }

    export component SwitchPage inherits Window {
        out property <bool> desk: switch-mode == ScanMode.desk;
        private property <ScanMode> switch-mode: ScanMode.home;
        width: 300px;
        height: 60px;
        ModeSwitch {
            x: 20px;
            y: 12px;
            mode: root.switch-mode;
            chosen(mode) => { root.switch-mode = mode; }
        }
    }

    export component ButtonPage inherits Window {
        callback clicked;
        width: 300px;
        height: 100px;
        Button {
            x: 20px;
            y: 20px;
            width: 200px;
            height: 44px;
            text: "Test";
            clicked => { root.clicked(); }
        }
    }
}

fn button_page() -> (Headless, ButtonPage, Rc<Cell<u32>>) {
    let headless = Headless::install(300, 100).unwrap();
    let page = ButtonPage::new().unwrap();
    let clicks = Rc::new(Cell::new(0));
    let count = clicks.clone();
    page.on_clicked(move || count.set(count.get() + 1));
    page.show().unwrap();
    headless.settle();
    (headless, page, clicks)
}

#[test]
fn a_button_answers_the_first_click() {
    let (headless, _page, clicks) = button_page();
    headless.click(100.0, 40.0);
    assert_eq!(clicks.get(), 1);
    headless.click(100.0, 40.0);
    assert_eq!(clicks.get(), 2);
}

#[test]
fn a_button_answers_enter_and_space_after_tab() {
    let (headless, _page, clicks) = button_page();
    headless.type_text("\n");
    assert_eq!(clicks.get(), 0, "no focus yet");
    headless.tab();
    headless.type_text("\n");
    headless.type_text(" ");
    assert_eq!(clicks.get(), 2);
}

#[test]
fn a_click_leaves_no_focus_ring() {
    let (headless, _page, _clicks) = button_page();
    headless.hover(100.0, 40.0);
    headless.settle();
    let hovered = headless.render();
    headless.click(100.0, 40.0);
    headless.settle();
    assert!(headless.render() == hovered, "clicking changed the picture");
    headless.tab();
    headless.settle();
    assert!(headless.render() != hovered, "Tab shows the ring");
}

#[test]
fn a_tile_answers_mouse_and_keyboard_only_when_enabled() {
    let headless = Headless::install(340, 120).unwrap();
    let page = TilePage::new().unwrap();
    let clicks = Rc::new(Cell::new(0));
    let count = clicks.clone();
    page.on_clicked(move || count.set(count.get() + 1));
    page.show().unwrap();
    headless.settle();

    headless.click(100.0, 60.0);
    assert_eq!(clicks.get(), 1);
    headless.tab();
    headless.type_text("\n");
    headless.type_text(" ");
    assert_eq!(clicks.get(), 3);

    page.set_tile_enabled(false);
    headless.settle();
    headless.click(100.0, 60.0);
    headless.tab();
    headless.type_text("\n");
    assert_eq!(clicks.get(), 3, "a tile without results opens nothing");
}

#[test]
fn the_mode_switch_answers_mouse_and_arrows() {
    let headless = Headless::install(300, 60).unwrap();
    let page = SwitchPage::new().unwrap();
    page.show().unwrap();
    headless.settle();

    headless.click(220.0, 30.0);
    assert!(page.get_desk());
    headless.click(80.0, 30.0);
    assert!(!page.get_desk());

    let key = |key: slint::platform::Key| headless.type_text(&slint::SharedString::from(key));
    key(slint::platform::Key::RightArrow);
    assert!(!page.get_desk(), "no focus yet");
    headless.tab();
    key(slint::platform::Key::RightArrow);
    assert!(page.get_desk());
    key(slint::platform::Key::LeftArrow);
    assert!(!page.get_desk());
}
