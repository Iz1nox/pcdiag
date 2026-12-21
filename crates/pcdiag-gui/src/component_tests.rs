//! Mouse and keyboard on the components, through real window events.

use std::cell::Cell;
use std::rc::Rc;

use slint::ComponentHandle;

use crate::headless::Headless;

slint::slint! {
    #[edition = "1.19"]

    import { Button } from "../ui/components/button.slint";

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
