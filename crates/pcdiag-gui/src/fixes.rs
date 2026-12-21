//! The screen "Naprawy". Until the fixes run from the program (M6) it
//! describes them and copies their commands.

use std::rc::Rc;

use pcdiag_core::fix::FIXES;
use pcdiag_core::locale::Catalog;
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::{AppWindow, FixEntry, Fixes};

pub fn connect(app: &AppWindow) {
    let catalog = Catalog::polish();
    let entries: Vec<FixEntry> = FIXES
        .iter()
        .map(|fix| FixEntry {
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
}
