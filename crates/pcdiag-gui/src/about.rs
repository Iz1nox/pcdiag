//! The screen "O programie": version and licences.

use std::rc::Rc;

use slint::{ComponentHandle, ModelRc, VecModel};

use crate::{About, AppWindow, Library, data};

/// Both files come from `cargo xtask licenses`.
const PACKAGES: &str = include_str!("../licenses/packages.tsv");
const TEXTS: &str = include_str!("../licenses/texts.txt");

pub fn connect(app: &AppWindow) {
    let about = app.global::<About>();
    about.set_version(pcdiag_core::VERSION.into());
    about.set_libraries(ModelRc::from(Rc::new(VecModel::from(libraries()))));
    let weak = app.as_weak();
    about.on_open_licenses(move || {
        let done = show_texts().is_ok();
        if let Some(app) = weak.upgrade() {
            app.global::<About>().set_open_failed(!done);
        }
    });
}

fn libraries() -> Vec<Library> {
    PACKAGES
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            Some(Library {
                name: fields.next()?.into(),
                version: fields.next()?.into(),
                license: fields.next()?.into(),
            })
        })
        .collect()
}

/// In the user's own text editor. A temporary file: the folder of the
/// program may be read-only.
fn show_texts() -> std::io::Result<()> {
    let file = std::env::temp_dir().join("pcdiag-licencje.txt");
    data::write_whole(&file, TEXTS.replace('\n', "\r\n").as_bytes())?;
    data::open_file(&file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_has_every_field() {
        let libraries = libraries();
        assert!(libraries.len() > 100);
        assert_eq!(libraries.len(), PACKAGES.lines().count());
        assert!(libraries.iter().all(|l| !l.license.is_empty()));
        assert!(TEXTS.contains("Royalty-free"));
        assert!(TEXTS.contains("Lucide"));
    }
}
