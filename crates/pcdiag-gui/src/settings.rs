//! What the user chose on the screen "Ustawienia", kept in
//! `settings.toml` (PLAN.md sections 3.5 and 7).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use pcdiag_core::Mode;
use serde::{Deserialize, Serialize};
use slint::ComponentHandle;

use crate::data::{self, DataDir};
use crate::text::text;
use crate::{AppWindow, Prefs, Settings as SettingsPanel};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Motion {
    /// As "Animation effects" in Windows.
    #[default]
    System,
    On,
    Off,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultMode {
    /// Service desk on a domain computer.
    #[default]
    Auto,
    Home,
    Desk,
}

/// A missing entry has its default value and an unknown one is ignored,
/// so the file survives a change of the program's version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Index in `Theme.accents`.
    pub accent: u8,
    pub animations: Motion,
    pub default_mode: DefaultMode,
    /// Seconds for one check.
    pub timeout: u64,
    pub offline: bool,
    /// Reports and summaries to send have no names in them.
    pub redact: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            accent: 0,
            animations: Motion::default(),
            default_mode: DefaultMode::default(),
            // As in the CLI.
            timeout: 10,
            offline: false,
            redact: false,
        }
    }
}

const ACCENTS: u8 = 4;
/// The choices of the screen, in seconds.
const TIMEOUTS: [u64; 4] = [5, 10, 20, 30];
const MOTIONS: [Motion; 3] = [Motion::System, Motion::On, Motion::Off];
const MODES: [DefaultMode; 3] = [DefaultMode::Auto, DefaultMode::Home, DefaultMode::Desk];

impl Settings {
    /// A file that cannot be read or makes no sense gives the defaults.
    pub fn parse(file: &str) -> Self {
        let mut settings: Self = toml::from_str(file).unwrap_or_default();
        if settings.accent >= ACCENTS {
            settings.accent = 0;
        }
        // Written by hand, perhaps: any number of seconds that works.
        settings.timeout = settings.timeout.clamp(1, 120);
        settings
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout)
    }

    /// The mode chosen for good, if there is one.
    pub fn mode(&self) -> Option<Mode> {
        match self.default_mode {
            DefaultMode::Auto => None,
            DefaultMode::Home => Some(Mode::Home),
            DefaultMode::Desk => Some(Mode::ServiceDesk),
        }
    }
}

/// The settings in use, shared by the screens.
pub struct Store {
    dir: Option<DataDir>,
    current: RefCell<Settings>,
}

impl Store {
    pub fn load(dir: Option<DataDir>) -> Rc<Self> {
        let settings = dir
            .as_ref()
            .and_then(|dir| std::fs::read_to_string(dir.settings()).ok())
            .map(|file| Settings::parse(&file))
            .unwrap_or_default();
        Rc::new(Self {
            dir,
            current: RefCell::new(settings),
        })
    }

    pub fn get(&self) -> Settings {
        *self.current.borrow()
    }

    pub fn dir(&self) -> Option<&DataDir> {
        self.dir.as_ref()
    }

    /// Applies a change and writes the file; `false` when it could not be
    /// written. The change holds until the program ends in any case.
    fn change(&self, change: impl FnOnce(&mut Settings)) -> bool {
        let settings = {
            let mut current = self.current.borrow_mut();
            change(&mut current);
            *current
        };
        let Some(dir) = &self.dir else { return false };
        toml::to_string(&settings)
            .is_ok_and(|file| data::write_whole(&dir.settings(), file.as_bytes()).is_ok())
    }
}

/// Fills the screen and answers its controls.
pub fn connect(app: &AppWindow, store: &Rc<Store>) {
    apply(app, &store.get());
    let panel = app.global::<SettingsPanel>();
    panel.set_folder(
        store
            .dir()
            .map(|dir| dir.path().display().to_string())
            .unwrap_or_default()
            .into(),
    );
    let changed = |change: fn(&mut Settings, usize)| {
        let (weak, store) = (app.as_weak(), store.clone());
        move |index: i32| {
            let Some(app) = weak.upgrade() else { return };
            let index = usize::try_from(index).unwrap_or(0);
            let saved = store.change(|settings| change(settings, index));
            apply(&app, &store.get());
            app.global::<SettingsPanel>().set_error(if saved {
                slint::SharedString::default()
            } else {
                text("gui.settings.not_saved").into()
            });
        }
    };
    panel.on_choose_accent(changed(|settings, index| {
        settings.accent = u8::try_from(index).unwrap_or(0);
    }));
    panel.on_choose_animations(changed(|settings, index| {
        settings.animations = MOTIONS[index];
    }));
    panel.on_choose_mode(changed(|settings, index| {
        settings.default_mode = MODES[index];
    }));
    panel.on_choose_timeout(changed(|settings, index| {
        settings.timeout = TIMEOUTS[index];
    }));
    panel.on_choose_offline(changed(|settings, index| settings.offline = index != 0));
    panel.on_choose_redact(changed(|settings, index| settings.redact = index != 0));

    let (weak, opened) = (app.as_weak(), store.clone());
    panel.on_open_folder(move || {
        let done = opened
            .dir()
            .is_some_and(|dir| data::open_folder(dir).is_ok());
        if let Some(app) = weak.upgrade() {
            app.global::<SettingsPanel>().set_error(if done {
                slint::SharedString::default()
            } else {
                text("gui.settings.no_folder").into()
            });
        }
    });
}

/// Whether names have to be replaced in what leaves the program.
pub fn redact(app: &AppWindow) -> bool {
    app.global::<SettingsPanel>().get_redact()
}

/// Shows the settings and makes the window follow them.
pub fn apply(app: &AppWindow, settings: &Settings) {
    let index = |found: Option<usize>| found.and_then(|n| i32::try_from(n).ok()).unwrap_or(-1);
    let panel = app.global::<SettingsPanel>();
    panel.set_accent(settings.accent.into());
    panel.set_animations(index(
        MOTIONS.iter().position(|m| *m == settings.animations),
    ));
    panel.set_mode(index(
        MODES.iter().position(|m| *m == settings.default_mode),
    ));
    // -1, nothing marked, for a number written into the file by hand.
    panel.set_timeout(index(TIMEOUTS.iter().position(|t| *t == settings.timeout)));
    panel.set_offline(settings.offline);
    panel.set_redact(settings.redact);

    let prefs = app.global::<Prefs>();
    prefs.set_accent(settings.accent.into());
    prefs.set_reduce_motion(match settings.animations {
        Motion::System => !crate::window::windows_animations(),
        Motion::On => false,
        Motion::Off => true,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Screen;
    use crate::data::TestDir;
    use crate::headless::Headless;

    #[test]
    fn a_damaged_or_foreign_file_does_not_stop_the_program() {
        for file in ["", "to nie jest TOML", "timeout = \"dużo\"", "accent = 300"] {
            assert_eq!(Settings::parse(file), Settings::default(), "{file}");
        }
        let settings =
            Settings::parse("accent = 9\ntimeout = 0\noffline = true\nfrom_the_future = 1");
        assert_eq!(settings.accent, 0);
        assert_eq!(settings.timeout, 1);
        assert!(settings.offline);
    }

    #[test]
    fn a_choice_changes_the_window_and_is_remembered() {
        let dir = TestDir::new("settings");
        let data = DataDir::at(&dir.0.join("pcdiag"));
        let _headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        let store = Store::load(Some(data.clone()));
        connect(&app, &store);
        app.set_screen(Screen::Settings);

        let panel = app.global::<SettingsPanel>();
        panel.invoke_choose_accent(1);
        panel.invoke_choose_animations(2);
        panel.invoke_choose_mode(2);
        panel.invoke_choose_timeout(3);
        panel.invoke_choose_offline(1);
        panel.invoke_choose_redact(1);
        assert_eq!(panel.get_error(), "");
        assert_eq!(app.global::<Prefs>().get_accent(), 1);
        assert!(app.global::<Prefs>().get_reduce_motion());
        assert_eq!(panel.get_timeout(), 3);

        let expected = Settings {
            accent: 1,
            animations: Motion::Off,
            default_mode: DefaultMode::Desk,
            timeout: 30,
            offline: true,
            redact: true,
        };
        assert_eq!(Store::load(Some(data)).get(), expected);
    }

    #[test]
    fn without_a_folder_the_screen_says_that_nothing_is_saved() {
        let _headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        let store = Store::load(None);
        connect(&app, &store);
        let panel = app.global::<SettingsPanel>();
        panel.invoke_choose_offline(1);
        assert!(store.get().offline);
        assert_ne!(panel.get_error(), "");
    }
}
