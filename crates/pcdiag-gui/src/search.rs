//! The search field of the title bar (PLAN.md section 7): checks by
//! title and id, the problems found by the last scan, and the fixes.

use std::cell::RefCell;
use std::rc::Rc;

use pcdiag_core::fix::{FIXES, Fix};
use pcdiag_core::locale::Catalog;
use pcdiag_core::{CheckId, Registry, Text};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::results::{ResultsScreen, check_status, severity_status};
use crate::scan::Scan;
use crate::text::text;
use crate::{AppWindow, FixCard, Screen, Search, SearchHit, UiStatus};

/// More would not fit in the smallest window.
const SHOWN: usize = 8;

#[derive(Debug, Clone)]
struct Entry {
    title: String,
    meta: String,
    status: UiStatus,
    /// Found too, besides the title.
    words: String,
    target: Target,
}

#[derive(Debug, Clone)]
enum Target {
    /// The last scan has a result of this check; with the number of the
    /// finding, for a problem.
    Result(CheckId, Option<usize>),
    /// Not scanned yet.
    Check(CheckId),
    Fix(&'static Fix),
}

struct State {
    registry: Rc<Registry>,
    results: Rc<ResultsScreen>,
    hits: RefCell<Vec<Entry>>,
}

pub fn connect(app: &AppWindow, registry: Rc<Registry>, results: Rc<ResultsScreen>) {
    let state = Rc::new(State {
        registry,
        results,
        hits: RefCell::default(),
    });
    let search = app.global::<Search>();
    let (weak, this) = (app.as_weak(), state.clone());
    search.on_changed(move |query| {
        let Some(app) = weak.upgrade() else { return };
        let mut hits = this
            .results
            .with_latest(|scan| find(&query, &entries(&this.registry, scan)));
        hits.truncate(SHOWN);
        let search = app.global::<Search>();
        search.set_empty_text(if hits.is_empty() {
            Catalog::polish()
                .render(&Text::new("gui.search.nothing").arg("query", query.trim()))
                .into()
        } else {
            SharedString::default()
        });
        let shown: Vec<SearchHit> = hits
            .iter()
            .map(|hit| SearchHit {
                title: hit.title.as_str().into(),
                meta: hit.meta.as_str().into(),
                status: hit.status,
            })
            .collect();
        search.set_hits(ModelRc::new(VecModel::from(shown)));
        search.set_cursor(0);
        search.set_described(false);
        *this.hits.borrow_mut() = hits;
    });
    let weak = app.as_weak();
    search.on_accept(move |index| {
        let Some(app) = weak.upgrade() else {
            return false;
        };
        let hits = state.hits.borrow();
        let Some(hit) = usize::try_from(index).ok().and_then(|n| hits.get(n)) else {
            return false;
        };
        match &hit.target {
            Target::Result(check, finding) => {
                app.set_screen(Screen::Results);
                state.results.open_entry(check, *finding);
                true
            }
            Target::Check(check) => {
                let search = app.global::<Search>();
                search.set_title(hit.title.as_str().into());
                search.set_id(check.as_str().into());
                search.set_about(text(&format!("{check}.about")).into());
                search.set_described(true);
                false
            }
            Target::Fix(fix) => {
                app.set_screen(Screen::Fixes);
                // The card asks first. It stays closed for a fix that is
                // not for this computer; the screen says why.
                app.global::<FixCard>().invoke_open(fix.id.into());
                true
            }
        }
    });
}

/// Everything there is to find: first the problems, then every check and
/// every fix.
fn entries(registry: &Registry, scan: Option<&Scan>) -> Vec<Entry> {
    let catalog = Catalog::polish();
    let results = || scan.into_iter().flat_map(|scan| scan.results(None));
    let mut all = Vec::new();
    for result in results() {
        for (n, finding) in result.findings().iter().enumerate() {
            all.push(Entry {
                title: catalog.render(&finding.title),
                meta: catalog.render(&registry.title(result.id())),
                status: severity_status(finding.severity),
                words: result.id().to_string(),
                target: Target::Result(result.id().clone(), Some(n)),
            });
        }
    }
    for check in registry.all() {
        let id = check.id();
        let result = results().find(|r| *r.id() == id);
        all.push(Entry {
            title: catalog.render(&check.title()),
            meta: result.map_or_else(
                || text("gui.search.not_scanned"),
                |r| {
                    let first = r.findings().first();
                    catalog.render(first.map_or(r.summary(), |f| &f.title))
                },
            ),
            status: result.map_or(UiStatus::Idle, |r| check_status(r.status())),
            words: id.to_string(),
            target: if result.is_some() {
                Target::Result(id, None)
            } else {
                Target::Check(id)
            },
        });
    }
    for fix in &FIXES {
        all.push(Entry {
            title: catalog.render(&fix.title()),
            meta: text("gui.search.fix"),
            status: UiStatus::Idle,
            words: plain(&format!("{} {}", fix.id, fix.command_line())),
            target: Target::Fix(fix),
        });
    }
    all
}

/// The entries with every word of the query in the title, the id or the
/// command. A
/// title that starts with the query comes first, then words that do.
fn find(query: &str, all: &[Entry]) -> Vec<Entry> {
    let query = plain(query);
    let words: Vec<&str> = query.split_whitespace().collect();
    if words.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<(u8, &Entry)> = all
        .iter()
        .filter_map(|entry| {
            let title = plain(&entry.title);
            let text = format!("{title} {}", entry.words);
            if !words.iter().all(|word| text.contains(word)) {
                return None;
            }
            let starts = |word: &&str| {
                text.split(|c: char| !c.is_alphanumeric())
                    .any(|part| part.starts_with(word))
            };
            let rank = if title.starts_with(words[0]) {
                0
            } else if words.iter().all(starts) {
                1
            } else {
                2
            };
            Some((rank, entry))
        })
        .collect();
    // Stable: problems stay before checks of the same rank.
    hits.sort_by_key(|(rank, _)| *rank);
    hits.into_iter().map(|(_, entry)| entry.clone()).collect()
}

/// Lower case and without Polish marks: "laczno" finds "Łączność".
fn plain(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'ą' => 'a',
            'ć' => 'c',
            'ę' => 'e',
            'ł' => 'l',
            'ń' => 'n',
            'ó' => 'o',
            'ś' => 's',
            'ź' | 'ż' => 'z',
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use slint::Model;
    use slint::platform::Key;

    use super::*;
    use crate::headless::Headless;
    use crate::{Results, demo};

    fn titles(query: &str, scan: Option<&Scan>) -> Vec<String> {
        let registry = crate::registry().unwrap();
        find(query, &entries(&registry, scan))
            .into_iter()
            .map(|entry| entry.title)
            .collect()
    }

    #[test]
    fn words_marks_and_ids() {
        assert_eq!(titles("  ", None), Vec::<String>::new());
        assert_eq!(
            titles("DYSK", None)[..],
            [
                "Wolne miejsce na dyskach",
                "Stan dysków",
                "Otwórz Oczyszczanie dysku"
            ]
        );
        assert_eq!(
            titles("polaczenie siec", None),
            titles("Połączenie sieć", None)
        );
        assert_eq!(
            titles("polaczenie siec", None),
            ["Połączenie z siecią i internetem"]
        );
        assert_eq!(
            titles("gpo.slow_link", None),
            ["Wolne łącze przy zasadach grupy"]
        );
        // The title that starts so comes before those that contain it.
        assert_eq!(titles("wolne", None)[0], "Wolne miejsce na dyskach");
        assert!(titles("xyz", None).is_empty());
    }

    #[test]
    fn fixes_by_title_id_and_command() {
        assert_eq!(titles("SFC", None), ["Sprawdź pliki systemowe (sfc)"]);
        assert_eq!(titles("flushdns", None), ["Wyczyść pamięć DNS"]);
        assert!(titles("spooler", None).contains(&"Uruchom ponownie bufor wydruku".to_owned()));
    }

    #[test]
    fn every_check_has_a_description() {
        for check in crate::registry().unwrap().all() {
            let key = format!("{}.about", check.id());
            assert_ne!(text(&key), key);
        }
    }

    fn window() -> (Headless, AppWindow, Rc<crate::start::StartScreen>) {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        crate::window::connect(&app);
        let start = crate::start::connect(
            &app,
            crate::registry().unwrap(),
            crate::scan::run,
            crate::settings::Store::load(None),
        );
        app.show().unwrap();
        headless.settle();
        (headless, app, start)
    }

    fn type_all(headless: &Headless, text: &str) {
        for c in text.chars() {
            headless.type_text(&c.to_string());
        }
    }

    fn key(headless: &Headless, key: Key) {
        headless.type_text(&slint::SharedString::from(key));
    }

    #[test]
    fn before_a_scan_the_check_is_described() {
        let (headless, app, _start) = window();
        headless.ctrl("k");
        type_all(&headless, "bateria");
        let search = app.global::<Search>();
        assert!(search.get_open());
        assert_eq!(search.get_hits().row_count(), 1);
        key(&headless, Key::Return);
        assert!(search.get_described());
        assert_eq!(search.get_id(), "power.battery");
        assert_eq!(app.get_screen(), Screen::Start);
        // Escape goes back one step at a time.
        key(&headless, Key::Escape);
        assert!(!search.get_described());
        assert!(search.get_open());
        key(&headless, Key::Escape);
        assert!(!search.get_open());
        // And the shortcut still works, also after a change of the screen
        // with the mouse.
        headless.click(128.0, 259.0);
        assert_eq!(app.get_screen(), Screen::Settings);
        headless.settle();
        headless.click(1100.0, 157.0);
        headless.click(128.0, 305.0);
        headless.settle();
        headless.ctrl("k");
        type_all(&headless, "x");
        assert!(search.get_open());
    }

    #[test]
    fn a_fix_opens_its_card_and_waits_for_consent() {
        use crate::FixPhase;
        let (headless, app, _start) = window();
        let _fixes = crate::fixes::connect(&app, None, crate::fixes::pretend);
        crate::window::show_computer(&app, &demo::computer());
        headless.ctrl("k");
        type_all(&headless, "sfc");
        key(&headless, Key::Return);
        headless.settle();
        let card = app.global::<FixCard>();
        assert!(!app.global::<Search>().get_open());
        assert_eq!(app.get_screen(), Screen::Fixes);
        assert_eq!(card.get_phase(), FixPhase::Confirm);
        assert_eq!(card.get_info().command, "sfc /scannow");
        // The card has the keyboard, not the window under it.
        key(&headless, Key::Escape);
        headless.settle();
        assert_eq!(card.get_phase(), FixPhase::Closed);
        headless.ctrl("k");
        type_all(&headless, "x");
        assert_eq!(app.global::<Search>().get_query(), "x");
    }

    #[test]
    fn after_a_scan_the_result_opens() {
        let (headless, app, start) = window();
        crate::window::show_computer(&app, &demo::computer());
        demo::play(&start, usize::MAX);
        headless.ctrl("k");
        type_all(&headless, "domen");
        let search = app.global::<Search>();
        let first = search.get_hits().row_data(0).unwrap();
        assert!(search.get_hits().row_count() > 3);
        let rows: Vec<SearchHit> = search.get_hits().iter().collect();
        key(&headless, Key::DownArrow);
        assert_eq!(search.get_cursor(), 1);
        key(&headless, Key::UpArrow);
        key(&headless, Key::Return);
        assert!(!search.get_open());
        assert_eq!(app.get_screen(), Screen::Results);
        // The check itself, further down, says what is wrong with it.
        assert!(
            rows.iter()
                .any(|r| r.title == first.meta && r.meta == first.title)
        );
        let results = app.global::<Results>();
        assert_eq!(results.get_details().title, first.title);

        // A check that is fine sits in a closed group, which opens.
        headless.ctrl("k");
        type_all(&headless, "sys.info");
        key(&headless, Key::Return);
        assert_eq!(results.get_details().title, "Informacje o systemie");
        let cursor = usize::try_from(results.get_cursor()).unwrap();
        let row = results.get_rows().row_data(cursor).unwrap();
        assert_eq!(row.title, "Informacje o systemie");
    }
}
