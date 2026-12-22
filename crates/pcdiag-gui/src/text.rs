//! Texts of the window from Rust: catalog lookups and Polish plurals.

use pcdiag_core::Text;
use pcdiag_core::locale::Catalog;

pub fn text(key: &str) -> String {
    Catalog::polish().render(&Text::new(key))
}

/// Puts `content` on the clipboard and says how it went, for the button.
/// Not for tests: the clipboard belongs to the user.
pub fn copy(content: &str) -> String {
    // Windows programs expect these line ends.
    let content = content.replace("\r\n", "\n").replace('\n', "\r\n");
    let copied = arboard::Clipboard::new().and_then(|mut c| c.set_text(content));
    text(if copied.is_ok() {
        "gui.details.copied"
    } else {
        "gui.details.copy_failed"
    })
}

pub fn with_count(key: &str, count: usize) -> String {
    Catalog::polish().render(&Text::new(key).arg("count", count))
}

pub fn counted(count: usize, forms: [&'static str; 3]) -> String {
    with_count(plural(count, forms), count)
}

/// Keys of the three Polish forms: 1 test, 2-4 testy (also 22, 33...),
/// 5 testów (also 12-14).
pub const TESTS: [&str; 3] = ["gui.tests.one", "gui.tests.few", "gui.tests.many"];
pub const PROBLEMS: [&str; 3] = [
    "gui.count.problems.one",
    "gui.count.problems.few",
    "gui.count.problems.many",
];
pub const WARNINGS: [&str; 3] = [
    "gui.count.warnings.one",
    "gui.count.warnings.few",
    "gui.count.warnings.many",
];
pub const OK_LONG: [&str; 3] = ["gui.count.ok.one", "gui.count.ok.few", "gui.count.ok.many"];
pub const SKIPPED: [&str; 3] = [
    "gui.count.skipped.one",
    "gui.count.skipped.few",
    "gui.count.skipped.many",
];
pub const ERRORS: [&str; 3] = [
    "gui.count.errors.one",
    "gui.count.errors.few",
    "gui.count.errors.many",
];
pub const FOUND_PROBLEMS: [&str; 3] = [
    "gui.done.problems.one",
    "gui.done.problems.few",
    "gui.done.problems.many",
];
pub const FOUND_WARNINGS: [&str; 3] = [
    "gui.done.warnings.one",
    "gui.done.warnings.few",
    "gui.done.warnings.many",
];

pub fn plural(count: usize, [one, few, many]: [&'static str; 3]) -> &'static str {
    match (count, count % 10, count % 100) {
        (1, ..) => one,
        (_, 2..=4, 12..=14) => many,
        (_, 2..=4, _) => few,
        _ => many,
    }
}
/// "9 OK" of the results header.
pub const OK: [&str; 3] = ["gui.count.ok_short"; 3];
pub const NEED_ADMIN: [&str; 3] = [
    "gui.results.need_admin.one",
    "gui.results.need_admin.few",
    "gui.results.need_admin.many",
];

/// Lets a long word break over lines: paths, package names and ids have
/// no spaces and would run out of their frame. The marks have no width
/// and are for the window only, never for text that is copied.
pub fn breakable(text: &str) -> String {
    const LONG: usize = 24;
    const MARK: char = '\u{200b}';
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(' ') {
        if word.chars().count() <= LONG {
            out.push_str(word);
            continue;
        }
        let mut since_mark = 0;
        for c in word.chars() {
            out.push(c);
            since_mark += 1;
            if matches!(c, '\\' | '/' | '~' | '_' | '-' | '.' | ',' | '=') || since_mark == LONG {
                out.push(MARK);
                since_mark = 0;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert_eq!(text(plural(count, TESTS)), form, "{count}");
        }
    }

    #[test]
    fn only_long_words_get_break_marks() {
        let short = "Usługa Windows Update: zatrzymana, C:\\Windows";
        assert_eq!(breakable(short), short);
        let path = r"\\firma.local\SYSVOL\firma.local";
        let broken = breakable(path);
        assert_ne!(broken, path);
        assert_eq!(broken.replace('\u{200b}', ""), path);
        assert!(breakable(&"a".repeat(60)).contains('\u{200b}'));
    }
}
