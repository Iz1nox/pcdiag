//! Polish texts for [`Text`] keys (PLAN.md section 2, rule 8).
//!
//! The catalog is `locales/pl.txt`, embedded at build time: one
//! `key = template` per line. In a template:
//!
//! - `{name}` is the argument as given;
//! - `{name:bytes}` is a byte count in GB (1024³, like Explorer) or MB;
//! - `{name:duration}` is a number of seconds as "2 d 3 h 15 min";
//! - `{name:percent}` is a decimal with a comma ("4,6");
//! - `{name:key}` is the key of another text (or keys separated by
//!   commas), rendered in place;
//! - `{name:ms}` is milliseconds, 0 shown as "<1" (ICMP reports 0 for
//!   replies under a millisecond);
//! - `[...]` is shown only when every argument inside it is present.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::model::{CheckResult, Detail};
use crate::text::Text;

const POLISH: &str = include_str!("../locales/pl.txt");

/// Problems found while parsing a catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogError(pub String);

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CatalogError {}

/// Key → template.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    templates: HashMap<String, String>,
}

impl Catalog {
    /// Parses `key = template` lines; rejects duplicates, lines without
    /// `=`, unknown formats and unbalanced brackets.
    pub fn parse(source: &str) -> Result<Self, CatalogError> {
        let mut templates = HashMap::new();
        for (n, line) in source.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = |msg: &str| CatalogError(format!("line {}: {msg}: {line}", n + 1));
            let (key, template) = line
                .split_once(" = ")
                .ok_or_else(|| err("expected `key = text`"))?;
            let key = key.trim();
            if key.is_empty() || key.contains(char::is_whitespace) {
                return Err(err("bad key"));
            }
            check_template(template).map_err(|m| err(&m))?;
            if templates
                .insert(key.to_owned(), template.to_owned())
                .is_some()
            {
                return Err(err("duplicate key"));
            }
        }
        Ok(Self { templates })
    }

    /// The built-in Polish catalog.
    ///
    /// # Panics
    ///
    /// Never in a tested build: `locales/pl.txt` is parsed by a unit test.
    #[must_use]
    pub fn polish() -> &'static Self {
        static CATALOG: OnceLock<Catalog> = OnceLock::new();
        CATALOG.get_or_init(|| Self::parse(POLISH).expect("locales/pl.txt is valid"))
    }

    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        self.templates.contains_key(key)
    }

    #[must_use]
    pub fn template(&self, key: &str) -> Option<&str> {
        self.templates.get(key).map(String::as_str)
    }

    /// Text for people. An unknown key is shown as the key itself, so a
    /// gap in the catalog is visible but never hides a result.
    #[must_use]
    pub fn render(&self, text: &Text) -> String {
        match self.template(&text.key) {
            Some(t) => fill(self, t, text),
            None => text.key.clone(),
        }
    }

    /// "Label: value" for plain labels, the label alone when its template
    /// already shows the value through placeholders.
    #[must_use]
    pub fn detail_line(&self, detail: &Detail) -> String {
        let label = self.render(&detail.label);
        let shows_value = self
            .template(&detail.label.key)
            .is_some_and(|t| t.contains('{'));
        if shows_value || detail.value.is_empty() {
            label
        } else {
            format!("{label}: {}", detail.value)
        }
    }

    /// Arguments whose value is the key of another text (`{name:key}`).
    #[must_use]
    pub fn key_args(&self, key: &str) -> Vec<String> {
        let Some(template) = self.template(key) else {
            return Vec::new();
        };
        template
            .split('{')
            .skip(1)
            .filter_map(|rest| rest.split('}').next())
            .filter_map(|inner| inner.strip_suffix(":key"))
            .map(str::to_owned)
            .collect()
    }

    /// Arguments a template needs outside `[...]`, which the text must
    /// carry; used by tests of the checks.
    #[must_use]
    pub fn required_args(&self, key: &str) -> Vec<String> {
        let Some(template) = self.template(key) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut depth = 0;
        let mut rest = template;
        while let Some(i) = rest.find(['[', ']', '{']) {
            match rest.as_bytes()[i] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                _ => {
                    let end = rest[i..].find('}').map_or(rest.len(), |e| i + e);
                    if depth == 0 {
                        let name = rest[i + 1..end].split(':').next().unwrap_or_default();
                        out.push(name.to_owned());
                    }
                    rest = &rest[end..];
                    continue;
                }
            }
            rest = &rest[i + 1..];
        }
        out
    }
}

const FORMATS: [&str; 6] = ["bytes", "duration", "percent", "decimal", "ms", "key"];

fn check_template(template: &str) -> Result<(), String> {
    let mut depth = 0;
    let mut chars = template.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '[' if depth == 0 => depth = 1,
            '[' => return Err("nested [".into()),
            ']' if depth == 1 => depth = 0,
            ']' => return Err("unbalanced ]".into()),
            '{' => {
                let end = template[i..].find('}').ok_or("unclosed {")?;
                let inner = &template[i + 1..i + end];
                let (name, format) = inner.split_once(':').unwrap_or((inner, ""));
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Err(format!("bad placeholder {{{inner}}}"));
                }
                if !format.is_empty() && !FORMATS.contains(&format) {
                    return Err(format!("unknown format {format}"));
                }
                for _ in 0..end {
                    chars.next();
                }
            }
            '}' => return Err("unbalanced }".into()),
            _ => {}
        }
    }
    if depth == 0 {
        Ok(())
    } else {
        Err("unclosed [".into())
    }
}

/// Fills `template` (already validated) with the arguments of `text`.
fn fill(catalog: &Catalog, template: &str, text: &Text) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(start) = rest.find('[') {
        out.push_str(&fill_plain(catalog, &rest[..start], text).unwrap_or_else(|missing| missing));
        let end = rest[start..].find(']').map_or(rest.len(), |e| start + e);
        if let Ok(part) = fill_plain(catalog, &rest[start + 1..end], text) {
            out.push_str(&part);
        }
        rest = rest.get(end + 1..).unwrap_or_default();
    }
    out.push_str(&fill_plain(catalog, rest, text).unwrap_or_else(|missing| missing));
    out
}

/// `Err` carries the text with missing placeholders left as `{name}`.
fn fill_plain(catalog: &Catalog, part: &str, text: &Text) -> Result<String, String> {
    let mut out = String::with_capacity(part.len());
    let mut complete = true;
    let mut rest = part;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let end = rest[start..].find('}').map_or(rest.len(), |e| start + e);
        let inner = &rest[start + 1..end];
        let (name, format) = inner.split_once(':').unwrap_or((inner, ""));
        match text.get(name) {
            Some(value) => out.push_str(&format_value(catalog, value, format)),
            None => {
                complete = false;
                out.push('{');
                out.push_str(inner);
                out.push('}');
            }
        }
        rest = rest.get(end + 1..).unwrap_or_default();
    }
    out.push_str(rest);
    if complete { Ok(out) } else { Err(out) }
}

fn format_value(catalog: &Catalog, value: &str, format: &str) -> String {
    match format {
        // Keys of other texts, e.g. the Polish name of a firewall profile;
        // a comma-separated list is rendered as a list.
        "key" => value
            .split(',')
            .map(|k| catalog.render(&Text::new(k.trim())))
            .collect::<Vec<_>>()
            .join(", "),
        "bytes" => value.parse().map_or_else(|_| value.to_owned(), bytes),
        "duration" => value.parse().map_or_else(|_| value.to_owned(), duration),
        // Decimal comma: "4.6" → "4,6".
        "percent" | "decimal" => value.replace('.', ","),
        "ms" if value == "0" => "<1".to_owned(),
        _ => value.to_owned(),
    }
}

/// "20,7 GB", "512,0 MB", "800 B"; one decimal, rounded down, decimal comma.
#[must_use]
pub fn bytes(n: u64) -> String {
    const MB: u64 = 1024 * 1024;
    const GB: u64 = MB * 1024;
    let (unit, name) = match n {
        n if n >= GB => (GB, "GB"),
        n if n >= MB => (MB, "MB"),
        _ => return format!("{n} B"),
    };
    let tenths = u128::from(n) * 10 / u128::from(unit);
    format!("{},{} {name}", tenths / 10, tenths % 10)
}

/// "2 d 3 h 15 min", "45 min", "30 s"; the two largest units only.
#[must_use]
pub fn duration(seconds: u64) -> String {
    if seconds < 60 {
        return format!("{seconds} s");
    }
    let (d, h, m) = (seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60);
    let parts: Vec<String> = [(d, "d"), (h, "h"), (m, "min")]
        .into_iter()
        .skip_while(|(v, _)| *v == 0)
        .take(2)
        .filter(|(v, _)| *v > 0)
        .map(|(v, u)| format!("{v} {u}"))
        .collect();
    parts.join(" ")
}

/// Every text of a result, for rendering and for catalog tests.
#[must_use]
pub fn texts(result: &CheckResult) -> Vec<&Text> {
    let mut out = vec![result.summary()];
    out.extend(result.details().iter().map(|d| &d.label));
    for f in result.findings() {
        out.extend([&f.title, &f.what]);
        out.extend(f.meta.iter().chain(&f.cause).chain(&f.fix_note));
        out.extend(&f.steps);
        out.extend(f.tech.iter().map(|t| &t.label));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polish_catalog_parses() {
        let c = Catalog::polish();
        assert!(c.contains("error.timeout"));
        assert!(c.contains("net.basics.portal.title"));
    }

    /// Texts the runner and the gate write themselves, with the
    /// arguments they give.
    #[test]
    fn runner_texts_have_templates() {
        let c = Catalog::polish();
        let runner = [
            Text::new("error.timeout").arg("seconds", 10.0_f64),
            Text::new("error.cancelled"),
            Text::new("error.panic"),
            Text::new("skip.not_in_domain"),
            Text::new("skip.requires_admin"),
        ];
        for text in runner {
            assert!(c.contains(&text.key), "{}", text.key);
            for arg in c.required_args(&text.key) {
                assert!(text.get(&arg).is_some(), "{} needs {arg}", text.key);
            }
        }
        assert_eq!(
            c.render(&Text::new("error.timeout").arg("seconds", 10.0_f64)),
            "Test nie zakończył się w ciągu 10 s i został przerwany"
        );
    }

    #[test]
    fn placeholders_and_formats() {
        let c = Catalog::parse(
            "a = Dysk {drive}: {free:bytes} ({p:percent}%)\n\
             b = {s:duration}[, {x} wątków] koniec\n\
             c = Ping {ms:ms} ms",
        )
        .unwrap();
        let t = Text::new("a")
            .arg("drive", "C:")
            .arg("free", 22_226_741_248_u64)
            .arg("p", "4.6");
        assert_eq!(c.render(&t), "Dysk C:: 20,7 GB (4,6%)");
        assert_eq!(
            c.render(&Text::new("b").arg("s", 181_815)),
            "2 d 2 h koniec"
        );
        assert_eq!(
            c.render(&Text::new("b").arg("s", 90).arg("x", 12)),
            "1 min, 12 wątków koniec"
        );
        assert_eq!(c.render(&Text::new("c").arg("ms", 0)), "Ping <1 ms");
        let k = Catalog::parse("w = Sieci: {p:key}\nn.a = prywatna\nn.b = publiczna").unwrap();
        assert_eq!(
            k.render(&Text::new("w").arg("p", "n.a, n.b")),
            "Sieci: prywatna, publiczna"
        );
        assert_eq!(k.key_args("w"), ["p"]);
        assert_eq!(c.render(&Text::new("c").arg("ms", 3)), "Ping 3 ms");
        let d = Catalog::parse("t = Różnica {s:decimal} s").unwrap();
        assert_eq!(
            d.render(&Text::new("t").arg("s", "-38.1")),
            "Różnica -38,1 s"
        );
        // Missing argument outside brackets stays visible.
        assert_eq!(
            c.render(&Text::new("a")),
            "Dysk {drive}: {free:bytes} ({p:percent}%)"
        );
        assert_eq!(c.render(&Text::new("nope")), "nope");
        assert_eq!(c.required_args("b"), ["s"]);
        assert_eq!(c.required_args("a"), ["drive", "free", "p"]);
    }

    #[test]
    fn bad_catalogs() {
        for bad in [
            "no equals sign",
            "a = {x",
            "a = x}",
            "a = [x",
            "a = [[x]]",
            "a = {x:weird}",
            "a = {}",
            "a = x\na = y",
            "bad key = x",
        ] {
            assert!(Catalog::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn byte_and_duration_formats() {
        assert_eq!(bytes(800), "800 B");
        assert_eq!(bytes(512 * 1024 * 1024), "512,0 MB");
        assert_eq!(bytes(17_179_869_184), "16,0 GB");
        // Rounded down: 15.99 GB is not shown as 16.0.
        assert_eq!(bytes(17_179_869_184 - 1), "15,9 GB");
        assert_eq!(duration(0), "0 s");
        assert_eq!(duration(59), "59 s");
        assert_eq!(duration(3600), "1 h");
        assert_eq!(duration(3660), "1 h 1 min");
        assert_eq!(duration(86_400 + 60), "1 d");
        assert_eq!(duration(2 * 86_400 + 7200 + 1800), "2 d 2 h");
    }
}
