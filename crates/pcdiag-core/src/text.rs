//! Text for humans, kept as a translation key plus named arguments.
//!
//! Checks never produce finished sentences. They return e.g.
//! `Text::new("gpo.drive_map.title").arg("drive", "H:")`, and the UI or the
//! report translates it into the user's language (PLAN.md section 2, rule 8).
//! Thanks to this the JSON report stays language-independent.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Translation key with named arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Text {
    /// Translation key, e.g. `storage.free_space.low`.
    pub key: String,
    /// Named arguments, e.g. `drive = "C:"`. Sorted by name, so the JSON
    /// output is deterministic.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

impl Text {
    #[must_use]
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            args: BTreeMap::new(),
        }
    }

    /// Adds a named argument. Setting the same name twice keeps the last
    /// value, so a translation never sees two values for one placeholder.
    #[must_use]
    pub fn arg(mut self, name: impl Into<String>, value: impl ToString) -> Self {
        self.args.insert(name.into(), value.to_string());
        self
    }

    /// Value of a named argument, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.args.get(name).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_key_and_arguments() {
        let text = Text::new("storage.free_space.low")
            .arg("drive", "C:")
            .arg("percent", 7);
        assert_eq!(text.key, "storage.free_space.low");
        assert_eq!(text.get("drive"), Some("C:"));
        assert_eq!(text.get("percent"), Some("7"));
        assert_eq!(text.get("missing"), None);
    }

    #[test]
    fn repeated_argument_replaces_the_value() {
        let text = Text::new("k.k").arg("n", 1).arg("n", 2);
        assert_eq!(text.args.len(), 1);
        assert_eq!(text.get("n"), Some("2"));
    }

    #[test]
    fn json_omits_empty_arguments_and_round_trips() {
        let plain = Text::new("sys.info.summary");
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"key":"sys.info.summary"}"#
        );

        let with_args = Text::new("gpo.drive_map.title")
            .arg("drive", "H:")
            .arg("count", 3);
        let json = serde_json::to_string(&with_args).unwrap();
        // Arguments are an object sorted by name, whatever the insertion order.
        assert_eq!(
            json,
            r#"{"key":"gpo.drive_map.title","args":{"count":"3","drive":"H:"}}"#
        );
        assert_eq!(serde_json::from_str::<Text>(&json).unwrap(), with_args);
    }
}
