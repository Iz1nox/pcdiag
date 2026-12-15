//! Identifiers of checks and fixes, e.g. `domain.secure_channel` or
//! `gpo.gpupdate_force`.
//!
//! Format: at least two dot-separated segments; each segment is non-empty
//! and contains only `a-z`, `0-9` and `_`, starting with a letter. The
//! format is validated both for ids written in code and for ids read back
//! from JSON reports.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Error returned for an id that does not match the required format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidId(pub String);

impl fmt::Display for InvalidId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid id {:?}: expected dot-separated segments like \"domain.secure_channel\"",
            self.0
        )
    }
}

impl std::error::Error for InvalidId {}

fn validate(id: &str) -> Result<(), InvalidId> {
    let mut segments = 0;
    for segment in id.split('.') {
        segments += 1;
        let mut chars = segment.chars();
        let starts_with_letter = chars.next().is_some_and(|c| c.is_ascii_lowercase());
        let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !starts_with_letter || !rest_ok {
            return Err(InvalidId(id.to_owned()));
        }
    }
    if segments < 2 {
        return Err(InvalidId(id.to_owned()));
    }
    Ok(())
}

macro_rules! define_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Creates an id written in code.
            ///
            /// # Panics
            /// Panics if `id` has an invalid format: that is a programming
            /// error, caught by the first test that touches the check.
            #[must_use]
            pub fn new(id: &str) -> Self {
                match Self::parse(id) {
                    Ok(value) => value,
                    Err(err) => panic!("{err}"),
                }
            }

            /// Parses an id coming from outside (JSON, command line).
            pub fn parse(id: &str) -> Result<Self, InvalidId> {
                validate(id)?;
                Ok(Self(id.to_owned()))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidId;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                validate(&value)?;
                Ok(Self(value))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_id!(
    /// Id of a check, e.g. `storage.free_space`.
    CheckId
);

define_id!(
    /// Id of a fix action, e.g. `gpo.gpupdate_force`. Fixes are described
    /// in the fix registry (PLAN.md section 6).
    FixId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ids_from_the_plan() {
        for id in [
            "sys.info",
            "storage.free_space",
            "domain.secure_channel",
            "gpo.cse_failures",
            "net.wifi",
            "a.b2.c_d",
        ] {
            assert_eq!(CheckId::parse(id).unwrap().as_str(), id);
        }
    }

    #[test]
    fn rejects_malformed_ids() {
        for id in [
            "",
            "sys",
            ".info",
            "sys.",
            "sys..info",
            "Sys.info",
            "sys.Info",
            "sys.1info",
            "sys.in-fo",
            "sys.in fo",
            "sys.inf\u{f3}",
        ] {
            assert!(CheckId::parse(id).is_err(), "accepted {id:?}");
        }
    }

    #[test]
    #[should_panic(expected = "invalid id")]
    fn new_panics_on_invalid_id() {
        let _ = FixId::new("not valid");
    }

    #[test]
    fn json_is_a_plain_string_and_is_validated_on_read() {
        let id = CheckId::new("domain.kerberos");
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"domain.kerberos\"");
        let back: CheckId = serde_json::from_str("\"domain.kerberos\"").unwrap();
        assert_eq!(back, id);
        assert!(serde_json::from_str::<CheckId>("\"DOMAIN\"").is_err());
    }
}
