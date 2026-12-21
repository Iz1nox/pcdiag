//! Registry of all checks: which ones exist, which ones run in a mode,
//! and which ones must be skipped before they start.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use crate::check::{Check, Environment};
use crate::id::CheckId;
use crate::model::{CheckResult, Mode};
use crate::text::Text;

/// Two checks registered with the same id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateCheck(pub String);

impl fmt::Display for DuplicateCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "check {} is registered twice", self.0)
    }
}

impl std::error::Error for DuplicateCheck {}

/// Entries of `--only` that match no check, e.g. a typo like `gpp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownSelector(pub Vec<String>);

impl fmt::Display for UnknownSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no check matches: {}", self.0.join(", "))
    }
}

impl std::error::Error for UnknownSelector {}

/// All known checks, in registration order. Checks are shared (`Arc`)
/// because the runner moves them into tokio tasks.
#[derive(Default)]
pub struct Registry {
    checks: Vec<Arc<dyn Check>>,
}

impl Registry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, check: impl Check + 'static) -> Result<(), DuplicateCheck> {
        let id = check.id();
        if self.checks.iter().any(|c| c.id() == id) {
            return Err(DuplicateCheck(id.to_string()));
        }
        self.checks.push(Arc::new(check));
        Ok(())
    }

    #[must_use]
    pub fn all(&self) -> &[Arc<dyn Check>] {
        &self.checks
    }

    /// Title of a check for people; the id itself for one that is not
    /// registered (a report of another version).
    #[must_use]
    pub fn title(&self, id: &CheckId) -> Text {
        self.checks
            .iter()
            .find(|c| c.id() == *id)
            .map_or_else(|| Text::new(id.as_str()), |c| c.title())
    }

    /// Checks that run in `mode`, in registration order. Their count is
    /// the number shown in the progress ring.
    pub fn for_mode(&self, mode: Mode) -> impl Iterator<Item = &Arc<dyn Check>> {
        self.checks
            .iter()
            .filter(move |c| c.modes().contains(&mode))
    }

    /// Checks for `mode`, narrowed by `--only` when given.
    ///
    /// Each selector is either a full id (`gpo.errors`) or the first id
    /// segment (`gpo` = every `gpo.*` check). A selector that matches no
    /// check at all (in any mode) is an error, so typos are not silently
    /// ignored. A valid selector that matches nothing in this mode simply
    /// selects nothing.
    pub fn select(
        &self,
        mode: Mode,
        only: Option<&[String]>,
    ) -> Result<Vec<Arc<dyn Check>>, UnknownSelector> {
        let Some(selectors) = only else {
            return Ok(self.for_mode(mode).cloned().collect());
        };

        let unknown: Vec<String> = selectors
            .iter()
            .filter(|s| !self.checks.iter().any(|c| matches(c.as_ref(), s)))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            return Err(UnknownSelector(unknown));
        }

        Ok(self
            .for_mode(mode)
            .filter(|c| selectors.iter().any(|s| matches(c.as_ref(), s)))
            .cloned()
            .collect())
    }

    /// Distinct first id segments (`sys`, `storage`, `gpo`...), for help
    /// texts and error messages.
    #[must_use]
    pub fn groups(&self) -> BTreeSet<String> {
        self.checks
            .iter()
            .map(|c| first_segment(c.id().as_str()).to_owned())
            .collect()
    }
}

fn first_segment(id: &str) -> &str {
    id.split('.').next().unwrap_or(id)
}

fn matches(check: &dyn Check, selector: &str) -> bool {
    let id = check.id();
    id.as_str() == selector || first_segment(id.as_str()) == selector
}

/// Decides, before a check starts, whether it must be skipped.
///
/// Domain is tested first: on a machine outside a domain the missing
/// domain is the real reason, admin rights would not help.
#[must_use]
pub fn gate(check: &dyn Check, env: &Environment) -> Option<CheckResult> {
    let reason = if check.requires_domain() && !env.is_domain_joined() {
        "skip.not_in_domain"
    } else if check.requires_admin() && !env.is_admin {
        "skip.requires_admin"
    } else {
        return None;
    };
    Some(CheckResult::skipped(
        check.id(),
        check.category(),
        Text::new(reason),
    ))
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use super::*;
    use crate::check::{Ctx, DESK_ONLY, HOME_AND_DESK};
    use crate::model::{Category, Status};

    struct Dummy {
        id: &'static str,
        modes: &'static [Mode],
        admin: bool,
        domain: bool,
    }

    fn home(id: &'static str) -> Dummy {
        Dummy {
            id,
            modes: HOME_AND_DESK,
            admin: false,
            domain: false,
        }
    }

    fn desk(id: &'static str) -> Dummy {
        Dummy {
            id,
            modes: DESK_ONLY,
            admin: false,
            domain: true,
        }
    }

    #[async_trait]
    impl Check for Dummy {
        fn id(&self) -> CheckId {
            CheckId::new(self.id)
        }
        fn title(&self) -> Text {
            Text::new("dummy.title")
        }
        fn category(&self) -> Category {
            Category::System
        }
        fn modes(&self) -> &'static [Mode] {
            self.modes
        }
        fn requires_admin(&self) -> bool {
            self.admin
        }
        fn requires_domain(&self) -> bool {
            self.domain
        }
        async fn run(&self, _ctx: &Ctx) -> CheckResult {
            CheckResult::evaluated(self.id(), self.category(), Text::new("dummy.ok"), vec![])
        }
    }

    fn sample() -> Registry {
        let mut r = Registry::new();
        for c in [
            home("sys.info"),
            home("storage.free_space"),
            home("net.basics"),
            desk("domain.membership"),
            desk("gpo.errors"),
            desk("gpo.applied"),
        ] {
            r.register(c).unwrap();
        }
        r
    }

    fn ids<C: AsRef<dyn Check>>(checks: &[C]) -> Vec<String> {
        checks.iter().map(|c| c.as_ref().id().to_string()).collect()
    }

    #[test]
    fn duplicate_id_is_rejected() {
        let mut r = sample();
        let err = r.register(home("sys.info")).unwrap_err();
        assert_eq!(err, DuplicateCheck("sys.info".into()));
        assert_eq!(r.all().len(), 6);
    }

    #[test]
    fn service_desk_runs_home_and_domain_checks() {
        let r = sample();
        assert_eq!(r.for_mode(Mode::Home).count(), 3);
        assert_eq!(r.for_mode(Mode::ServiceDesk).count(), 6);
        let home: Vec<_> = r.for_mode(Mode::Home).collect();
        assert_eq!(ids(&home), ["sys.info", "storage.free_space", "net.basics"]);
    }

    #[test]
    fn only_accepts_groups_and_full_ids_in_registration_order() {
        let r = sample();
        let only = vec!["gpo".to_string(), "sys.info".to_string()];
        let picked = r.select(Mode::ServiceDesk, Some(&only)).unwrap();
        assert_eq!(ids(&picked), ["sys.info", "gpo.errors", "gpo.applied"]);
    }

    #[test]
    fn only_with_unknown_entry_is_an_error() {
        let r = sample();
        let only = vec!["gpo".to_string(), "gpp".to_string(), "sys.nope".to_string()];
        let Err(err) = r.select(Mode::ServiceDesk, Some(&only)) else {
            panic!("unknown selectors were accepted");
        };
        assert_eq!(err.0, ["gpp", "sys.nope"]);
    }

    #[test]
    fn only_with_domain_group_in_home_mode_selects_nothing() {
        let r = sample();
        let only = vec!["gpo".to_string()];
        assert!(r.select(Mode::Home, Some(&only)).unwrap().is_empty());
    }

    #[test]
    fn groups_are_distinct_first_segments() {
        let groups: Vec<_> = sample().groups().into_iter().collect();
        assert_eq!(groups, ["domain", "gpo", "net", "storage", "sys"]);
    }

    #[test]
    fn gate_skips_domain_checks_outside_a_domain() {
        let check = Dummy {
            id: "gpo.applied",
            modes: DESK_ONLY,
            admin: true,
            domain: true,
        };
        let env = Environment::default();
        let skipped = gate(&check, &env).unwrap();
        assert_eq!(skipped.status(), Status::Skipped);
        // Missing domain wins over missing admin rights.
        assert_eq!(skipped.summary().key, "skip.not_in_domain");

        let in_domain = Environment {
            domain: Some("firma.local".into()),
            ..env
        };
        assert_eq!(
            gate(&check, &in_domain).unwrap().summary().key,
            "skip.requires_admin"
        );

        let as_admin = Environment {
            is_admin: true,
            ..in_domain
        };
        assert!(gate(&check, &as_admin).is_none());
    }

    #[test]
    fn gate_lets_plain_checks_through_without_admin_or_domain() {
        let check = Dummy {
            id: "sys.info",
            modes: HOME_AND_DESK,
            admin: false,
            domain: false,
        };
        assert!(gate(&check, &Environment::default()).is_none());
    }
}
