//! The `Check` trait and the context a check runs in (PLAN.md section 3.1).

use async_trait::async_trait;

use crate::id::CheckId;
use crate::model::{Category, CheckResult, Mode};
use crate::probe::Probes;
use crate::text::Text;

/// Modes for a check from section 4: home checks run in both modes,
/// because service desk runs section 4 and section 5 together.
pub const HOME_AND_DESK: &[Mode] = &[Mode::Home, Mode::ServiceDesk];

/// Modes for a check from section 5 (domain, GPO, profiles...).
pub const DESK_ONLY: &[Mode] = &[Mode::ServiceDesk];

/// Facts about the machine and the run, known before any check starts.
/// Used to skip checks that cannot run and passed to every check.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Environment {
    /// The process runs elevated (as administrator).
    pub is_admin: bool,
    /// DNS name of the AD domain, if the computer is joined to one.
    pub domain: Option<String>,
    /// Offline mode: no traffic beyond the local network and the domain.
    pub offline: bool,
}

impl Environment {
    #[must_use]
    pub fn is_domain_joined(&self) -> bool {
        self.domain.is_some()
    }
}

/// Everything a check gets when it runs.
///
/// Access to the system goes only through the probe traits in `probes`,
/// so checks can be tested with mocks fed by fixtures.
#[derive(Clone)]
pub struct Ctx {
    pub env: Environment,
    pub probes: Probes,
}

/// One diagnostic check. One implementation per file (PLAN.md section 2,
/// rule 6). A check only reads the system; it never changes anything.
#[async_trait]
pub trait Check: Send + Sync {
    fn id(&self) -> CheckId;

    /// Human title, e.g. "Kanał zabezpieczeń z domeną".
    fn title(&self) -> Text;

    /// Area of the check. Needed also for results the check itself never
    /// produces (skipped, timed out).
    fn category(&self) -> Category;

    /// Use [`HOME_AND_DESK`] or [`DESK_ONLY`].
    fn modes(&self) -> &'static [Mode];

    fn requires_admin(&self) -> bool {
        false
    }

    fn requires_domain(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult;
}
