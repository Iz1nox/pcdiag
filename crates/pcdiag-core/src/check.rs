//! The `Check` trait and the context a check runs in (PLAN.md section 3.1).

use std::sync::Arc;

use async_trait::async_trait;

use crate::id::CheckId;
use crate::model::{Category, CheckResult, Mode};
use crate::probe::{OfflineGuard, Probes, SystemProbe};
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

    /// Reads the environment through the system probe. A probe that cannot
    /// answer counts as "no": checks needing admin rights or a domain are
    /// then skipped with a reason, which is safer than guessing yes.
    pub async fn detect(system: &dyn SystemProbe, offline: bool) -> Self {
        Self {
            is_admin: system.is_elevated().await.unwrap_or(false),
            domain: system.domain_dns_name().await.unwrap_or(None),
            offline,
        }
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

impl Ctx {
    /// Builds the context; in offline mode the network probe is wrapped in
    /// [`OfflineGuard`], so no check can reach beyond the local network
    /// and the domain, whatever it does.
    #[must_use]
    pub fn new(env: Environment, probes: Probes) -> Self {
        let probes = if env.offline {
            Probes {
                net: Arc::new(OfflineGuard::new(probes.net, env.domain.as_deref())),
                ..probes
            }
        } else {
            probes
        };
        Self { env, probes }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockMachine;
    use crate::probe::DnsRecordType;
    use crate::probe::ProbeError;

    #[tokio::test]
    async fn environment_is_read_from_the_system_probe() {
        let mock = MockMachine::from_json(
            r#"{"system": {"elevated": true, "domain_dns_name": "firma.local"}}"#,
        )
        .unwrap();
        let env = Environment::detect(mock.probes().system.as_ref(), true).await;
        assert_eq!(
            env,
            Environment {
                is_admin: true,
                domain: Some("firma.local".into()),
                offline: true,
            }
        );

        let workgroup =
            MockMachine::from_json(r#"{"system": {"elevated": false, "domain_dns_name": null}}"#)
                .unwrap();
        let env = Environment::detect(workgroup.probes().system.as_ref(), false).await;
        assert_eq!(env, Environment::default());
    }

    #[tokio::test]
    async fn failing_probe_means_no_admin_and_no_domain() {
        // Empty mock: every system call fails.
        let env = Environment::detect(MockMachine::empty().probes().system.as_ref(), false).await;
        assert_eq!(env, Environment::default());
    }

    #[tokio::test]
    async fn offline_context_guards_the_network() {
        let mock = MockMachine::empty();
        let env = Environment {
            offline: true,
            ..Environment::default()
        };
        let ctx = Ctx::new(env, mock.probes());
        let r = ctx
            .probes
            .net
            .dns_query("dns.msftncsi.com", DnsRecordType::A, None)
            .await;
        assert_eq!(r, Err(ProbeError::BlockedOffline));
        assert!(mock.calls().is_empty());

        // Online: the request reaches the probe (here: a mock without
        // fixture, which answers with its own error).
        let ctx = Ctx::new(Environment::default(), mock.probes());
        let r = ctx
            .probes
            .net
            .dns_query("dns.msftncsi.com", DnsRecordType::A, None)
            .await;
        assert!(matches!(r, Err(ProbeError::Other(_))), "{r:?}");
        assert_eq!(mock.calls().len(), 1);
    }
}
