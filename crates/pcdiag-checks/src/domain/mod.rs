//! Checks of the service desk mode (PLAN.md section 5): domain, GPO and
//! other domain tickets.

use pcdiag_core::probe::JoinStatus;
use pcdiag_core::{Category, CheckId, CheckResult, Ctx, Text};

use crate::common::probe_failed;

pub mod dc_discovery;
pub mod membership;
pub mod secure_channel;

/// DNS name of the domain this computer is joined to (the NetBIOS name if
/// Windows knows no DNS name), or the result the check returns instead.
pub(crate) async fn joined_domain(
    ctx: &Ctx,
    id: CheckId,
    category: Category,
) -> Result<String, Box<CheckResult>> {
    let system = &ctx.probes.system;
    let netbios = match system.join_status().await {
        Ok(JoinStatus::Domain(name)) => name,
        // The environment said "domain", the join status says no: e.g.
        // the computer left the domain during the run.
        Ok(_) => {
            return Err(Box::new(CheckResult::skipped(
                id,
                category,
                Text::new("skip.not_in_domain"),
            )));
        }
        Err(err) => return Err(Box::new(probe_failed(id, category, &err))),
    };
    match system.domain_dns_name().await {
        Ok(Some(dns)) => Ok(dns),
        Ok(None) => Ok(netbios),
        Err(err) => Err(Box::new(probe_failed(id, category, &err))),
    }
}
