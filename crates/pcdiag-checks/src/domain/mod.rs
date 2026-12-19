//! Checks of the service desk mode (PLAN.md section 5): domain, GPO and
//! other domain tickets.

use std::net::IpAddr;

use pcdiag_core::probe::{DcInfo, DnsRecordType, JoinStatus};
use pcdiag_core::{Category, CheckId, CheckResult, Ctx, ProbeError, Text};

use crate::common::probe_failed;

pub mod dc_discovery;
pub mod dns_srv;
pub mod kerberos;
pub mod ldap_bind;
pub mod membership;
pub mod network_profile;
pub mod ports;
pub mod secure_channel;
pub mod sysvol;
pub mod time_skew;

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

/// The domain and the controller the locator gives this computer. Without
/// a controller the check is skipped: `domain.dc_discovery` reports that
/// once, instead of every check that needs a controller. A locator that
/// gives no answer in time counts as no controller: once Netlogon has
/// forgotten a controller that went down, even the cached lookup takes
/// longer than the probe waits (lab).
pub(crate) async fn domain_controller(
    ctx: &Ctx,
    id: CheckId,
    category: Category,
) -> Result<(String, DcInfo), Box<CheckResult>> {
    let domain = joined_domain(ctx, id.clone(), category).await?;
    match ctx.probes.domain.find_dc(&domain, false).await {
        Ok(Some(dc)) => Ok((domain, dc)),
        Ok(None) | Err(ProbeError::Timeout) => Err(Box::new(CheckResult::skipped(
            id,
            category,
            Text::new("skip.no_dc"),
        ))),
        Err(err) => Err(Box::new(probe_failed(id, category, &err))),
    }
}

/// Addresses to reach a controller at. DNS first: offline mode lets
/// through the addresses of names in the domain, whatever range they are
/// from; then the address the locator returned.
pub(crate) async fn dc_addresses(ctx: &Ctx, dc: &DcInfo) -> Result<Vec<IpAddr>, ProbeError> {
    match ctx
        .probes
        .net
        .dns_query(&dc.name, DnsRecordType::A, None)
        .await
    {
        Ok(answers) => {
            let found: Vec<IpAddr> = answers.iter().filter_map(|a| a.parse().ok()).collect();
            if !found.is_empty() {
                return Ok(found);
            }
        }
        Err(ProbeError::BlockedOffline) => return Err(ProbeError::BlockedOffline),
        Err(_) => {}
    }
    Ok(dc.address.into_iter().collect())
}
