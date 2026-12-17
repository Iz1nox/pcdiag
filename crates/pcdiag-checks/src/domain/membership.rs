//! `domain.membership`: domain name (DNS and NetBIOS) and the OU of the
//! computer object (PLAN.md section 5.1).
//!
//! The names are local facts; the OU needs a domain controller. When no
//! controller answers, the check still reports the names and adds a
//! warning, because "cannot reach the domain" is itself a finding.

use async_trait::async_trait;
use pcdiag_core::probe::JoinStatus;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};

use crate::common::probe_failed;

pub struct DomainMembership;

/// Splits a distinguished name after its first RDN, keeping escaped
/// commas (`CN=Smith\, John,OU=...`): the container of the object.
fn parent_dn(dn: &str) -> Option<&str> {
    let bytes = dn.as_bytes();
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\\' if !escaped => escaped = true,
            b',' if !escaped => return Some(&dn[i + 1..]),
            _ => escaped = false,
        }
    }
    None
}

/// `OU=Ksiegowosc,OU=Komputery,DC=firma,DC=local` →
/// `firma.local/Komputery/Ksiegowosc`, the form of "Active Directory
/// Users and Computers".
fn canonical_path(container: &str) -> String {
    let mut domain = Vec::new();
    let mut path = Vec::new();
    for rdn in container.split(',') {
        let Some((kind, value)) = rdn.trim().split_once('=') else {
            continue;
        };
        if kind.eq_ignore_ascii_case("DC") {
            domain.push(value);
        } else {
            path.push(value);
        }
    }
    path.reverse();
    let mut out = domain.join(".");
    for part in path {
        out.push('/');
        out.push_str(part);
    }
    out
}

#[async_trait]
impl Check for DomainMembership {
    fn id(&self) -> CheckId {
        CheckId::new("domain.membership")
    }

    fn title(&self) -> Text {
        Text::new("domain.membership.title")
    }

    fn category(&self) -> Category {
        Category::Domain
    }

    fn modes(&self) -> &'static [Mode] {
        DESK_ONLY
    }

    fn requires_domain(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let system = &ctx.probes.system;
        let netbios = match system.join_status().await {
            Ok(JoinStatus::Domain(name)) => name,
            Ok(_) => {
                // The environment said "domain", the join status says no:
                // e.g. the computer left the domain during the run.
                return CheckResult::skipped(
                    self.id(),
                    self.category(),
                    Text::new("skip.not_in_domain"),
                );
            }
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let dns = match system.domain_dns_name().await {
            Ok(Some(dns)) => dns,
            Ok(None) => netbios.clone(),
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let computer = system.computer_name().await.ok();

        let mut findings = Vec::new();
        let container = match system.computer_object_dn().await {
            Ok(Some(dn)) => parent_dn(&dn).map(str::to_owned),
            Ok(None) => None,
            Err(err) => {
                findings.push(no_controller(&dns, &err));
                None
            }
        };

        let summary = match &container {
            Some(c) => Text::new("domain.membership.summary")
                .arg("domain", &dns)
                .arg("ou", canonical_path(c)),
            None => Text::new("domain.membership.summary_no_ou").arg("domain", &dns),
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings)
            .detail(Text::new("detail.domain_dns"), dns.clone())
            .detail(Text::new("detail.domain_netbios"), netbios);
        if let Some(name) = computer {
            result = result.detail(Text::new("detail.computer_name"), name);
        }
        if let Some(c) = container {
            result = result.detail(Text::new("detail.ou").arg("path", canonical_path(&c)), c);
        }
        result
    }
}

fn no_controller(domain: &str, err: &ProbeError) -> Finding {
    let key = |suffix: &str| Text::new(format!("domain.membership.{suffix}"));
    Finding::new(
        Severity::Warning,
        key("no_dc.title"),
        key("no_dc.what").arg("domain", domain),
    )
    .cause(key("no_dc.cause"))
    .step(key("step.network"))
    .step(key("step.vpn"))
    .step(key("step.dns"))
    .tech(Text::new("tech.error"), err.to_string())
}

#[cfg(test)]
mod tests {
    use pcdiag_core::{Environment, Status, gate};

    use super::*;
    use crate::common::testing::run_with;

    fn in_domain() -> Environment {
        Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        }
    }

    #[test]
    fn distinguished_names() {
        let dn = "CN=PC-KSIEGOWOSC-07,OU=Ksiegowosc,OU=Komputery,DC=firma,DC=local";
        let parent = parent_dn(dn).unwrap();
        assert_eq!(parent, "OU=Ksiegowosc,OU=Komputery,DC=firma,DC=local");
        assert_eq!(canonical_path(parent), "firma.local/Komputery/Ksiegowosc");
        assert_eq!(
            parent_dn(r"CN=Nowak\, Anna,OU=Biuro,DC=firma,DC=local"),
            Some("OU=Biuro,DC=firma,DC=local")
        );
        assert_eq!(
            canonical_path("CN=Computers,DC=firma,DC=local"),
            "firma.local/Computers"
        );
        assert_eq!(parent_dn("CN=alone"), None);
    }

    #[tokio::test]
    async fn member_with_reachable_controller() {
        let r = run_with(
            &DomainMembership,
            include_str!("../../../../fixtures/domain/membership_ok.json"),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "domain.membership.summary");
        assert_eq!(
            r.summary().get("ou"),
            Some("firma.local/Komputery/Ksiegowosc")
        );
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(
            values,
            [
                "firma.local",
                "FIRMA",
                "PC-KSIEGOWOSC-07",
                "OU=Ksiegowosc,OU=Komputery,DC=firma,DC=local"
            ]
        );
    }

    #[tokio::test]
    async fn unreachable_controller_is_a_warning_with_names() {
        let r = run_with(
            &DomainMembership,
            include_str!("../../../../fixtures/domain/membership_no_dc.json"),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.summary().key, "domain.membership.summary_no_ou");
        let f = &r.findings()[0];
        assert_eq!(f.title.key, "domain.membership.no_dc.title");
        assert_eq!(
            f.tech[0].value,
            "unavailable: domain controller not reachable"
        );
        // Names are still reported.
        assert_eq!(r.details().len(), 3);
    }

    #[test]
    fn skipped_outside_a_domain_and_in_home_mode() {
        let skipped = gate(&DomainMembership, &Environment::default()).unwrap();
        assert_eq!(skipped.status(), Status::Skipped);
        assert_eq!(DomainMembership.modes(), DESK_ONLY);
    }
}
