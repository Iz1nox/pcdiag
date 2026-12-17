//! `security.firewall`: Windows Firewall on for every network profile
//! (PLAN.md section 4).
//!
//! `MSFT_NetFirewallProfile.Enabled` is 0 when a profile is off. A
//! firewall of another vendor, registered in Security Center, normally
//! turns Windows Firewall off: then that product protects the computer
//! and nothing is reported.
//!
//! Public and Private off → failure (the computer is exposed on any
//! network). Domain off matters only on a domain-joined computer.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, Finding, HOME_AND_DESK, Mode, Severity, Text,
};

use crate::common::{probe_failed, security_products};

const NAMESPACE: &str = r"root\StandardCimv2";
const QUERY: &str = "SELECT Name, Enabled FROM MSFT_NetFirewallProfile";

pub struct SecurityFirewall;

fn key(suffix: &str) -> Text {
    Text::new(format!("security.firewall.{suffix}"))
}

#[async_trait]
impl Check for SecurityFirewall {
    fn id(&self) -> CheckId {
        CheckId::new("security.firewall")
    }

    fn title(&self) -> Text {
        key("title")
    }

    fn category(&self) -> Category {
        Category::Security
    }

    fn modes(&self) -> &'static [Mode] {
        HOME_AND_DESK
    }

    async fn run(&self, ctx: &Ctx) -> CheckResult {
        let rows = match ctx.probes.wmi.query(NAMESPACE, QUERY).await {
            Ok(rows) => rows,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let mut off = Vec::new();
        let mut on = Vec::new();
        for row in &rows {
            let (Some(name), Some(enabled)) = (
                row.get("Name").and_then(|v| v.as_str()),
                row.get("Enabled").and_then(|v| v.as_u64()),
            ) else {
                continue;
            };
            if enabled == 0 {
                off.push(name.to_owned())
            } else {
                on.push(name.to_owned())
            }
        }
        let others: Vec<String> = security_products(ctx, "FirewallProduct")
            .await
            .into_iter()
            .filter(|p| p.enabled && !p.is_windows_defender())
            .map(|p| p.name)
            .collect();

        let mut findings = Vec::new();
        let relevant_off: Vec<&String> = off
            .iter()
            .filter(|p| !p.eq_ignore_ascii_case("Domain") || ctx.env.is_domain_joined())
            .collect();
        if !relevant_off.is_empty() && others.is_empty() {
            let exposed = relevant_off
                .iter()
                .any(|p| !p.eq_ignore_ascii_case("Domain"));
            let names = relevant_off
                .iter()
                .map(|p| profile_name(p))
                .collect::<Vec<_>>()
                .join(", ");
            findings.push(
                Finding::new(
                    if exposed {
                        Severity::Fail
                    } else {
                        Severity::Warning
                    },
                    key("off.title"),
                    key("off.what").arg("profiles", &names),
                )
                .cause(key("off.cause"))
                .step(key("step.security_app"))
                .step(key("step.ask_admin"))
                .tech(
                    key("tech.profiles"),
                    relevant_off
                        .iter()
                        .map(|p| p.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            );
        }

        let summary = if !others.is_empty() && !off.is_empty() {
            key("summary_other").arg("product", others.join(", "))
        } else if off.is_empty() {
            key("summary_on")
        } else {
            key("summary_off").arg("count", off.len())
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for p in &on {
            result = result.detail(key("detail.on").arg("profile", profile_name(p)), p.clone());
        }
        for p in &off {
            result = result.detail(key("detail.off").arg("profile", profile_name(p)), p.clone());
        }
        for product in others {
            result = result.detail(key("detail.product").arg("product", &product), product);
        }
        result
    }
}

/// Key of the profile's Polish name, as in Windows Security.
fn profile_name(profile: &str) -> String {
    format!("security.firewall.profile.{}", profile.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::{run_on, run_with};

    fn machine(domain: u8, private: u8, public: u8, other_firewall: bool) -> String {
        let products = if other_firewall {
            r#"[{"displayName": "Example Firewall", "productState": 266240}]"#
        } else {
            "[]"
        };
        format!(
            r#"{{"wmi": [
                {{"namespace": "root\\StandardCimv2", "query": "{QUERY}", "rows": [
                    {{"Name": "Domain", "Enabled": {domain}}},
                    {{"Name": "Private", "Enabled": {private}}},
                    {{"Name": "Public", "Enabled": {public}}}]}},
                {{"namespace": "root\\SecurityCenter2",
                  "query": "SELECT displayName, productState FROM FirewallProduct", "rows": {products}}}]}}"#
        )
    }

    #[tokio::test]
    async fn all_profiles_on() {
        let r = run_on(
            &SecurityFirewall,
            include_str!("../../../../fixtures/security/firewall_on.json"),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().key, "security.firewall.summary_on");
        assert_eq!(r.details().len(), 3);
    }

    #[tokio::test]
    async fn public_off_is_a_failure() {
        let r = run_on(&SecurityFirewall, &machine(1, 1, 0, false)).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(
            r.findings()[0].what.get("profiles"),
            Some("security.firewall.profile.public")
        );
    }

    #[tokio::test]
    async fn domain_profile_matters_only_in_a_domain() {
        let r = run_on(&SecurityFirewall, &machine(0, 1, 1, false)).await;
        assert_eq!(r.status(), Status::Ok);
        let env = Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        };
        let r = run_with(&SecurityFirewall, &machine(0, 1, 1, false), env).await;
        assert_eq!(r.status(), Status::Warning);
    }

    #[tokio::test]
    async fn another_vendor_firewall_takes_over() {
        let r = run_on(&SecurityFirewall, &machine(0, 0, 0, true)).await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().get("product"), Some("Example Firewall"));
    }
}
