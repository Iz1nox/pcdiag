//! `domain.network_profile`: is a connected network recognized as the
//! domain network (PLAN.md section 5.1). Windows (Network Location
//! Awareness) gives a connection the "domain" category when it reaches
//! a controller of its domain while connecting; otherwise the public or
//! private firewall profile applies, and rules and policies meant for
//! the domain network do not.
//!
//! Source: `MSFT_NetConnectionProfile` (what `Get-NetConnectionProfile`
//! shows), the same data as `INetworkListManager`, through the WMI probe.
//! One domain-authenticated connection is enough (with a VPN, the VPN
//! adapter is usually the domain one); none is a warning.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, Severity, Text,
};

use super::joined_domain;
use crate::common::probe_failed;

const NAMESPACE: &str = r"root\StandardCimv2";
const QUERY: &str = "SELECT Name, InterfaceAlias, NetworkCategory FROM MSFT_NetConnectionProfile";
/// `NetworkCategory`: 0 public, 1 private, 2 domain authenticated.
const DOMAIN_AUTHENTICATED: i64 = 2;

pub struct NetworkProfile;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.network_profile.{suffix}"))
}

fn category_key(category: i64) -> &'static str {
    match category {
        0 => "domain.network_profile.category.public",
        1 => "domain.network_profile.category.private",
        DOMAIN_AUTHENTICATED => "domain.network_profile.category.domain",
        _ => "domain.network_profile.category.unknown",
    }
}

#[async_trait]
impl Check for NetworkProfile {
    fn id(&self) -> CheckId {
        CheckId::new("domain.network_profile")
    }

    fn title(&self) -> Text {
        key("title")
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
        let domain = match joined_domain(ctx, self.id(), self.category()).await {
            Ok(domain) => domain,
            Err(result) => return *result,
        };
        let rows = match ctx.probes.wmi.query(NAMESPACE, QUERY).await {
            Ok(rows) => rows,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let profiles: Vec<(String, String, i64)> = rows
            .iter()
            .map(|row| {
                let text = |name: &str| {
                    row.get(name)
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned()
                };
                let category = row
                    .get("NetworkCategory")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(-1);
                (text("InterfaceAlias"), text("Name"), category)
            })
            .collect();
        if profiles.is_empty() {
            return CheckResult::skipped(self.id(), self.category(), key("skip_none"));
        }

        let domain_one = profiles.iter().find(|p| p.2 == DOMAIN_AUTHENTICATED);
        let (summary, findings) = match domain_one {
            Some((alias, name, _)) => (
                key("summary").arg("adapter", alias).arg("network", name),
                Vec::new(),
            ),
            None => (
                key("summary_none"),
                vec![
                    Finding::new(
                        Severity::Warning,
                        key("not_domain.title"),
                        key("not_domain.what").arg("domain", &domain),
                    )
                    .cause(key("not_domain.cause"))
                    .step(key("step.reconnect"))
                    .step(Text::new("domain.step.dns")),
                ],
            ),
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (alias, name, category) in &profiles {
            let state = category_key(*category);
            result = result.detail(
                key("detail.profile")
                    .arg("adapter", alias)
                    .arg("network", name)
                    .arg("category", state),
                state.rsplit('.').next().unwrap_or_default().to_owned(),
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::run_with;

    fn in_domain() -> Environment {
        Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        }
    }

    fn machine(profiles: &[(&str, &str, i64)]) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        let rows: Vec<serde_json::Value> = profiles
            .iter()
            .map(|(alias, name, category)| {
                serde_json::json!({"InterfaceAlias": alias, "Name": name, "NetworkCategory": category})
            })
            .collect();
        json["wmi"] = serde_json::json!([{"namespace": NAMESPACE, "query": QUERY, "rows": rows}]);
        json.to_string()
    }

    #[tokio::test]
    async fn domain_network_is_found_among_others() {
        let r = run_with(
            &NetworkProfile,
            &machine(&[("Wi-Fi", "Dom", 0), ("VPN firmy", "firma.local", 2)]),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok);
        assert_eq!(r.summary().get("adapter"), Some("VPN firmy"));
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(values, ["public", "domain"]);
    }

    #[tokio::test]
    async fn no_domain_network_is_a_warning() {
        let r = run_with(
            &NetworkProfile,
            &machine(&[("Ethernet", "Sieć 3", 1)]),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(
            r.findings()[0].title.key,
            "domain.network_profile.not_domain.title"
        );
    }

    #[tokio::test]
    async fn no_connection_is_skipped() {
        let r = run_with(&NetworkProfile, &machine(&[]), in_domain()).await;
        assert_eq!(r.status(), Status::Skipped);
    }
}
