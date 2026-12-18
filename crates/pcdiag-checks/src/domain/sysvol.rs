//! `domain.sysvol`: can the user read `\\<domain>\SYSVOL` and
//! `\\<domain>\NETLOGON` (PLAN.md section 5.1). Group policy files live
//! in SYSVOL and logon scripts in NETLOGON; both are served by every
//! domain controller through the domain name (DFS).
//!
//! Each share that cannot be listed is a failure: not found (no
//! controller answers SMB, the name does not resolve, the share is
//! missing), access denied, or no answer in time. Both are asked at once.

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};

use super::joined_domain;

pub struct Sysvol;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.sysvol.{suffix}"))
}

#[async_trait]
impl Check for Sysvol {
    fn id(&self) -> CheckId {
        CheckId::new("domain.sysvol")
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
        let sysvol = format!(r"\\{domain}\SYSVOL");
        let netlogon = format!(r"\\{domain}\NETLOGON");
        let fs = &ctx.probes.fs;
        let (sysvol_list, netlogon_list) =
            tokio::join!(fs.list_dir(&sysvol), fs.list_dir(&netlogon));

        let mut findings = Vec::new();
        let mut result_details = Vec::new();
        for (path, listed) in [(&sysvol, sysvol_list), (&netlogon, netlogon_list)] {
            let problem: Option<(&str, Option<String>)> = match &listed {
                Ok(Some(entries)) => {
                    result_details.push((path.clone(), Some(entries.len())));
                    None
                }
                Ok(None) => Some(("missing", None)),
                Err(ProbeError::AccessDenied) => Some(("denied", None)),
                Err(ProbeError::Timeout) => Some(("timeout", None)),
                Err(err) => Some(("error", Some(err.to_string()))),
            };
            let Some((kind, error)) = problem else {
                continue;
            };
            result_details.push((path.clone(), None));
            let mut finding = Finding::new(
                Severity::Fail,
                key(&format!("{kind}.title")).arg("path", path),
                key(&format!("{kind}.what")).arg("path", path),
            )
            .cause(key(&format!("{kind}.cause")));
            finding = match kind {
                "denied" => finding.step(key("step.admin")),
                _ => finding
                    .step(Text::new("domain.step.network"))
                    .step(Text::new("domain.step.vpn"))
                    .step(key("step.admin")),
            };
            if let Some(error) = error {
                finding = finding.tech(Text::new("tech.error"), error);
            }
            findings.push(finding);
        }

        let summary = if findings.is_empty() {
            key("summary").arg("domain", &domain)
        } else {
            key("summary_failed").arg("count", findings.len())
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (path, count) in result_details {
            result = match count {
                Some(n) => result.detail(
                    key("detail.ok").arg("path", &path).arg("count", n),
                    path.clone(),
                ),
                None => result.detail(key("detail.failed").arg("path", &path), path.clone()),
            };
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

    /// The lab fixture with these answers for the two shares.
    fn machine(sysvol: &str, netlogon: &str) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        json["fs"] = serde_json::json!({"dirs": {
            r"\\firma.local\SYSVOL": serde_json::from_str::<serde_json::Value>(sysvol).unwrap(),
            r"\\firma.local\NETLOGON": serde_json::from_str::<serde_json::Value>(netlogon).unwrap()
        }});
        json.to_string()
    }

    const ONE_DIR: &str = r#"[{"name": "firma.local", "is_dir": true, "size": 0, "modified": 0}]"#;

    #[tokio::test]
    async fn both_shares_readable() {
        let r = run_with(
            &Sysvol,
            include_str!("../../../../fixtures/domain/dc_ok.json"),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(values, [r"\\firma.local\SYSVOL", r"\\firma.local\NETLOGON"]);
    }

    #[tokio::test]
    async fn each_unreadable_share_fails_with_its_reason() {
        let r = run_with(
            &Sysvol,
            &machine("null", r#"{"error": {"kind": "access_denied"}}"#),
            in_domain(),
        )
        .await;
        assert_eq!(r.status(), Status::Fail);
        let titles: Vec<&str> = r.findings().iter().map(|f| f.title.key.as_str()).collect();
        assert_eq!(
            titles,
            ["domain.sysvol.missing.title", "domain.sysvol.denied.title"]
        );
        assert_eq!(r.summary().get("count"), Some("2"));
    }

    #[tokio::test]
    async fn timeout_is_named() {
        let r = run_with(
            &Sysvol,
            &machine(ONE_DIR, r#"{"error": {"kind": "timeout"}}"#),
            in_domain(),
        )
        .await;
        assert_eq!(r.findings().len(), 1);
        assert_eq!(r.findings()[0].title.key, "domain.sysvol.timeout.title");
    }
}
