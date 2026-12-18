//! `domain.kerberos`: the Kerberos tickets of the logged-on user (PLAN.md
//! section 5.1), as `klist` lists them.
//!
//! - a local account has no domain tickets: skipped;
//! - no ticket-granting ticket (TGT): warning. The user logged on without
//!   a controller (cached credentials, VPN connected later) or Kerberos
//!   failed and Windows fell back to NTLM, so shares and group policy
//!   for the user may fail;
//! - an expired TGT: warning (Windows renews it before it ends);
//! - tickets encrypted with RC4: warning. Microsoft is removing RC4 from
//!   Kerberos; such tickets stop working when it is turned off.

use async_trait::async_trait;
use pcdiag_core::probe::KerberosTicket;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, Severity, Text,
};

use super::joined_domain;
use crate::common::{Clock, probe_failed};

/// Kerberos encryption type number of RC4-HMAC.
const RC4_HMAC: i32 = 23;
/// Service tickets listed in the details.
const MAX_LISTED: usize = 10;

pub struct Kerberos;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.kerberos.{suffix}"))
}

fn encryption_name(kind: i32) -> String {
    match kind {
        18 => "AES256".to_owned(),
        17 => "AES128".to_owned(),
        RC4_HMAC => "RC4".to_owned(),
        other => other.to_string(),
    }
}

#[async_trait]
impl Check for Kerberos {
    fn id(&self) -> CheckId {
        CheckId::new("domain.kerberos")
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
        let probe = &ctx.probes.domain;
        let user = match probe.logon_user().await {
            Ok(user) => user,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let computer = ctx.probes.system.computer_name().await.unwrap_or_default();
        let user_domain = user.split('\\').next().unwrap_or_default();
        if !computer.is_empty() && user_domain.eq_ignore_ascii_case(&computer) {
            return CheckResult::skipped(
                self.id(),
                self.category(),
                key("skip_local").arg("user", &user),
            );
        }
        let tickets = match probe.kerberos_tickets().await {
            Ok(tickets) => tickets,
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let clock = Clock::read(ctx).await;
        let (tgts, services): (Vec<&KerberosTicket>, Vec<&KerberosTicket>) =
            tickets.iter().partition(|t| t.is_tgt());
        // The TGT that lasts longest: a cache may hold one per realm.
        let tgt = tgts.iter().max_by_key(|t| t.end).copied();

        let mut findings = Vec::new();
        let renew_steps = |finding: Finding| {
            finding
                .step(key("step.relock"))
                .step(Text::new("domain.step.vpn"))
        };
        match tgt {
            None => findings.push(renew_steps(
                Finding::new(
                    Severity::Warning,
                    key("no_tgt.title"),
                    key("no_tgt.what").arg("user", &user).arg("domain", &domain),
                )
                .cause(key("no_tgt.cause")),
            )),
            Some(t) if clock.is_some_and(|c| t.end <= c.now) => {
                let mut what = key("expired.what").arg("user", &user);
                if let Some(c) = clock {
                    what = what.arg("end", c.local_text(t.end));
                }
                findings.push(renew_steps(
                    Finding::new(Severity::Warning, key("expired.title"), what)
                        .cause(key("expired.cause")),
                ));
            }
            Some(_) => {}
        }
        let rc4: Vec<&str> = tickets
            .iter()
            .filter(|t| t.encryption == RC4_HMAC)
            .map(|t| t.server.as_str())
            .collect();
        if !rc4.is_empty() {
            findings.push(
                Finding::new(
                    Severity::Warning,
                    key("rc4.title"),
                    key("rc4.what").arg("services", rc4.join(", ")),
                )
                .cause(key("rc4.cause"))
                .step(key("step.rc4_admin")),
            );
        }

        let summary = match (tgt, clock) {
            (Some(t), Some(c)) => key("summary")
                .arg("end", c.local_text(t.end))
                .arg("count", services.len()),
            (Some(_), None) => key("summary_no_clock").arg("count", services.len()),
            (None, _) => key("summary_no_tgt").arg("user", &user),
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings)
            .detail(key("detail.user").arg("user", &user), user.clone());
        if let (Some(t), Some(c)) = (tgt, clock) {
            let mut line = key("detail.tgt")
                .arg("realm", &t.realm)
                .arg("start", c.local_text(t.start))
                .arg("end", c.local_text(t.end))
                .arg("encryption", encryption_name(t.encryption));
            if t.renew_until > 0 {
                line = line.arg("renew", c.local_text(t.renew_until));
            }
            result = result.detail(line, t.server.clone());
        }
        for t in services.iter().take(MAX_LISTED) {
            result = result.detail(
                key("detail.service")
                    .arg("server", &t.server)
                    .arg("encryption", encryption_name(t.encryption)),
                t.server.clone(),
            );
        }
        if services.len() > MAX_LISTED {
            result = result.detail(
                key("detail.more").arg("count", services.len() - MAX_LISTED),
                (services.len() - MAX_LISTED).to_string(),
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

    /// 2026-12-18 08:00 UTC, the "now" of the lab fixture.
    const NOW: i64 = 1_797_580_800;

    fn in_domain() -> Environment {
        Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        }
    }

    fn machine(change: impl FnOnce(&mut serde_json::Value)) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        change(&mut json["domain"]);
        json.to_string()
    }

    async fn run(fixture: &str) -> CheckResult {
        run_with(&Kerberos, fixture, in_domain()).await
    }

    fn titles(r: &CheckResult) -> Vec<&str> {
        r.findings().iter().map(|f| f.title.key.as_str()).collect()
    }

    #[tokio::test]
    async fn valid_tgt_and_service_tickets() {
        let r = run(include_str!("../../../../fixtures/domain/dc_ok.json")).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        // Local time (UTC+1) of the TGT end.
        assert_eq!(r.summary().get("end"), Some("2026-12-18 18:30"));
        assert_eq!(r.summary().get("count"), Some("2"));
        let values: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(
            values,
            [
                r"FIRMA\a.nowak",
                "krbtgt/FIRMA.LOCAL",
                "cifs/fs01.firma.local",
                "ldap/dc01.firma.local/firma.local"
            ]
        );
        assert_eq!(r.details()[1].label.get("encryption"), Some("AES256"));
    }

    #[tokio::test]
    async fn local_account_is_skipped() {
        let fixture = machine(|d| d["user"] = r"PC-KSIEGOWOSC-07\admin".into());
        let r = run(&fixture).await;
        assert_eq!(r.status(), Status::Skipped);
        assert_eq!(r.summary().key, "domain.kerberos.skip_local");
    }

    #[tokio::test]
    async fn missing_tgt_is_a_warning() {
        let fixture = machine(|d| {
            d["tickets"]
                .as_array_mut()
                .unwrap()
                .retain(|t| !t["server"].as_str().unwrap().starts_with("krbtgt"));
        });
        let r = run(&fixture).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(titles(&r), ["domain.kerberos.no_tgt.title"]);
        assert_eq!(r.summary().key, "domain.kerberos.summary_no_tgt");
    }

    #[tokio::test]
    async fn expired_tgt_and_rc4_are_warnings() {
        let fixture = machine(|d| {
            d["tickets"][0]["end"] = NOW.into();
            d["tickets"][1]["encryption"] = RC4_HMAC.into();
        });
        let r = run(&fixture).await;
        assert_eq!(
            titles(&r),
            ["domain.kerberos.expired.title", "domain.kerberos.rc4.title"]
        );
        assert_eq!(r.findings()[0].what.get("end"), Some("2026-12-18 09:00"));
        assert_eq!(
            r.findings()[1].what.get("services"),
            Some("cifs/fs01.firma.local")
        );
    }
}
