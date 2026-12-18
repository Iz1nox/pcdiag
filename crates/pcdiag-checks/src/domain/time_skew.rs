//! `domain.time_skew`: the clock of this computer against its domain
//! controller (PLAN.md section 5.1), with one SNTP query to the
//! controller the locator found (UDP 123), as
//! `w32tm /stripchart /computer:<dc> /samples:1` does.
//!
//! Kerberos refuses tickets when the clocks differ by more than 5 minutes
//! (the default policy), so 5 minutes is a failure and 2 minutes a
//! warning. `time.sync` compares with the configured time source; in a
//! domain that is usually the same controllers, but this check names the
//! one logons actually use.

use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, FixId, Mode, ProbeError,
    Severity, Text,
};

use super::{dc_addresses, domain_controller};
use crate::common::probe_failed;
use crate::home::time_sync::seconds_text;

const WARN_MS: u64 = 120_000;
const FAIL_MS: u64 = 300_000;
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
/// Addresses of the controller to try.
const MAX_ADDRESSES: usize = 2;

pub struct TimeSkew;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.time_skew.{suffix}"))
}

#[async_trait]
impl Check for TimeSkew {
    fn id(&self) -> CheckId {
        CheckId::new("domain.time_skew")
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
        let (_, dc) = match domain_controller(ctx, self.id(), self.category()).await {
            Ok(found) => found,
            Err(result) => return *result,
        };
        let offline =
            || CheckResult::skipped(self.id(), self.category(), Text::new("skip.offline"));
        let addresses = match dc_addresses(ctx, &dc).await {
            Ok(addresses) => addresses,
            Err(ProbeError::BlockedOffline) => return offline(),
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };
        let mut reply = None;
        for addr in addresses.iter().take(MAX_ADDRESSES) {
            match ctx.probes.net.sntp(*addr, QUERY_TIMEOUT).await {
                Ok(Some(r)) => {
                    reply = Some((*addr, r));
                    break;
                }
                Ok(None) => {}
                Err(ProbeError::BlockedOffline) => return offline(),
                Err(err) => return probe_failed(self.id(), self.category(), &err),
            }
        }

        let Some((addr, r)) = reply else {
            let finding = Finding::new(
                Severity::Warning,
                key("no_answer.title"),
                key("no_answer.what").arg("dc", &dc.name),
            )
            .cause(key("no_answer.cause"))
            .step(key("step.admin_time"))
            .tech(key("tech.dc"), dc.name.clone());
            return CheckResult::evaluated(
                self.id(),
                self.category(),
                key("summary_no_answer").arg("dc", &dc.name),
                vec![finding],
            );
        };

        let mut findings = Vec::new();
        let off = r.offset_ms.unsigned_abs();
        if off >= WARN_MS {
            let severity = if off >= FAIL_MS {
                Severity::Fail
            } else {
                Severity::Warning
            };
            let what = if r.offset_ms < 0 {
                "off.what_ahead"
            } else {
                "off.what_behind"
            };
            findings.push(
                Finding::new(
                    severity,
                    key("off.title"),
                    key(what)
                        .arg("minutes", off / 60_000)
                        .arg("seconds", off / 1000 % 60)
                        .arg("dc", &dc.name),
                )
                .cause(key("off.cause"))
                .step(key("step.resync"))
                .step(key("step.admin_time"))
                .fix(FixId::new("time.resync"))
                .tech(key("tech.dc"), format!("{} ({addr})", dc.name))
                .tech(
                    Text::new("time.sync.tech.offset"),
                    seconds_text(r.offset_ms),
                ),
            );
        }
        CheckResult::evaluated(
            self.id(),
            self.category(),
            key("summary")
                .arg("offset", seconds_text(r.offset_ms))
                .arg("dc", &dc.name),
            findings,
        )
        .detail(
            Text::new("time.sync.detail.reply")
                .arg("delay_ms", r.delay_ms)
                .arg("stratum", r.stratum),
            addr.to_string(),
        )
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

    /// The lab fixture with the controller's SNTP answer.
    fn machine(offset_ms: Option<i64>) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        let reply = offset_ms.map_or(
            serde_json::Value::Null,
            |ms| serde_json::json!({"offset_ms": ms, "delay_ms": 1, "stratum": 2}),
        );
        json["net"]["sntp"] = serde_json::json!([{"addr": "192.0.2.10", "reply": reply}]);
        json.to_string()
    }

    async fn run(offset_ms: Option<i64>) -> CheckResult {
        run_with(&TimeSkew, &machine(offset_ms), in_domain()).await
    }

    #[tokio::test]
    async fn thresholds() {
        for (ms, status) in [
            (400, Status::Ok),
            (-119_999, Status::Ok),
            (120_000, Status::Warning),
            (-299_999, Status::Warning),
            (300_000, Status::Fail),
            (-600_000, Status::Fail),
        ] {
            assert_eq!(run(Some(ms)).await.status(), status, "{ms}");
        }
    }

    #[tokio::test]
    async fn names_direction_and_controller() {
        let r = run(Some(-200_000)).await;
        let what = &r.findings()[0].what;
        assert_eq!(what.key, "domain.time_skew.off.what_ahead");
        assert_eq!(what.get("minutes"), Some("3"));
        assert_eq!(what.get("seconds"), Some("20"));
        assert_eq!(what.get("dc"), Some("dc01.firma.local"));
        assert_eq!(r.summary().get("offset"), Some("-200.0"));
    }

    #[tokio::test]
    async fn silent_controller_is_a_warning() {
        let r = run(None).await;
        assert_eq!(r.status(), Status::Warning);
        assert_eq!(r.summary().key, "domain.time_skew.summary_no_answer");
    }
}
