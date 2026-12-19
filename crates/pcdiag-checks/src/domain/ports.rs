//! `domain.ports`: can this computer open TCP connections to the ports a
//! domain controller serves (PLAN.md section 5.1): 53 DNS, 88 Kerberos,
//! 135 RPC, 389 LDAP, 445 SMB (SYSVOL, NETLOGON), 464 Kerberos password
//! change and, on a global catalog, 3268.
//!
//! All ports are tried at once, each with its own timeout, so the check
//! takes one timeout at most. Any closed port is a failure: each of them
//! breaks part of logon, group policy or password changes. When no port
//! answers at all, the controller is most likely off or out of reach (lab,
//! DC01 off), so that gets its own finding instead of "blocked ports".
//! The probe cannot tell a refused connection from no answer, so a port
//! is shown as "no connection", not as blocked.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::{
    Category, Check, CheckId, CheckResult, Ctx, DESK_ONLY, Finding, Mode, ProbeError, Severity,
    Text,
};
use tokio::task::JoinSet;

use super::{dc_addresses, domain_controller};
use crate::common::probe_failed;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const GLOBAL_CATALOG: u16 = 3268;
/// Port and what it serves, as the usual technical names.
const PORTS: [(u16, &str); 7] = [
    (53, "DNS"),
    (88, "Kerberos"),
    (135, "RPC"),
    (389, "LDAP"),
    (445, "SMB"),
    (464, "kpasswd"),
    (GLOBAL_CATALOG, "Global Catalog"),
];

pub struct DcPorts;

fn key(suffix: &str) -> Text {
    Text::new(format!("domain.ports.{suffix}"))
}

#[async_trait]
impl Check for DcPorts {
    fn id(&self) -> CheckId {
        CheckId::new("domain.ports")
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
        let addr = match dc_addresses(ctx, &dc).await {
            Ok(addrs) => match addrs.first() {
                Some(addr) => *addr,
                None => {
                    let finding = Finding::new(
                        Severity::Warning,
                        key("no_address.title"),
                        key("no_address.what").arg("dc", &dc.name),
                    )
                    .step(Text::new("domain.step.dns"));
                    return CheckResult::evaluated(
                        self.id(),
                        self.category(),
                        key("summary_no_address").arg("dc", &dc.name),
                        vec![finding],
                    );
                }
            },
            Err(ProbeError::BlockedOffline) => {
                return CheckResult::skipped(self.id(), self.category(), Text::new("skip.offline"));
            }
            Err(err) => return probe_failed(self.id(), self.category(), &err),
        };

        let ports: Vec<(u16, &str)> = PORTS
            .into_iter()
            .filter(|(port, _)| *port != GLOBAL_CATALOG || dc.is_gc)
            .collect();
        let mut tries = JoinSet::new();
        for (port, _) in &ports {
            let net = ctx.probes.net.clone();
            let port = *port;
            tries.spawn(async move { (port, net.tcp_connect(addr, port, CONNECT_TIMEOUT).await) });
        }
        let mut open = BTreeMap::new();
        while let Some(joined) = tries.join_next().await {
            let Ok((port, answer)) = joined else {
                continue;
            };
            match answer {
                Ok(is_open) => {
                    open.insert(port, is_open);
                }
                Err(ProbeError::BlockedOffline) => {
                    return CheckResult::skipped(
                        self.id(),
                        self.category(),
                        Text::new("skip.offline"),
                    );
                }
                Err(err) => return probe_failed(self.id(), self.category(), &err),
            }
        }

        let closed: Vec<String> = ports
            .iter()
            .filter(|(port, _)| open.get(port) != Some(&true))
            .map(|(port, service)| format!("{port} ({service})"))
            .collect();
        let target = format!("{} ({addr})", dc.name);
        let (summary, findings) = if closed.is_empty() {
            (
                key("summary").arg("dc", &dc.name).arg("count", ports.len()),
                Vec::new(),
            )
        } else if closed.len() == ports.len() {
            (
                key("summary_silent").arg("dc", &dc.name),
                vec![
                    Finding::new(
                        Severity::Fail,
                        key("silent.title"),
                        key("silent.what")
                            .arg("dc", &dc.name)
                            .arg("count", ports.len()),
                    )
                    .cause(key("silent.cause"))
                    .step(Text::new("domain.step.network"))
                    .step(Text::new("domain.step.vpn"))
                    .step(key("step.admin_silent").arg("dc", &dc.name))
                    .tech(key("tech.target"), target.clone()),
                ],
            )
        } else {
            let list = closed.join(", ");
            (
                key("summary_closed")
                    .arg("dc", &dc.name)
                    .arg("count", closed.len()),
                vec![
                    Finding::new(
                        Severity::Fail,
                        key("closed.title"),
                        key("closed.what").arg("dc", &dc.name).arg("ports", &list),
                    )
                    .cause(key("closed.cause"))
                    .step(key("step.vpn"))
                    .step(key("step.admin").arg("ports", &list))
                    .tech(key("tech.target"), target.clone()),
                ],
            )
        };
        let mut result = CheckResult::evaluated(self.id(), self.category(), summary, findings);
        for (port, service) in &ports {
            let state = if open.get(port) == Some(&true) {
                "open"
            } else {
                "closed"
            };
            result = result.detail(
                key("detail.port")
                    .arg("port", *port)
                    .arg("service", *service)
                    .arg("state", format!("domain.ports.state.{state}")),
                state.to_owned(),
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use pcdiag_core::mock::MockMachine;
    use pcdiag_core::{Environment, Status};

    use super::*;
    use crate::common::testing::run_with;

    fn in_domain() -> Environment {
        Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        }
    }

    /// The lab fixture with these ports closed; `gc` sets the global
    /// catalog role.
    fn machine(closed: &[u16], gc: bool) -> String {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        json["domain"]["dc"]["is_gc"] = gc.into();
        json["net"]["tcp"] = PORTS
            .iter()
            .map(|(port, _)| {
                serde_json::json!({"addr": "192.0.2.10", "port": port, "open": !closed.contains(port)})
            })
            .collect();
        json.to_string()
    }

    #[tokio::test]
    async fn all_ports_open() {
        let r = run_with(&DcPorts, &machine(&[], true), in_domain()).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.summary().get("count"), Some("7"));
        let states: Vec<&str> = r.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(states, ["open"; 7]);
    }

    #[tokio::test]
    async fn closed_ports_fail_and_are_named() {
        let r = run_with(&DcPorts, &machine(&[389, 445], true), in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(
            r.findings()[0].what.get("ports"),
            Some("389 (LDAP), 445 (SMB)")
        );
        assert_eq!(
            r.findings()[0].tech[0].value,
            "dc01.firma.local (192.0.2.10)"
        );
    }

    /// The lab with DC01 off: no port answered and the report blamed a
    /// firewall. A controller silent on every port is most likely off or
    /// out of reach.
    #[tokio::test]
    async fn no_port_answering_means_the_controller_is_unreachable() {
        let all = [53, 88, 135, 389, 445, 464, GLOBAL_CATALOG];
        let r = run_with(&DcPorts, &machine(&all, true), in_domain()).await;
        assert_eq!(r.status(), Status::Fail);
        assert_eq!(r.findings().len(), 1);
        assert_eq!(r.findings()[0].title.key, "domain.ports.silent.title");
        assert_eq!(r.summary().key, "domain.ports.summary_silent");
        assert_eq!(
            r.findings()[0].tech[0].value,
            "dc01.firma.local (192.0.2.10)"
        );
    }

    #[tokio::test]
    async fn global_catalog_port_only_on_a_global_catalog() {
        let mock = MockMachine::from_json(&machine(&[GLOBAL_CATALOG], false)).unwrap();
        let r = DcPorts.run(&Ctx::new(in_domain(), mock.probes())).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.findings());
        assert_eq!(r.details().len(), 6);
        assert!(
            mock.calls().iter().all(|c| !c.contains("3268")),
            "{:?}",
            mock.calls()
        );
    }

    #[tokio::test]
    async fn no_controller_skips() {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        json["domain"]["dc"] = serde_json::Value::Null;
        let r = run_with(&DcPorts, &json.to_string(), in_domain()).await;
        assert_eq!(r.status(), Status::Skipped);
        assert_eq!(r.summary().key, "skip.no_dc");
    }

    /// The lab with DC01 off long enough for Netlogon to forget it: the
    /// locator without rediscovery also took over 8 s, and this check,
    /// `ldap_bind` and `time_skew` reported an error. No controller in time
    /// is the same skip as no controller.
    #[tokio::test]
    async fn locator_timeout_skips_like_no_controller() {
        let ok = include_str!("../../../../fixtures/domain/dc_ok.json");
        let mut json: serde_json::Value = serde_json::from_str(ok).unwrap();
        json["domain"]["dc"] = serde_json::json!({"error": {"kind": "timeout"}});
        let r = run_with(&DcPorts, &json.to_string(), in_domain()).await;
        assert_eq!(r.status(), Status::Skipped);
        assert_eq!(r.summary().key, "skip.no_dc");
    }

    #[tokio::test]
    async fn offline_reaches_a_controller_with_a_public_address() {
        // 192.0.2.10 is not a private address: offline mode lets it
        // through because DNS of the domain gave it.
        let mock = MockMachine::from_json(&machine(&[], true)).unwrap();
        let env = Environment {
            offline: true,
            ..in_domain()
        };
        let r = DcPorts.run(&Ctx::new(env, mock.probes())).await;
        assert_eq!(r.status(), Status::Ok, "{:?}", r.summary());
    }
}
