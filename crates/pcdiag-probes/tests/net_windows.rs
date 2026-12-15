//! Integration tests for `WindowsNet`, cross-checked against WMI
//! `Win32_NetworkAdapterConfiguration` (a separate code path in Windows).

#![cfg(windows)]

use std::net::IpAddr;

use pcdiag_core::probe::{NetProbe, WmiProbe, WmiValue};
use pcdiag_probes::net::WindowsNet;
use pcdiag_probes::wmi::WindowsWmi;

fn ips(value: Option<&WmiValue>) -> Vec<IpAddr> {
    match value {
        Some(WmiValue::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str()?.parse().ok())
            .collect(),
        _ => Vec::new(),
    }
}

#[tokio::test]
async fn adapters_agree_with_wmi() {
    let adapters = WindowsNet.adapters().await.unwrap();
    assert!(!adapters.is_empty());
    assert!(
        adapters
            .iter()
            .all(|a| !a.name.is_empty() && !a.description.is_empty()),
        "{adapters:?}"
    );

    let configs = WindowsWmi::default()
        .query(
            r"root\cimv2",
            "SELECT Description, IPAddress, DefaultIPGateway, DNSServerSearchOrder \
             FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE",
        )
        .await
        .unwrap();

    let mut compared = 0;
    for config in &configs {
        let description = config["Description"].as_str().unwrap();
        let Some(adapter) = adapters.iter().find(|a| a.description == description) else {
            // WMI lists some adapters that GetAdaptersAddresses hides
            // (and the other way round); only compare common ones.
            continue;
        };
        compared += 1;
        for ip in ips(config.get("IPAddress")) {
            // WMI writes IPv6 without zone; compare by value.
            assert!(
                adapter.addresses.contains(&ip),
                "{description}: {ip} not in {adapter:?}"
            );
        }
        for gw in ips(config.get("DefaultIPGateway")) {
            assert!(
                adapter.gateways.contains(&gw),
                "{description}: gateway {gw} not in {adapter:?}"
            );
        }
        for dns in ips(config.get("DNSServerSearchOrder")) {
            assert!(
                adapter.dns_servers.contains(&dns),
                "{description}: DNS {dns} not in {adapter:?}"
            );
        }
    }
    assert!(compared > 0, "no adapter in common with WMI: {adapters:?}");
}

#[tokio::test]
async fn loopback_is_not_listed() {
    let adapters = WindowsNet.adapters().await.unwrap();
    assert!(
        adapters
            .iter()
            .all(|a| a.addresses.iter().all(|ip| !ip.is_loopback())),
        "{adapters:?}"
    );
}

#[tokio::test]
async fn ping_loopback_answers() {
    let timeout = std::time::Duration::from_secs(2);
    for addr in ["127.0.0.1", "::1"] {
        let rtt = WindowsNet
            .ping(addr.parse().unwrap(), timeout)
            .await
            .unwrap();
        assert!(rtt.is_some_and(|t| t < timeout), "{addr}: {rtt:?}");
    }
}

#[tokio::test]
async fn ping_without_answer_is_none_within_timeout() {
    // 192.0.2.0/24 (TEST-NET-1) is reserved for documentation and never
    // answers: either the request times out, or a router reports it
    // unreachable. Both are "no reply", not an error.
    let timeout = std::time::Duration::from_millis(500);
    let start = std::time::Instant::now();
    let rtt = WindowsNet.ping("192.0.2.1".parse().unwrap(), timeout).await;
    assert_eq!(rtt, Ok(None));
    assert!(
        start.elapsed() < std::time::Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}
