//! Integration test for the Wi-Fi part of `WindowsNet`, cross-checked
//! against `netsh wlan show interfaces` (English output: the developer PC
//! and CI runners use it).

#![cfg(windows)]

use std::process::Command;

use pcdiag_core::probe::NetProbe;
use pcdiag_probes::net::WindowsNet;

/// `(description, connected)` per interface as netsh lists them.
fn netsh_interfaces() -> Vec<(String, bool)> {
    let out = Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut found = Vec::new();
    let mut description = None;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(" : ") else {
            continue;
        };
        match name.trim() {
            "Description" => description = Some(value.trim().to_owned()),
            "State" => {
                if let Some(d) = description.take() {
                    found.push((d, value.trim() == "connected"));
                }
            }
            _ => {}
        }
    }
    found
}

#[tokio::test]
async fn agrees_with_netsh() {
    let probe: Vec<(String, bool)> = WindowsNet
        .wifi()
        .await
        .unwrap()
        .into_iter()
        .map(|i| (i.description, i.link.is_some()))
        .collect();
    assert_eq!(probe, netsh_interfaces());
}
