//! Integration tests for `WindowsRegistry` on keys present in every
//! Windows 10/11 installation.

#![cfg(windows)]

use pcdiag_core::ProbeError;
use pcdiag_core::probe::{Hive, RegValue, RegistryProbe, WmiProbe};
use pcdiag_probes::registry::WindowsRegistry;
use pcdiag_probes::wmi::WindowsWmi;

const HKLM: Hive = Hive::LocalMachine;
const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

#[tokio::test]
async fn reads_each_value_type() {
    let reg = WindowsRegistry;
    let sz = reg.value(HKLM, NT, "CurrentBuildNumber").await.unwrap();
    assert!(
        matches!(&sz, Some(RegValue::Sz(s)) if s.parse::<u32>().is_ok()),
        "{sz:?}"
    );

    let dword = reg
        .value(HKLM, NT, "CurrentMajorVersionNumber")
        .await
        .unwrap();
    assert_eq!(dword, Some(RegValue::Dword(10)));

    let qword = reg.value(HKLM, NT, "InstallTime").await.unwrap();
    assert!(
        matches!(qword, Some(RegValue::Qword(t)) if t > 0),
        "{qword:?}"
    );

    let binary = reg.value(HKLM, NT, "DigitalProductId").await.unwrap();
    assert!(
        matches!(&binary, Some(RegValue::Binary(b)) if !b.is_empty()),
        "{binary:?}"
    );

    let expand = reg
        .value(
            HKLM,
            r"SYSTEM\CurrentControlSet\Services\Tcpip",
            "ImagePath",
        )
        .await
        .unwrap();
    assert!(
        matches!(&expand, Some(RegValue::ExpandSz(s)) if s.to_lowercase().contains("tcpip.sys")),
        "{expand:?}"
    );

    let multi = reg
        .value(
            HKLM,
            r"SYSTEM\CurrentControlSet\Control\ServiceGroupOrder",
            "List",
        )
        .await
        .unwrap();
    let Some(RegValue::MultiSz(groups)) = multi else {
        panic!("{multi:?}");
    };
    assert!(
        groups.len() > 10 && groups.iter().all(|g| !g.is_empty()),
        "{groups:?}"
    );
}

#[tokio::test]
async fn build_number_agrees_with_wmi() {
    let reg = WindowsRegistry
        .value(HKLM, NT, "CurrentBuildNumber")
        .await
        .unwrap()
        .unwrap();
    let wmi = WindowsWmi::default()
        .query(
            r"root\cimv2",
            "SELECT BuildNumber FROM Win32_OperatingSystem",
        )
        .await
        .unwrap();
    assert_eq!(reg.as_str(), wmi[0]["BuildNumber"].as_str());
}

#[tokio::test]
async fn default_value_and_64_bit_view() {
    let reg = WindowsRegistry;
    // The value differs between Windows builds ("txtfile",
    // "txtfilelegacy"), so compare with reg.exe instead of a constant.
    let txt = reg.value(HKLM, r"SOFTWARE\Classes\.txt", "").await.unwrap();
    let out = std::process::Command::new("reg")
        .args(["query", r"HKLM\SOFTWARE\Classes\.txt", "/ve"])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    let from_reg = out
        .lines()
        .find_map(|l| l.split_once("REG_SZ"))
        .map(|(_, v)| v.trim().to_owned())
        .unwrap();
    assert_eq!(txt, Some(RegValue::Sz(from_reg)));

    // The 32-bit view would say "C:\Program Files (x86)".
    let dir = reg
        .value(
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion",
            "ProgramFilesDir",
        )
        .await
        .unwrap()
        .unwrap();
    let dir = dir.as_str().unwrap();
    assert!(dir.ends_with("Program Files"), "{dir}");
}

#[tokio::test]
async fn subkeys_and_existence() {
    let reg = WindowsRegistry;
    let services = reg
        .subkeys(HKLM, r"SYSTEM\CurrentControlSet\Services")
        .await
        .unwrap();
    assert!(services.len() > 100, "{}", services.len());
    assert!(services.iter().any(|s| s.eq_ignore_ascii_case("Tcpip")));
    assert!(services.iter().any(|s| s.eq_ignore_ascii_case("W32Time")));

    assert!(
        reg.key_exists(Hive::CurrentUser, r"Control Panel\Desktop")
            .await
            .unwrap()
    );
    // Paths are case-insensitive, as in Windows.
    assert!(reg.key_exists(HKLM, r"software\microsoft").await.unwrap());
}

#[tokio::test]
async fn missing_keys_and_values_are_not_errors() {
    let reg = WindowsRegistry;
    let missing = r"SOFTWARE\pcdiag-test-does-not-exist";
    assert_eq!(reg.value(HKLM, missing, "x").await, Ok(None));
    assert_eq!(reg.value(HKLM, NT, "pcdiag-no-such-value").await, Ok(None));
    assert_eq!(reg.subkeys(HKLM, missing).await, Ok(vec![]));
    assert_eq!(reg.key_exists(HKLM, missing).await, Ok(false));
}

#[tokio::test]
async fn protected_key_is_access_denied_but_exists() {
    // HKLM\SECURITY is readable only by SYSTEM, even for administrators.
    let reg = WindowsRegistry;
    assert_eq!(
        reg.subkeys(HKLM, "SECURITY").await,
        Err(ProbeError::AccessDenied)
    );
    assert_eq!(reg.key_exists(HKLM, "SECURITY").await, Ok(true));
}

#[tokio::test]
async fn values_agree_with_single_reads() {
    let reg = WindowsRegistry;
    let all = reg.values(HKLM, NT).await.unwrap().unwrap();
    let names: Vec<&str> = all.iter().map(|(n, _)| n.as_str()).collect();
    for name in ["CurrentBuildNumber", "ProductName", "InstallDate"] {
        assert!(names.contains(&name), "{name} missing in {names:?}");
    }
    for (name, value) in &all {
        assert_eq!(
            reg.value(HKLM, NT, name).await.unwrap().as_ref(),
            Some(value),
            "{name}"
        );
    }
    assert_eq!(
        reg.values(HKLM, r"SOFTWARE\No such key pcdiag")
            .await
            .unwrap(),
        None
    );
}
