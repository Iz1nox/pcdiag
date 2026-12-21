//! Integration tests for `WindowsSystem`, cross-checked against other
//! sources: the COMPUTERNAME variable and WMI `Win32_ComputerSystem`.
//! They pass on a workgroup PC (developer, CI runner) and in the AD lab.

#![cfg(windows)]

use pcdiag_core::probe::{JoinStatus, SystemProbe, WmiProbe};
use pcdiag_probes::system::WindowsSystem;
use pcdiag_probes::wmi::WindowsWmi;

#[tokio::test]
async fn computer_name_matches_environment() {
    let name = WindowsSystem.computer_name().await.unwrap();
    let env = std::env::var("COMPUTERNAME").unwrap();
    assert!(name.eq_ignore_ascii_case(&env), "{name} vs {env}");
}

#[tokio::test]
async fn elevation_agrees_with_whoami() {
    // whoami inherits our token. An elevated token has the High (or
    // System) mandatory label; a filtered admin or plain user has Medium.
    let out = std::process::Command::new("whoami")
        .arg("/groups")
        .output()
        .unwrap();
    let groups = String::from_utf8_lossy(&out.stdout);
    let high = groups.contains("S-1-16-12288") || groups.contains("S-1-16-16384");
    assert_eq!(WindowsSystem.is_elevated().await.unwrap(), high);
}

#[tokio::test]
async fn user_sid_agrees_with_whoami() {
    // `whoami /user /fo csv /nh` prints "name","S-1-5-...".
    let out = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let line = String::from_utf8_lossy(&out.stdout);
    let expected = line.trim().rsplit(',').next().unwrap().trim_matches('"');
    let sid = WindowsSystem.user_sid().await.unwrap();
    assert!(sid.starts_with("S-1-5-"), "{sid}");
    assert_eq!(sid, expected);
}

#[tokio::test]
async fn membership_agrees_with_wmi() {
    let rows = WindowsWmi::default()
        .query(
            r"root\cimv2",
            "SELECT PartOfDomain, Domain, Workgroup FROM Win32_ComputerSystem",
        )
        .await
        .unwrap();
    let cs = &rows[0];
    let in_domain = cs["PartOfDomain"].as_bool().unwrap();

    let join = WindowsSystem.join_status().await.unwrap();
    let dns = WindowsSystem.domain_dns_name().await.unwrap();
    let dn = WindowsSystem.computer_object_dn().await;

    if in_domain {
        // WMI Domain is the DNS name of the domain.
        let wmi_domain = cs["Domain"].as_str().unwrap();
        assert!(matches!(join, JoinStatus::Domain(_)), "{join:?}");
        assert!(
            dns.as_deref().unwrap().eq_ignore_ascii_case(wmi_domain),
            "{dns:?}"
        );
        // The DN needs a domain controller; when one answers, the DN names
        // this computer.
        if let Ok(Some(dn)) = &dn {
            assert!(dn.to_uppercase().starts_with("CN="), "{dn}");
        }
    } else {
        let JoinStatus::Workgroup(group) = &join else {
            panic!("WMI says not in a domain, probe says {join:?}");
        };
        let wmi_group = cs["Workgroup"].as_str().unwrap();
        assert!(
            group.eq_ignore_ascii_case(wmi_group),
            "{group} vs {wmi_group}"
        );
        assert_eq!(dns, None);
        assert_eq!(dn, Ok(None));
    }
}

#[tokio::test]
async fn account_name_agrees_with_whoami() {
    let output = std::process::Command::new("whoami").output().unwrap();
    // whoami writes lower case; the messages avoid printing the names.
    let whoami = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let name = WindowsSystem.account_name().await.unwrap();
    assert!(name.contains('\\'), "no domain part");
    if whoami.is_ascii() {
        assert!(name.eq_ignore_ascii_case(&whoami), "names differ");
    }
}

/// Nobody runs the tests under another account than the one logged on;
/// where the session has no user at all (CI service), there is none.
#[tokio::test]
async fn session_user_is_this_account_or_nobody() {
    let account = WindowsSystem.account_name().await.unwrap();
    if let Some(user) = WindowsSystem.session_user().await.unwrap() {
        assert_eq!(user.to_lowercase(), account.to_lowercase());
    }
}
