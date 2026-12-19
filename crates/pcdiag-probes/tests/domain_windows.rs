//! Integration test for `WindowsDomain`, cross-checked against `nltest`.
//! The developer PC and CI runners are not in a domain, so this covers
//! the "no controller" answers; the lab covers the rest
//! (docs/testing-domain.md).

#![cfg(windows)]

use std::process::Command;

use pcdiag_core::probe::DomainProbe;
use pcdiag_probes::domain::WindowsDomain;

/// A name no real network uses (RFC 6761 reserves `.invalid`).
const NO_DOMAIN: &str = "pcdiag-test.invalid";

/// The `Status = <n>` number nltest prints for a failed call, 0 if it
/// printed none.
fn nltest_status(arg: &str) -> u32 {
    let out = Command::new("nltest").arg(arg).output().unwrap();
    // Failures go to stderr.
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    text.split("Status = ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn unknown_domain_has_no_controller() {
    assert_eq!(nltest_status(&format!("/dsgetdc:{NO_DOMAIN}")), 1355);
    assert_eq!(WindowsDomain.find_dc(NO_DOMAIN, false).await.unwrap(), None);
}

#[tokio::test]
async fn secure_channel_status_agrees_with_nltest() {
    let channel = WindowsDomain.secure_channel(NO_DOMAIN).await.unwrap();
    assert_eq!(
        channel.status,
        nltest_status(&format!("/sc_query:{NO_DOMAIN}"))
    );
    assert_ne!(channel.status, 0);
}

/// Not elevated, Netlogon refuses (as `nltest /sc_verify` does with
/// ERROR_ACCESS_DENIED); elevated, it reports the same failing status.
#[tokio::test]
async fn secure_channel_verification_agrees_with_nltest() {
    let nltest = nltest_status(&format!("/sc_verify:{NO_DOMAIN}"));
    match WindowsDomain.verify_secure_channel(NO_DOMAIN).await {
        Err(pcdiag_core::ProbeError::AccessDenied) => assert_eq!(nltest, 5),
        Ok(channel) => {
            assert_eq!(channel.status, nltest);
            assert_ne!(channel.status, 0);
        }
        Err(err) => panic!("{err}"),
    }
}

#[tokio::test]
async fn logon_user_agrees_with_whoami() {
    let out = Command::new("whoami").output().unwrap();
    let whoami = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let user = WindowsDomain.logon_user().await.unwrap();
    assert!(user.eq_ignore_ascii_case(&whoami), "{user} vs {whoami}");
}

#[tokio::test]
async fn ticket_count_agrees_with_klist() {
    let out = Command::new("klist").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    // "Cached Tickets: (2)"
    let count: usize = text
        .split("Cached Tickets: (")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .and_then(|n| n.parse().ok())
        .expect("klist output");
    let tickets = WindowsDomain.kerberos_tickets().await.unwrap();
    assert_eq!(tickets.len(), count, "{tickets:?}");
}

#[tokio::test]
async fn ldap_to_nowhere_fails_at_connect() {
    use pcdiag_core::probe::LdapStage;
    for ssl in [false, true] {
        let outcome = WindowsDomain.ldap(NO_DOMAIN, ssl, true).await.unwrap();
        // LDAP_SERVER_DOWN
        assert_eq!(outcome.failed, Some((LdapStage::Connect, 81)), "ssl={ssl}");
        assert_eq!(outcome.naming_context, None);
    }
}
