//! What the side panel says about this computer: name, Windows, account,
//! domain and rights. Read in the background, so the window never waits
//! for the system.

use pcdiag_core::probe::Hive;
use pcdiag_core::{Probes, Text};

const OS_QUERY: &str = "SELECT Caption FROM Win32_OperatingSystem";
const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// `None`: not known yet. A fact that cannot be read becomes the text
/// `gui.computer.unknown`, never a guess.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Computer {
    pub name: Option<String>,
    pub system: Option<String>,
    pub user: Option<String>,
    pub network: Option<String>,
    /// Joined to an AD domain, as far as is known.
    pub in_domain: bool,
    pub admin: Option<Rights>,
    /// The program runs as another account than the one logged on.
    pub other_account: Option<OtherAccount>,
}

/// Then the checks of the user (Group Policy, Kerberos tickets, startup
/// programs) see the account of the program: usually the technician's,
/// typed in UAC, not the one with the problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherAccount {
    pub program: String,
    pub logged_on: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rights {
    Standard,
    Administrator,
    Unknown,
}

/// Reads everything, telling `update` what is known so far: first the
/// local facts, which take a moment, then the Windows version, which
/// comes from WMI and may take seconds on a sick computer.
pub async fn read(probes: &Probes, texts: impl Fn(&Text) -> String, update: impl Fn(Computer)) {
    let unknown = || texts(&Text::new("gui.computer.unknown"));
    let system = &probes.system;
    let (name, account, session, domain, elevated) = tokio::join!(
        system.computer_name(),
        system.account_name(),
        system.session_user(),
        system.domain_dns_name(),
        system.is_elevated(),
    );
    let name = name.ok();
    let other_account = match (&account, session) {
        (Ok(program), Ok(Some(logged_on)))
            if program.to_lowercase() != logged_on.to_lowercase() =>
        {
            Some(OtherAccount {
                program: short_account(program, name.as_deref()),
                logged_on: short_account(&logged_on, name.as_deref()),
            })
        }
        _ => None,
    };
    let mut computer = Computer {
        in_domain: matches!(domain, Ok(Some(_))),
        other_account,
        user: Some(account.map_or_else(|_| unknown(), |a| short_account(&a, name.as_deref()))),
        network: Some(match domain {
            Ok(Some(domain)) => domain,
            Ok(None) => texts(&Text::new("gui.computer.no_domain")),
            Err(_) => unknown(),
        }),
        admin: Some(match elevated {
            Ok(true) => Rights::Administrator,
            Ok(false) => Rights::Standard,
            Err(_) => Rights::Unknown,
        }),
        name: Some(name.unwrap_or_else(unknown)),
        system: None,
    };
    update(computer.clone());
    computer.system = Some(windows_name(probes).await.unwrap_or_else(unknown));
    update(computer);
}

/// A local account without the computer name in front: that name stands
/// two lines above.
fn short_account(account: &str, computer: Option<&str>) -> String {
    match (account.split_once('\\'), computer) {
        (Some((domain, user)), Some(computer)) if domain.eq_ignore_ascii_case(computer) => {
            user.to_owned()
        }
        _ => account.to_owned(),
    }
}

/// "Windows 11 Pro 24H2". From WMI, because the registry still calls
/// Windows 11 "Windows 10".
async fn windows_name(probes: &Probes) -> Option<String> {
    let rows = probes.wmi.query(r"root\cimv2", OS_QUERY).await.ok()?;
    let caption = rows.first()?.get("Caption")?.as_str()?.trim().to_owned();
    let name = caption.strip_prefix("Microsoft ").unwrap_or(&caption);
    if name.is_empty() {
        return None;
    }
    let release = probes
        .registry
        .value(Hive::LocalMachine, CURRENT_VERSION, "DisplayVersion")
        .await;
    Some(match release {
        Ok(Some(release)) if release.as_str().is_some() => {
            format!("{name} {}", release.as_str().unwrap_or_default())
        }
        _ => name.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use pcdiag_core::locale::Catalog;
    use pcdiag_core::mock::MockMachine;

    use super::*;

    async fn updates(fixture: &str) -> Vec<Computer> {
        let machine = MockMachine::from_json(fixture).unwrap();
        let seen = RefCell::new(Vec::new());
        read(
            &machine.probes(),
            |text| Catalog::polish().render(text),
            |computer| seen.borrow_mut().push(computer),
        )
        .await;
        seen.into_inner()
    }

    #[tokio::test]
    async fn a_domain_computer() {
        let seen = updates(
            r#"{"system": {"computer_name": "PC-KSIEGOWA-07", "elevated": false,
                           "account_name": "FIRMA\\a.nowak",
                           "session_user": "firma\\A.Nowak", "domain_dns_name": "firma.local"},
                "wmi": [{"namespace": "root\\cimv2",
                         "query": "SELECT Caption FROM Win32_OperatingSystem",
                         "rows": [{"Caption": "Microsoft Windows 11 Pro"}]}],
                "registry": [{"hive": "HKLM", "path": "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                              "values": {"DisplayVersion": {"sz": "24H2"}}}]}"#,
        )
        .await;
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].system, None, "the rest does not wait for WMI");
        assert_eq!(
            seen[1],
            Computer {
                name: Some("PC-KSIEGOWA-07".into()),
                system: Some("Windows 11 Pro 24H2".into()),
                user: Some("FIRMA\\a.nowak".into()),
                network: Some("firma.local".into()),
                in_domain: true,
                admin: Some(Rights::Standard),
                other_account: None,
            }
        );
    }

    #[tokio::test]
    async fn a_home_computer() {
        let seen = updates(
            r#"{"system": {"computer_name": "PC-DOM-01", "elevated": true,
                           "account_name": "pc-dom-01\\anna", "domain_dns_name": null}}"#,
        )
        .await;
        let computer = seen.last().unwrap();
        assert_eq!(computer.user.as_deref(), Some("anna"));
        assert_eq!(computer.network.as_deref(), Some("Bez domeny"));
        assert_eq!(computer.admin, Some(Rights::Administrator));
    }

    #[tokio::test]
    async fn a_technician_typed_a_password_in_uac() {
        let seen = updates(
            r#"{"system": {"computer_name": "PC-KSIEGOWA-07", "elevated": true,
                           "account_name": "PC-KSIEGOWA-07\\serwis",
                           "session_user": "FIRMA\\a.nowak", "domain_dns_name": "firma.local"}}"#,
        )
        .await;
        assert_eq!(
            seen[0].other_account,
            Some(OtherAccount {
                program: "serwis".into(),
                logged_on: "FIRMA\\a.nowak".into(),
            })
        );
    }

    /// Nothing can be read: the panel says so, and in particular neither
    /// "no domain" nor "standard rights".
    #[tokio::test]
    async fn unreadable_facts_are_not_guessed() {
        let seen = updates("{}").await;
        let computer = seen.last().unwrap().clone();
        let unknown = Some("Nie odczytano".to_owned());
        assert_eq!(
            computer,
            Computer {
                name: unknown.clone(),
                system: unknown.clone(),
                user: unknown.clone(),
                network: unknown,
                in_domain: false,
                admin: Some(Rights::Unknown),
                other_account: None,
            }
        );
    }
}
