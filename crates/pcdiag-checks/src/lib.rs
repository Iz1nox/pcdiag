//! pcdiag check implementations: `home` (PLAN.md section 4) and
//! `domain` (section 5). One check per file.

use pcdiag_core::{DuplicateCheck, Registry};

mod common;
pub mod domain;
pub mod followup;
pub mod gpo;
pub mod home;

/// Registers every check, in the order they are listed in the plan.
///
/// # Errors
/// A duplicate id, which is a programming error caught by tests.
pub fn register_all(registry: &mut Registry) -> Result<(), DuplicateCheck> {
    registry.register(home::sys_info::SysInfo)?;
    registry.register(home::sys_uptime::SysUptime)?;
    registry.register(home::sys_pending_reboot::SysPendingReboot)?;
    registry.register(home::storage_free_space::StorageFreeSpace)?;
    registry.register(home::storage_health::StorageHealth)?;
    registry.register(home::mem_pressure::MemPressure)?;
    registry.register(home::startup_programs::StartupPrograms)?;
    registry.register(home::security_defender::SecurityDefender)?;
    registry.register(home::security_firewall::SecurityFirewall)?;
    registry.register(home::updates_status::UpdatesStatus)?;
    registry.register(home::stability_crashes::StabilityCrashes)?;
    registry.register(home::stability_app_crashes::StabilityAppCrashes)?;
    registry.register(home::drivers_problems::DriversProblems)?;
    registry.register(home::net_basics::NetBasics)?;
    registry.register(home::net_wifi::NetWifi)?;
    registry.register(home::power_battery::PowerBattery)?;
    registry.register(home::time_sync::TimeSync)?;
    registry.register(home::integrity_hint::IntegrityHint)?;
    registry.register(domain::membership::DomainMembership)?;
    registry.register(domain::dc_discovery::DcDiscovery)?;
    registry.register(domain::dns_srv::DnsSrv)?;
    registry.register(domain::secure_channel::SecureChannelCheck)?;
    registry.register(domain::time_skew::TimeSkew)?;
    registry.register(domain::kerberos::Kerberos)?;
    registry.register(domain::ldap_bind::LdapBind)?;
    registry.register(domain::ports::DcPorts)?;
    registry.register(domain::network_profile::NetworkProfile)?;
    registry.register(domain::sysvol::Sysvol)?;
    registry.register(gpo::last_apply::LastApply)?;
    registry.register(gpo::errors::GpoErrors)?;
    registry.register(gpo::applied::Applied)?;
    registry.register(gpo::cse_failures::CseFailures)?;
    registry.register(gpo::slow_link::SlowLink)?;
    registry.register(gpo::duration::Duration)?;
    registry.register(gpo::gpt_access::GptAccess)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_checks_register_without_duplicates() {
        let mut registry = Registry::new();
        register_all(&mut registry).unwrap();
        assert!(!registry.all().is_empty());
    }

    /// A computer name has at most 15 characters (NetBIOS): Windows cuts a
    /// longer one when joining a domain, so a fixture with one describes a
    /// computer that cannot exist (the mockups' `PC-KSIEGOWOSC-07` did).
    #[test]
    fn fixture_computer_names_fit_netbios() {
        fn walk(value: &serde_json::Value, file: &str, bad: &mut Vec<String>) {
            match value {
                serde_json::Value::Object(map) => {
                    for (k, v) in map {
                        if k == "computer_name"
                            && v.as_str().is_some_and(|n| n.chars().count() > 15)
                        {
                            bad.push(format!("{file}: {v}"));
                        }
                        walk(v, file, bad);
                    }
                }
                serde_json::Value::Array(items) => {
                    for v in items {
                        walk(v, file, bad);
                    }
                }
                _ => {}
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
        let mut bad = Vec::new();
        let mut seen = 0;
        for dir in std::fs::read_dir(&root).unwrap() {
            let dir = dir.unwrap().path();
            if !dir.is_dir() {
                continue;
            }
            for file in std::fs::read_dir(dir).unwrap() {
                let path = file.unwrap().path();
                if path.extension().is_some_and(|e| e == "json") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
                    walk(&json, &path.display().to_string(), &mut bad);
                    seen += 1;
                }
            }
        }
        assert!(seen > 10, "fixtures not found in {}", root.display());
        assert!(bad.is_empty(), "{bad:?}");
    }

    /// The healthy lab fixture: every domain check is OK on it, so a check
    /// that misreads a field (or a fixture edit for one check that breaks
    /// another) shows up here.
    #[tokio::test]
    async fn healthy_domain_passes_every_domain_check() {
        use pcdiag_core::mock::MockMachine;
        use pcdiag_core::{Category, Ctx, Environment, Status};

        let mut registry = Registry::new();
        register_all(&mut registry).unwrap();
        let machine =
            MockMachine::from_json(include_str!("../../../fixtures/domain/dc_ok.json")).unwrap();
        let ctx = Ctx::new(
            Environment {
                domain: Some("firma.local".into()),
                ..Environment::default()
            },
            machine.probes(),
        );
        let mut ran = 0;
        for check in registry.all() {
            if check.category() != Category::Domain {
                continue;
            }
            let result = check.run(&ctx).await;
            assert_eq!(
                result.status(),
                Status::Ok,
                "{}: {:?} {:?}",
                check.id(),
                result.summary(),
                result.findings()
            );
            ran += 1;
        }
        assert_eq!(ran, 10, "PLAN.md section 5.1 has 10 domain checks");
    }

    /// The lab client after gpupdate: every GPO check is OK on it.
    #[tokio::test]
    async fn healthy_lab_passes_every_gpo_check() {
        use pcdiag_core::mock::MockMachine;
        use pcdiag_core::{Category, Ctx, Environment, Status};

        let mut registry = Registry::new();
        register_all(&mut registry).unwrap();
        let machine =
            MockMachine::from_json(include_str!("../../../fixtures/gpo/lab_ok.json")).unwrap();
        let ctx = Ctx::new(
            Environment {
                domain: Some("firma.local".into()),
                ..Environment::default()
            },
            machine.probes(),
        );
        let mut ran = 0;
        for check in registry.all() {
            if check.category() != Category::Gpo {
                continue;
            }
            let result = check.run(&ctx).await;
            assert_eq!(
                result.status(),
                Status::Ok,
                "{}: {:?} {:?}",
                check.id(),
                result.summary(),
                result.findings()
            );
            ran += 1;
        }
        assert_eq!(ran, 7, "PLAN.md section 5.2 has 7 GPO checks");
    }

    /// Texts that send the reader to another test ("zobacz test „Błędy
    /// zasad grupy”") name a test that exists, by its title.
    #[test]
    fn referenced_tests_exist() {
        use pcdiag_core::locale::Catalog;

        let catalog = Catalog::polish();
        let mut registry = Registry::new();
        register_all(&mut registry).unwrap();
        let titles: Vec<String> = registry
            .all()
            .iter()
            .map(|c| catalog.render(&c.title()))
            .collect();
        let source = include_str!("../../pcdiag-core/locales/pl.txt");
        let mut missing = Vec::new();
        let mut seen = 0;
        for line in source.lines().filter(|l| !l.starts_with('#')) {
            for marker in ["test „", "testu „", "testów „", "testy „", "teście „"] {
                let mut rest = line;
                while let Some(at) = rest.find(marker) {
                    rest = &rest[at + marker.len()..];
                    // „A”, „B” i „C”: every name in the list.
                    while let Some(end) = rest.find('”') {
                        let name = &rest[..end];
                        seen += 1;
                        if !titles.iter().any(|t| t == name) {
                            missing.push(format!("{name} ({line})"));
                        }
                        rest = &rest[end + '”'.len_utf8()..];
                        let next = rest.trim_start_matches([',', ' ']).trim_start_matches("i ");
                        if !next.starts_with('„') {
                            break;
                        }
                        rest = &next['„'.len_utf8()..];
                    }
                }
            }
        }
        assert!(seen >= 5, "only {seen} references found");
        assert!(missing.is_empty(), "{missing:#?}");
    }

    /// Every check on every fixture, at home, in a domain, elevated and
    /// offline: each text it produces has a Polish template, and carries
    /// the arguments the template needs.
    #[tokio::test]
    async fn every_text_has_a_polish_template() {
        use pcdiag_core::locale::{Catalog, texts};
        use pcdiag_core::mock::MockMachine;
        use pcdiag_core::{Ctx, Environment, Text, gate};

        let catalog = Catalog::polish();
        let mut registry = Registry::new();
        register_all(&mut registry).unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
        let mut fixtures = Vec::new();
        for dir in std::fs::read_dir(&root).unwrap() {
            let dir = dir.unwrap().path();
            if dir.is_dir() {
                for file in std::fs::read_dir(dir).unwrap() {
                    fixtures.push(file.unwrap().path());
                }
            }
        }
        assert!(
            fixtures.len() > 10,
            "fixtures not found in {}",
            root.display()
        );

        let envs = [
            Environment::default(),
            Environment {
                domain: Some("firma.local".into()),
                is_admin: true,
                ..Environment::default()
            },
            Environment {
                offline: true,
                ..Environment::default()
            },
        ];
        let mut problems = Vec::new();
        let mut check_text = |text: &Text, origin: &str| {
            if !catalog.contains(&text.key) {
                problems.push(format!("{origin}: no template for {}", text.key));
                return;
            }
            for arg in catalog.required_args(&text.key) {
                if text.get(&arg).is_none() {
                    problems.push(format!("{origin}: {} lacks argument {arg}", text.key));
                }
            }
            for arg in catalog.key_args(&text.key) {
                // Required arguments were checked above; one left out
                // inside `[...]` is not shown at all.
                let Some(value) = text.get(&arg) else {
                    continue;
                };
                for inner in value.split(',') {
                    let inner = inner.trim();
                    if !catalog.contains(inner) {
                        problems.push(format!(
                            "{origin}: {} argument {arg} names no text: {inner}",
                            text.key
                        ));
                    } else if !catalog.required_args(inner).is_empty() {
                        // A key used as an argument is rendered without
                        // arguments of its own.
                        problems.push(format!(
                            "{origin}: {} argument {arg} names a text with placeholders: {inner}",
                            text.key
                        ));
                    }
                }
            }
        };
        let mut seen = 0;
        for check in registry.all() {
            check_text(&check.title(), check.id().as_str());
            for env in &envs {
                if let Some(skipped) = gate(check.as_ref(), env) {
                    check_text(skipped.summary(), check.id().as_str());
                    continue;
                }
                for path in &fixtures {
                    let json = std::fs::read_to_string(path).unwrap();
                    let machine = MockMachine::from_json(&json).unwrap();
                    let result = check.run(&Ctx::new(env.clone(), machine.probes())).await;
                    let origin = format!("{} on {}", check.id().as_str(), path.display());
                    for text in texts(&result) {
                        check_text(text, &origin);
                        seen += 1;
                    }
                }
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        assert!(seen > 100, "only {seen} texts checked");
    }
}
