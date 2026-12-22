//! Results of a scan without the names in them (PLAN.md section 9,
//! `--redact`), for a report that leaves the company.
//!
//! Names come from what is known about the computer and from the results
//! themselves: a check says which argument is a domain controller, a user
//! or a network. Then every name found is replaced everywhere, in
//! messages of Windows too.
//!
//! What stays, because without it the report would say nothing: names of
//! policies (GPO), programs and devices, versions, times and error codes.

use std::net::IpAddr;

use super::{Kind, KnownNames, Redactor};
use crate::locale::Catalog;
use crate::report::Facts;
use crate::{CheckResult, Text};

/// What this computer is called in a redacted scan.
pub const COMPUTER: &str = "PC-DOM-01";

/// Time servers that everybody uses say nothing about anybody.
const PUBLIC_HOSTS: [&str; 6] = [
    "windows.com",
    "ntp.org",
    "nist.gov",
    "google.com",
    "cloudflare.com",
    "msftconnecttest.com",
];
/// Names that are the same on every computer.
const COMMON: [&str; 22] = [
    "Default-First-Site-Name",
    "Computers",
    "Domain Controllers",
    "Users",
    "Public",
    "Default",
    "Default User",
    "All Users",
    "localhost",
    "WORKGROUP",
    "SYSTEM",
    "LOCAL SERVICE",
    "NETWORK SERVICE",
    "NT AUTHORITY",
    "ZARZĄDZANIE NT",
    "BUILTIN",
    "AzureAD",
    "krbtgt",
    "SYSVOL",
    "NETLOGON",
    "local",
    "USERNAME",
];

/// Goes through every text and value of a result.
pub(crate) trait Rewrite {
    fn argument(&mut self, name: &str, value: &mut String);
    /// The value of a detail; `label` is the key of its label.
    fn value(&mut self, label: &str, value: &mut String);

    fn text(&mut self, text: &mut Text) {
        // Shown as it is, so it may say anything: a report of a newer
        // version.
        if !Catalog::polish().contains(&text.key) {
            self.value("", &mut text.key);
        }
        for (name, value) in &mut text.args {
            // The key of another text, not a word from the computer.
            let is_key = value
                .split(',')
                .all(|part| Catalog::polish().contains(part.trim()));
            if !is_key {
                self.argument(name, value);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Redacted {
    pub computer: String,
    pub user: String,
    pub domain: Option<String>,
    pub notice: String,
    pub results: Vec<CheckResult>,
}

#[must_use]
pub fn redact_scan(facts: &Facts<'_>, results: &[&CheckResult]) -> Redacted {
    let mut results: Vec<CheckResult> = results.iter().map(|r| (*r).clone()).collect();
    let mut found = Found::default();
    found.names.hosts.push(facts.computer.to_owned());
    if let Some(domain) = facts.domain {
        found.domain(domain);
    }
    found.user(facts.user);
    // Twice: a host is told from a domain once the domains are known.
    for _ in 0..2 {
        for result in &mut results {
            result.rewrite(&mut found);
        }
    }

    let mut redactor = Redactor::new(found.names);
    let computer = redactor.whole(Kind::Host, facts.computer);
    let domain = facts.domain.map(|d| redactor.whole(Kind::Domain, d));
    let user = redactor.account(facts.user);
    let notice = redactor.redact_text(facts.notice);
    for result in &mut results {
        result.rewrite(&mut redactor);
    }
    Redacted {
        computer,
        user,
        domain,
        notice,
        results,
    }
}

/// Collects names, changes nothing.
#[derive(Default)]
struct Found {
    names: KnownNames,
}

fn has(list: &[String], name: &str) -> bool {
    list.iter().any(|n| n.to_lowercase() == name.to_lowercase())
}

fn is_common(name: &str) -> bool {
    COMMON.iter().any(|n| n.eq_ignore_ascii_case(name))
}

fn add(list: &mut Vec<String>, name: &str) {
    if !name.is_empty() && !is_common(name) && !has(list, name) {
        list.push(name.to_owned());
    }
}

impl Found {
    /// `firma.local`, and `firma` as in `DC=firma,DC=local`.
    fn domain(&mut self, name: &str) {
        let name = name.trim_matches('.');
        if name.parse::<IpAddr>().is_ok() || is_public(name) || has(&self.names.hosts, name) {
            return;
        }
        add(&mut self.names.domains, name);
        if let Some((first, _)) = name.split_once('.') {
            add(&mut self.names.domains, first);
        }
    }

    /// `fs01`, `fs01.firma.local`, `fs01:445`, `cifs/fs01.firma.local`.
    fn host(&mut self, name: &str) {
        let name = name.rsplit('/').next().unwrap_or(name);
        let name = match name.split_once(':') {
            Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
            _ => name,
        };
        let name = name.split('@').next().unwrap_or(name).trim_matches('.');
        let is_name = name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !is_name
            || name.parse::<IpAddr>().is_ok()
            || is_public(name)
            || has(&self.names.domains, name)
        {
            return;
        }
        match name.split_once('.') {
            Some((host, domain)) if domain.contains('.') || has(&self.names.domains, domain) => {
                self.domain(domain);
                add(&mut self.names.hosts, host);
            }
            _ => add(&mut self.names.hosts, name),
        }
    }

    /// `FIRMA\a.nowak`, `a.nowak@firma.local`, `a.nowak`, `FIRMA\PC$`.
    fn user(&mut self, account: &str) {
        let (domain, user) = match (account.split_once('\\'), account.split_once('@')) {
            (Some((domain, user)), _) | (None, Some((user, domain))) => (domain, user),
            _ => ("", account),
        };
        self.domain(domain);
        match user.strip_suffix('$') {
            Some(computer) => add(&mut self.names.hosts, computer),
            None => add(&mut self.names.users, user),
        }
    }

    /// Names in free text: `\\fs01\home$`, `C:\Users\a.nowak`,
    /// `dc01.firma.local`.
    fn free_text(&mut self, text: &str) {
        for (at, _) in text.match_indices("\\\\") {
            let host: String = text[at + 2..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            self.host(&host);
        }
        let lower = text.to_ascii_lowercase();
        for (at, found) in lower.match_indices(":\\users\\") {
            let user = text[at + found.len()..]
                .split(['\\', '/', '"', ';', ','])
                .next()
                .unwrap_or_default();
            add(&mut self.names.users, user.trim());
        }
        let words = text.split(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.')));
        for word in words {
            let word = word.trim_matches('.').to_lowercase();
            let host = self.names.domains.iter().find_map(|domain| {
                let host = word
                    .strip_suffix(&domain.to_lowercase())?
                    .strip_suffix('.')?;
                // "_ldap._tcp.dc._msdcs.firma.local" is a question to DNS.
                (domain.contains('.') && !host.contains('.')).then(|| host.to_owned())
            });
            if let Some(host) = host {
                add(&mut self.names.hosts, &host);
            }
        }
    }
}

fn is_public(host: &str) -> bool {
    let host = host.to_lowercase();
    PUBLIC_HOSTS
        .iter()
        .any(|public| host == *public || host.ends_with(&format!(".{public}")))
}

impl Rewrite for Found {
    fn argument(&mut self, name: &str, value: &mut String) {
        match name {
            "domain" | "realm" | "forest" | "namespace" => self.domain(value),
            "dc" | "server" | "target" | "proxy" => self.host(value),
            // In some texts the time of the policy of the user.
            "user" | "account" if !value.contains(' ') || value.contains('\\') => self.user(value),
            "site" | "dc_site" | "client_site" => add(&mut self.names.places, value),
            // "firma.local/Komputery/Księgowość"
            "ou" | "path" if !value.contains('\\') => {
                for unit in value.split('/').skip(1) {
                    add(&mut self.names.places, unit);
                }
            }
            _ => {}
        }
        self.free_text(value);
    }

    fn value(&mut self, label: &str, value: &mut String) {
        match label {
            "detail.domain_dns" | "detail.domain_netbios" => self.domain(value),
            "detail.computer_name" => self.host(value),
            _ => {}
        }
        self.free_text(value);
    }
}

impl Redactor {
    /// Replaces a value that is one name, however short.
    fn whole(&mut self, kind: Kind, name: &str) -> String {
        if name.is_empty() {
            return String::new();
        }
        self.stats.names += 1;
        self.substitute(kind, name)
    }

    fn account(&mut self, account: &str) -> String {
        if let Some((domain, user)) = account.split_once('\\') {
            let domain = self.redact_text(domain);
            return format!("{domain}\\{}", self.account(user));
        }
        if is_common(account) || account.contains(['@', '$']) {
            return self.redact_text(account);
        }
        self.whole(Kind::User, account)
    }
}

impl Rewrite for Redactor {
    fn argument(&mut self, name: &str, value: &mut String) {
        *value = match name {
            "user" | "account" if value.contains('\\') || has(&self.names.users, value) => {
                self.account(value)
            }
            // Networks of a domain have its name.
            "ssid" | "network" if !has(&self.names.domains, value) => {
                self.whole(Kind::Network, value)
            }
            _ => self.redact_text(value),
        };
    }

    fn value(&mut self, label: &str, value: &mut String) {
        *value = if matches!(
            label,
            "drivers.problems.tech.device_id" | "storage.health.tech.instance"
        ) {
            device_id(value)
        } else if has(&self.names.users, value) && label.ends_with(".user") {
            self.account(value)
        } else {
            self.redact_text(value)
        };
    }
}

/// `USB\VID_046D&PID_C52B\5&2C0F` → `USB\VID_046D&PID_C52B\REDACTED`: the
/// last part is often a serial number, and for Bluetooth the middle one
/// has the address of the device.
fn device_id(id: &str) -> String {
    let mut parts = id.splitn(3, '\\');
    let (Some(bus), Some(model)) = (parts.next(), parts.next()) else {
        return id.to_owned();
    };
    let model = if model.to_lowercase().starts_with("dev_") {
        "REDACTED"
    } else {
        model
    };
    match parts.next() {
        Some(_) => format!("{bus}\\{model}\\REDACTED"),
        None => format!("{bus}\\{model}"),
    }
}

#[cfg(test)]
mod tests {
    use super::super::find_leaks;
    use super::*;
    use crate::{Category, CheckId, Finding, Mode};

    fn facts<'a>(computer: &'a str, user: &'a str, domain: Option<&'a str>) -> Facts<'a> {
        Facts {
            computer,
            system: "",
            user,
            domain,
            notice: "",
            mode: Mode::ServiceDesk,
            time: "",
            planned: 1,
            redacted: false,
        }
    }

    fn check(summary: Text, findings: Vec<Finding>) -> CheckResult {
        CheckResult::evaluated(CheckId::new("a.b"), Category::Domain, summary, findings)
    }

    #[test]
    fn a_domain_computer() {
        let finding = Finding::fail(
            Text::new("Nowy tekst o fs01").arg("path", r"\\fs01\home$\a.nowak"),
            Text::new("w")
                .arg("description", r"C:\Users\j.kowalska\x, fs01, 10.1.2.3")
                .arg("account", "FIRMA\\PC-KSIEGOWA-07$"),
        )
        .tech(
            Text::new("gpo"),
            "Dyski sieciowe, \\\\firma.local\\SysVol\\x",
        )
        .tech(Text::new("s"), "S-1-5-21-111-222-333-1105");
        let results = [
            check(
                Text::new("domain.membership.summary")
                    .arg("domain", "firma.local")
                    .arg("ou", "firma.local/Komputery/Kadry"),
                vec![finding],
            )
            .detail(Text::new("detail.domain_netbios"), "FIRMA")
            .detail(
                Text::new("detail.ou").arg("path", "firma.local/Komputery/Kadry"),
                "OU=Kadry,OU=Komputery,DC=firma,DC=local",
            ),
            check(
                Text::new("x")
                    .arg("dc", "DC01.firma.local")
                    .arg("site", "Krakow")
                    .arg("server", "cifs/app7.firma.local")
                    .arg("state", "gpo.applied.state.applied")
                    .arg("user", "a.nowak"),
                vec![],
            )
            .detail(Text::new("d"), "DC01, Krakow, KRAKOW2"),
        ];
        let facts = facts("PC-KSIEGOWA-07", "FIRMA\\a.nowak", Some("firma.local"));
        let results: Vec<_> = results.iter().collect();
        let out = redact_scan(&facts, &results);
        assert_eq!(out.computer, COMPUTER);
        assert_eq!(out.user, "EXAMPLE2\\user01");
        assert_eq!(out.domain.as_deref(), Some("example.local"));

        let json = serde_json::to_string(&out.results).unwrap();
        let names = |list: &[&str]| list.iter().map(|n| (*n).to_owned()).collect();
        let secret = KnownNames {
            hosts: names(&["PC-KSIEGOWA-07", "dc01", "fs01", "app7"]),
            users: names(&["a.nowak", "j.kowalska"]),
            domains: names(&["firma.local", "firma"]),
            places: names(&["Kadry", "Komputery", "Krakow"]),
            ..KnownNames::default()
        };
        assert_eq!(find_leaks(&json, &secret), Vec::<String>::new(), "{json}");
        // Useful things and the keys of texts stay.
        for kept in [
            "Dyski sieciowe",
            "home$",
            "\"domain.membership.summary\"",
            "\"gpo.applied.state.applied\"",
            "KRAKOW2",
            "-1105",
        ] {
            assert!(json.contains(kept), "{kept}: {json}");
        }
        // The same computer has the same name everywhere.
        let dc = out.results[1].summary().get("dc").unwrap();
        let (dc, _) = dc.split_once('.').unwrap();
        assert!(out.results[1].details()[0].value.starts_with(dc));
        assert_ne!(dc, COMPUTER);
    }

    #[test]
    fn a_home_computer() {
        let results = [check(
            Text::new("net.wifi.summary")
                .arg("ssid", "Dom Nowakow")
                .arg("band", "net.wifi.band.5"),
            vec![],
        )
        .detail(Text::new("a").arg("server", "time.windows.com"), "adam")
        .detail(Text::new("b"), "D8-BB-C1-0A-1B-2C 192.168.1.20")
        .detail(
            Text::new("drivers.problems.tech.device_id"),
            r"USB\VID_046D&PID_C52B\5&2C0F",
        )
        .detail(
            Text::new("drivers.problems.tech.device_id"),
            r"BTHENUM\Dev_A1B2C3D4E5F6\7&1",
        )];
        // The account and the computer have the same name.
        let out = redact_scan(&facts("ADAM", "adam", None), &[&results[0]]);
        assert_eq!(
            (out.computer.as_str(), out.user.as_str()),
            (COMPUTER, "user01")
        );
        assert_eq!(out.domain, None);
        let result = &out.results[0];
        assert_eq!(result.summary().get("ssid"), Some("NETWORK-01"));
        let values: Vec<_> = result.details().iter().map(|d| d.value.as_str()).collect();
        assert_eq!(
            values,
            [
                COMPUTER,
                "00-00-00-00-00-00 192.0.2.1",
                r"USB\VID_046D&PID_C52B\REDACTED",
                r"BTHENUM\REDACTED\REDACTED"
            ]
        );
        assert_eq!(
            result.details()[0].label.get("server"),
            Some("time.windows.com")
        );
    }

    /// An account called like a part of a key must not break the texts.
    #[test]
    fn keys_of_texts_stay() {
        let result = check(
            Text::new("net.wifi.summary").arg("band", "net.basics.summary"),
            vec![],
        );
        let out = redact_scan(&facts("BASICS", "net", None), &[&result]);
        assert_eq!(out.results[0], result);
    }
}
