//! Anonymisation of fixtures and reports (PLAN.md sections 9 and 11).
//!
//! Replacements are consistent: the same value always gets the same
//! substitute within one [`Redactor`], so relations survive (the gateway
//! in one place is the gateway in another).
//!
//! - known host, user and domain names → `PC-DOM-01`, `user01`,
//!   `example.local` (then `-02`, `02`, `example2.local`...);
//! - domain SIDs → `S-1-5-21-1000-1000-1000-<RID>` (RID kept: 500 is
//!   still the administrator);
//! - IPv4: private → `192.0.2.x`, public → `198.51.100.x`; IPv6:
//!   link-local → `fe80::x`, others → `2001:db8::x`;
//! - MAC addresses → zeros; values of serial-number fields → `REDACTED`.
//!
//! Addresses that identify nobody stay: loopback, unspecified,
//! broadcast, the documentation ranges and well-known public constants
//! such as Microsoft's NCSI answer.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use serde_json::Value;

pub mod scan;

/// Public addresses that are constants of Windows or the Internet, not
/// facts about a machine.
const WELL_KNOWN_V4: [Ipv4Addr; 1] = [
    Ipv4Addr::new(131, 107, 255, 255), // dns.msftncsi.com (NCSI)
];

/// JSON fields whose whole value is a serial number or a hardware id.
const SERIAL_FIELDS: [&str; 6] = [
    "serialnumber",
    "serial_number",
    "serial",
    "uuid",
    "identifyingnumber",
    "productid",
];

/// Names of this machine to replace, e.g. from `COMPUTERNAME`,
/// `USERNAME`, `USERDNSDOMAIN` and `USERDOMAIN`.
#[derive(Debug, Clone, Default)]
pub struct KnownNames {
    pub hosts: Vec<String>,
    pub users: Vec<String>,
    pub domains: Vec<String>,
    /// Wi-Fi and Windows names of networks.
    pub networks: Vec<String>,
    /// AD sites and organizational units.
    pub places: Vec<String>,
}

impl KnownNames {
    /// Names of the current machine and account from the environment.
    #[must_use]
    pub fn from_env() -> Self {
        let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
        Self {
            hosts: var("COMPUTERNAME").into_iter().collect(),
            users: var("USERNAME").into_iter().collect(),
            domains: [var("USERDNSDOMAIN"), var("USERDOMAIN")]
                .into_iter()
                .flatten()
                // Outside a domain USERDOMAIN is the computer name.
                .filter(|d| Some(d) != var("COMPUTERNAME").as_ref())
                .collect(),
            ..Self::default()
        }
    }

    /// Every name with its kind, longest first, so `firma.local` is
    /// replaced before `firma`. Names under 3 characters are ignored:
    /// they would match inside ordinary words.
    fn all(&self) -> Vec<(Kind, &str)> {
        let mut all: Vec<(Kind, &str)> = [
            (Kind::Host, &self.hosts),
            (Kind::User, &self.users),
            (Kind::Domain, &self.domains),
            (Kind::Network, &self.networks),
            (Kind::Place, &self.places),
        ]
        .into_iter()
        .flat_map(|(kind, names)| names.iter().map(move |n| (kind, n.as_str())))
        .filter(|(_, n)| n.chars().count() >= 3)
        .collect();
        all.sort_by_key(|(_, n)| std::cmp::Reverse(n.len()));
        all
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Host,
    User,
    Domain,
    Network,
    Place,
    Sid,
    Private4,
    Public4,
    LinkLocal6,
    Global6,
}

/// Counts of what was replaced, for the summary of `redact-fixture`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub names: usize,
    pub sids: usize,
    pub ips: usize,
    pub macs: usize,
    pub serials: usize,
}

#[derive(Debug, Default)]
pub struct Redactor {
    names: KnownNames,
    map: HashMap<(Kind, String), String>,
    next: HashMap<Kind, u32>,
    pub stats: Stats,
}

impl Redactor {
    #[must_use]
    pub fn new(names: KnownNames) -> Self {
        Self {
            names,
            ..Self::default()
        }
    }

    /// Same input, same substitute; a new input gets the next number.
    fn substitute(&mut self, kind: Kind, original: &str) -> String {
        let key = (kind, original.to_lowercase());
        if let Some(s) = self.map.get(&key) {
            return s.clone();
        }
        let n = self.next.entry(kind).or_insert(0);
        *n += 1;
        let n = *n;
        let s = match kind {
            Kind::Host => format!("PC-DOM-{n:02}"),
            Kind::User => format!("user{n:02}"),
            Kind::Domain if original.contains('.') => {
                if n == 1 {
                    "example.local".to_owned()
                } else {
                    format!("example{n}.local")
                }
            }
            Kind::Domain => {
                if n == 1 {
                    "EXAMPLE".to_owned()
                } else {
                    format!("EXAMPLE{n}")
                }
            }
            Kind::Network => format!("NETWORK-{n:02}"),
            Kind::Place => format!("SITE-{n:02}"),
            Kind::Sid => format!("{n}000-{n}000-{n}000"),
            Kind::Private4 => format!("192.0.2.{}", n.min(254)),
            Kind::Public4 => format!("198.51.100.{}", n.min(254)),
            Kind::LinkLocal6 => format!("fe80::{n:x}"),
            Kind::Global6 => format!("2001:db8::{n:x}"),
        };
        self.map.insert(key, s.clone());
        s
    }

    /// Redacts a JSON document: every string and object key, and the
    /// whole value of serial-number fields.
    pub fn redact_json(&mut self, value: &mut Value) {
        match value {
            Value::String(s) => *s = self.redact_text(s),
            Value::Array(items) => items.iter_mut().for_each(|v| self.redact_json(v)),
            Value::Object(map) => {
                let old = std::mem::take(map);
                for (key, mut v) in old {
                    if SERIAL_FIELDS.contains(&key.to_lowercase().as_str()) && !v.is_null() {
                        v = Value::String("REDACTED".to_owned());
                        self.stats.serials += 1;
                    } else {
                        self.redact_json(&mut v);
                    }
                    let key = self.redact_text(&key);
                    map.insert(key, v);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Redacts names, SIDs, MACs and IP addresses in free text.
    pub fn redact_text(&mut self, text: &str) -> String {
        let text = self.redact_names(text);
        let text = self.redact_sids(&text);
        self.redact_tokens(&text)
    }

    fn redact_names(&mut self, text: &str) -> String {
        let names: Vec<(Kind, String)> = self
            .names
            .all()
            .into_iter()
            .map(|(k, n)| (k, n.to_owned()))
            .collect();
        let mut text = text.to_owned();
        for (kind, name) in names {
            let mut out = String::with_capacity(text.len());
            let mut rest = text.as_str();
            while let Some(at) = find_word(rest, &name) {
                out.push_str(&rest[..at]);
                let found = &rest[at..at + name.len()];
                let kind = if kind == Kind::Host && self.is_also_user(found) {
                    host_or_user(&out)
                } else {
                    kind
                };
                out.push_str(&self.substitute(kind, found));
                self.stats.names += 1;
                rest = &rest[at + name.len()..];
            }
            out.push_str(rest);
            text = out;
        }
        text
    }

    fn is_also_user(&self, name: &str) -> bool {
        self.names
            .users
            .iter()
            .any(|u| u.eq_ignore_ascii_case(name))
    }

    fn redact_sids(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(sid) = find_domain_sid(rest) {
            out.push_str(&rest[..sid.start]);
            let domain = &rest[sid.domain.clone()];
            let replacement = self.substitute(Kind::Sid, domain);
            out.push_str("S-1-5-21-");
            out.push_str(&replacement);
            out.push_str(&rest[sid.domain.end..sid.end]);
            self.stats.sids += 1;
            rest = &rest[sid.end..];
        }
        out.push_str(rest);
        out
    }

    /// IP addresses and MACs: runs of hex digits, dots, colons and dashes.
    fn redact_tokens(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for token in tokens(text) {
            match token {
                Token::Other(s) => out.push_str(s),
                Token::Candidate(s) => out.push_str(&self.redact_candidate(s)),
            }
        }
        out
    }

    fn redact_candidate(&mut self, s: &str) -> String {
        if is_mac(s) {
            if s.chars().any(|c| c.is_ascii_hexdigit() && c != '0') {
                self.stats.macs += 1;
            }
            let sep = if s.contains(':') { ':' } else { '-' };
            return ["00"; 6].join(&sep.to_string());
        }
        // An address may carry a port or a prefix: 192.168.1.10:3128.
        let (addr, suffix) = split_suffix(s);
        let Ok(ip) = addr.parse::<IpAddr>() else {
            return s.to_owned();
        };
        let Some(kind) = classify(ip) else {
            return s.to_owned();
        };
        self.stats.ips += 1;
        format!("{}{suffix}", self.substitute(kind, addr))
    }
}

/// For a name that is both the computer and the account: the account
/// right after a single path separator (`HOST\\user`, `C:\\Users\\user`),
/// the computer after two (`\\\\HOST\\share`) and anywhere else.
fn host_or_user(before: &str) -> Kind {
    let mut tail = before.chars().rev();
    match (tail.next(), tail.next()) {
        (Some('\\' | '/'), Some('\\' | '/')) => Kind::Host,
        (Some('\\' | '/'), _) => Kind::User,
        _ => Kind::Host,
    }
}

/// What redaction would change: real SIDs, MACs, addresses and the
/// given names. Used by the `fixtures_are_redacted` guard.
#[must_use]
pub fn find_leaks(text: &str, names: &KnownNames) -> Vec<String> {
    let mut leaks = Vec::new();
    for (_, name) in names.all() {
        if find_word(text, name).is_some() {
            leaks.push(format!("name {name}"));
        }
    }
    let mut rest = text;
    while let Some(sid) = find_domain_sid(rest) {
        let domain = &rest[sid.domain.clone()];
        let ours = domain.split('-').all(|part| {
            part.len() == 4
                && part.ends_with("000")
                && part.starts_with(|c: char| c.is_ascii_digit())
        });
        if !ours {
            leaks.push(format!("SID {}", &rest[sid.start..sid.end]));
        }
        rest = &rest[sid.end..];
    }
    for token in tokens(text) {
        let Token::Candidate(s) = token else { continue };
        if is_mac(s) {
            if s.chars().any(|c| c.is_ascii_hexdigit() && c != '0') {
                leaks.push(format!("MAC {s}"));
            }
            continue;
        }
        let (addr, _) = split_suffix(s);
        if let Ok(ip) = addr.parse::<IpAddr>()
            && classify(ip).is_some()
        {
            leaks.push(format!("IP {addr}"));
        }
    }
    leaks
}

/// The substitute kind of an address, or `None` when it identifies
/// nobody and stays.
fn classify(ip: IpAddr) -> Option<Kind> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let documentation = matches!(o, [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]);
            if v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || documentation
                || WELL_KNOWN_V4.contains(&v4)
                // APIPA is chosen at random per boot, and the range itself
                // is the diagnosis ("no DHCP"); test values look alike.
                || v4.is_link_local()
            {
                None
            } else if v4.is_private() || o[0] == 100 && (64..128).contains(&o[1]) {
                Some(Kind::Private4)
            } else {
                Some(Kind::Public4)
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let small_suffix = s[1..7].iter().all(|x| *x == 0);
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || s[..2] == [0x2001, 0xdb8]
            {
                None
            } else if s[0] & 0xffc0 == 0xfe80 {
                // fe80::1-style addresses are written by hand, not by SLAAC.
                (!small_suffix).then_some(Kind::LinkLocal6)
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                classify(IpAddr::V4(v4))
            } else {
                Some(Kind::Global6)
            }
        }
    }
}

/// `192.0.2.1:8080` → (`192.0.2.1`, `:8080`); `10.0.0.0/8` → (`10.0.0.0`, `/8`).
/// IPv6 keeps its colons; a trailing dot of a sentence is not part of it.
fn split_suffix(s: &str) -> (&str, &str) {
    let s_trim = s.trim_end_matches('.');
    let cut = if s_trim.matches(':').count() == 1 && s_trim.contains('.') {
        s_trim.find(':')
    } else {
        None
    };
    match cut {
        Some(i) => (&s_trim[..i], &s[i..]),
        None => (s_trim, &s[s_trim.len()..]),
    }
}

fn is_mac(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    let sep = bytes[2];
    (sep == b':' || sep == b'-')
        && bytes.chunks(3).all(|c| {
            c[0].is_ascii_hexdigit() && c[1].is_ascii_hexdigit() && (c.len() == 2 || c[2] == sep)
        })
}

enum Token<'a> {
    Other(&'a str),
    Candidate(&'a str),
}

/// Splits text into runs that may be an address (hex digits, `.`, `:`,
/// `-`, `/`) and everything else. A run glued to letters (`v10.0.0.1x`)
/// is not a candidate: it is part of a word.
fn tokens(text: &str) -> Vec<Token<'_>> {
    let is_part = |c: char| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '-' | '/');
    let mut out = Vec::new();
    let mut push = |start: usize, end: usize, run: bool| {
        // "IP:192.0.2.1", "MAC-D8-BB-...": the run is glued to a label on
        // the left (and may even start with its hex letters). The address,
        // if any, starts after a separator.
        let glued_left = text[..start]
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric);
        let glued_right = text[end..]
            .chars()
            .next()
            .is_some_and(char::is_alphanumeric);
        if run && glued_left && !glued_right {
            let piece = &text[start..end];
            let address_at = piece.char_indices().find_map(|(k, c)| {
                let rest = &piece[k + 1..];
                let is_address = matches!(c, '.' | '-' | '/' | ':')
                    && !rest.starts_with(':')
                    && (is_mac(rest) || split_suffix(rest).0.parse::<IpAddr>().is_ok());
                is_address.then_some(k + 1)
            });
            if let Some(k) = address_at {
                out.push(Token::Other(&piece[..k]));
                out.push(Token::Candidate(&piece[k..]));
                return;
            }
        }
        if end == start {
            return;
        }
        let glued = run
            && (text[..start]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
                || text[end..]
                    .chars()
                    .next()
                    .is_some_and(char::is_alphanumeric));
        let piece = &text[start..end];
        out.push(if run && !glued {
            Token::Candidate(piece)
        } else {
            Token::Other(piece)
        });
    };
    let mut start = 0;
    let mut in_run = false;
    for (i, c) in text.char_indices() {
        if is_part(c) != in_run {
            push(start, i, in_run);
            start = i;
            in_run = !in_run;
        }
    }
    push(start, text.len(), in_run);
    out
}

/// Byte offset of `word` in `text`, case-insensitive, not inside a
/// longer word (letters and digits on both sides are boundaries).
fn find_word(text: &str, word: &str) -> Option<usize> {
    let lower_text = text.to_lowercase();
    let lower_word = word.to_lowercase();
    // Byte offsets only line up when lowercasing kept the lengths.
    if lower_text.len() != text.len() || lower_word.len() != word.len() {
        return None;
    }
    let mut from = 0;
    while let Some(pos) = lower_text[from..].find(&lower_word) {
        let at = from + pos;
        let end = at + word.len();
        let before = text[..at].chars().next_back();
        let after = text[end..].chars().next();
        if !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric) {
            return Some(at);
        }
        from = at + lower_word.len().max(1);
    }
    None
}

struct SidMatch {
    start: usize,
    /// The three sub-authorities after `S-1-5-21-`.
    domain: std::ops::Range<usize>,
    end: usize,
}

/// `S-1-5-21-a-b-c[-RID]`, case-insensitive `S`.
fn find_domain_sid(text: &str) -> Option<SidMatch> {
    let mut from = 0;
    while let Some(pos) = text[from..].find("-1-5-21-") {
        let dash = from + pos;
        from = dash + 1;
        if dash == 0 || !text[..dash].ends_with(['S', 's']) {
            continue;
        }
        let start = dash - 1;
        let body_start = dash + "-1-5-21-".len();
        let mut parts = Vec::new();
        let mut at = body_start;
        loop {
            let digits = text[at..].chars().take_while(char::is_ascii_digit).count();
            if digits == 0 {
                break;
            }
            parts.push(at..at + digits);
            at += digits;
            if parts.len() < 4
                && text[at..].starts_with('-')
                && text[at + 1..].starts_with(|c: char| c.is_ascii_digit())
            {
                at += 1;
            } else {
                break;
            }
        }
        if parts.len() >= 3 {
            return Some(SidMatch {
                start,
                domain: parts[0].start..parts[2].end,
                end: parts.last().map_or(at, |p| p.end),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> KnownNames {
        KnownNames {
            hosts: vec!["DESKTOP-AB12CD".into()],
            users: vec!["jkowalski".into()],
            domains: vec!["corp.contoso.com".into(), "CONTOSO".into()],
            ..KnownNames::default()
        }
    }

    #[test]
    fn names_are_replaced_consistently_and_as_words() {
        let mut r = Redactor::new(names());
        let out = r.redact_text(
            r"DESKTOP-AB12CD\jkowalski logged on to corp.contoso.com (CONTOSO); C:\Users\JKowalski; jkowalski2 stays",
        );
        assert_eq!(
            out,
            r"PC-DOM-01\user01 logged on to example.local (EXAMPLE2); C:\Users\user01; jkowalski2 stays"
        );
        assert_eq!(r.stats.names, 5);
    }

    /// Home computers often have the account name as the computer name.
    /// After a single backslash or slash it is the account (`HOST\\user`,
    /// `C:\\Users\\user`); after two (UNC) and elsewhere the computer.
    #[test]
    fn same_name_for_computer_and_account() {
        let names = KnownNames {
            hosts: vec!["JANEK".into()],
            users: vec!["janek".into()],
            ..KnownNames::default()
        };
        let mut r = Redactor::new(names);
        assert_eq!(
            r.redact_text(r"JANEK\janek, C:\Users\Janek, host JANEK, //janek/share, \\JANEK\c$"),
            r"PC-DOM-01\user01, C:\Users\user01, host PC-DOM-01, //PC-DOM-01/share, \\PC-DOM-01\c$"
        );
    }

    #[test]
    fn sids_keep_their_rid() {
        let mut r = Redactor::new(KnownNames::default());
        let text = "S-1-5-21-3623811015-3361044348-30300820-1013 and S-1-5-21-3623811015-3361044348-30300820-500, \
                    other S-1-5-21-1-2-3-512, well-known S-1-5-18 and S-1-5-32-544";
        assert_eq!(
            r.redact_text(text),
            "S-1-5-21-1000-1000-1000-1013 and S-1-5-21-1000-1000-1000-500, \
             other S-1-5-21-2000-2000-2000-512, well-known S-1-5-18 and S-1-5-32-544"
        );
        assert!(find_leaks(&r.redact_text(text), &KnownNames::default()).is_empty());
        assert_eq!(find_leaks(text, &KnownNames::default()).len(), 3);
    }

    #[test]
    fn addresses() {
        let mut r = Redactor::new(KnownNames::default());
        let text = "ip 192.168.100.199 gw 192.168.100.1, dns 192.168.100.1. vpn 10.2.0.2:3128 \
                    public 8.8.8.8, ncsi 131.107.255.255, lo 127.0.0.1, doc 192.0.2.7, apipa 169.254.3.4, \
                    v6 2a02:a311:1:2::5 fe80::1c2d:3e4f:5a6b:7c8d%12 fe80::1 ::1, version 10.0.26300.1";
        assert_eq!(
            r.redact_text(text),
            "ip 192.0.2.1 gw 192.0.2.2, dns 192.0.2.2. vpn 192.0.2.3:3128 \
             public 198.51.100.1, ncsi 131.107.255.255, lo 127.0.0.1, doc 192.0.2.7, apipa 169.254.3.4, \
             v6 2001:db8::1 fe80::1%12 fe80::1 ::1, version 10.0.26300.1"
        );
        assert_eq!(r.stats.ips, 7);
    }

    #[test]
    fn addresses_after_a_label() {
        let mut r = Redactor::new(KnownNames::default());
        assert_eq!(
            r.redact_text("IP:192.168.1.1 gw=192.168.1.254 MAC-D8-BB-C1-0A-1B-2C"),
            "IP:192.0.2.1 gw=192.0.2.2 MAC-00-00-00-00-00-00"
        );
        assert_eq!(
            find_leaks("IP:172.16.0.9", &KnownNames::default()),
            ["IP 172.16.0.9"]
        );
    }

    #[test]
    fn macs_become_zeros() {
        let mut r = Redactor::new(KnownNames::default());
        assert_eq!(
            r.redact_text("mac D8-BB-C1-0A-1B-2C or d8:bb:c1:0a:1b:2c, time 12:30:15"),
            "mac 00-00-00-00-00-00 or 00:00:00:00:00:00, time 12:30:15"
        );
        assert_eq!(
            find_leaks("00-00-00-00-00-00", &KnownNames::default()),
            Vec::<String>::new()
        );
        assert_eq!(
            find_leaks("D8-BB-C1-0A-1B-2C", &KnownNames::default()).len(),
            1
        );
    }

    #[test]
    fn json_strings_keys_and_serials() {
        let mut r = Redactor::new(names());
        let mut doc: Value = serde_json::from_str(
            r#"{"DESKTOP-AB12CD": {"SerialNumber": "PF3ABCDE", "UUID": "4C4C4544-0042",
                "addresses": ["192.168.1.20"], "size": 1024, "empty": null}}"#,
        )
        .unwrap();
        r.redact_json(&mut doc);
        assert_eq!(
            doc,
            serde_json::json!({"PC-DOM-01": {"SerialNumber": "REDACTED", "UUID": "REDACTED",
                "addresses": ["192.0.2.1"], "size": 1024, "empty": null}})
        );
        assert_eq!(r.stats.serials, 2);
    }

    #[test]
    fn leaks_report_names_and_addresses() {
        let leaks = find_leaks(
            "host DESKTOP-AB12CD at 172.16.5.4, doc 198.51.100.9",
            &names(),
        );
        assert_eq!(leaks, ["name DESKTOP-AB12CD", "IP 172.16.5.4"]);
        // After redaction nothing is left.
        let mut r = Redactor::new(names());
        let clean = r.redact_text("host DESKTOP-AB12CD at 172.16.5.4, doc 198.51.100.9");
        assert!(find_leaks(&clean, &names()).is_empty(), "{clean}");
    }
}
