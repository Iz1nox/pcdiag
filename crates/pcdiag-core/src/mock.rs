//! Mock machine for tests: answers every probe from a JSON fixture and
//! records each call (feature `test-support`).
//!
//! A call with no matching fixture entry fails loudly with
//! `ProbeError::Other("mock: no fixture for ...")`, so a test never passes
//! because of data that silently was not there.
//!
//! Fixture format (every section is optional):
//!
//! ```json
//! {
//!   "system": { "computer_name": "PC-DOM-01", "elevated": false,
//!               "computer_object_dn": {"error": {"kind": "timeout"}},
//!               "join": {"status": "workgroup", "name": "WORKGROUP"},
//!               "domain_dns_name": null,
//!               "user_sid": "S-1-5-21-1000-1000-1000-1101",
//!               "account_name": "FIRMA\\a.nowak",
//!               "session_user": "FIRMA\\a.nowak" },
//!   "wmi": [ { "namespace": "root\\cimv2",
//!              "query": "SELECT * FROM Win32_LogicalDisk",
//!              "rows": [ {"DeviceID": "C:", "Size": "128034676736"} ] } ],
//!   "registry": [ { "hive": "HKLM", "path": "SOFTWARE\\X",
//!                   "values": {"Name": {"dword": 1}}, "subkeys": ["A"] } ],
//!   "net": { "adapters": [], "ping": [], "dns": [], "tcp": [], "http": [],
//!            "wifi": [ { "description": "Example Wi-Fi", "link": null } ],
//!            "sntp": [ { "addr": "192.168.1.10",
//!                        "reply": {"offset_ms": -120, "delay_ms": 3, "stratum": 3} } ] },
//!   "events": [ { "log": "System", "provider": "Microsoft-Windows-Kernel-Power",
//!                 "id": 41, "time": "2026-12-01T10:00:00Z",
//!                 "data": {"BugcheckCode": "0"} } ]
//! }
//! ```
//!
//! The `fs` section: known folders, directories (`null` = does not
//! exist) and files given as text (`null` = does not exist); paths match
//! regardless of case:
//!
//! ```json
//! "fs": { "folders": {"windows": "C:\\Windows"},
//!         "dirs": {"C:\\Windows\\Minidump": [{"name": "x.dmp", "size": 1, "modified": 0}]},
//!         "files": {"C:\\Windows\\Logs\\CBS\\CBS.log": {"text": "..."}} }
//! ```
//!
//! Events are filtered like the real probe does (log, IDs, providers,
//! time, newest first). A fixture without an `"events"` section fails
//! event queries loudly; `"events": []` means an empty log.
//! `"event_errors": {"<log>": {"kind": "access_denied"}}` makes every
//! query of that log fail, as the Group Policy Operational log does
//! for a user who is not an administrator.
//!
//! ```text
//! ```

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use crate::probe::{
    Adapter, DcInfo, DnsRecordType, DomainProbe, Event, EventFilter, EventLogProbe, FileEntry,
    Folder, FsProbe, Hive, HttpResponse, JoinStatus, KerberosTicket, LdapOutcome, NetProbe,
    ProbeError, ProbeResult, Probes, RegValue, RegistryProbe, SecureChannel, SntpReply,
    SystemProbe, WifiInterface, WmiProbe, WmiRow,
};

/// Answer or error, as written in a fixture.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum Answer<T> {
    Error { error: ProbeError },
    Value(T),
}

impl<T: Clone> Answer<T> {
    fn get(&self) -> ProbeResult<T> {
        match self {
            Self::Value(v) => Ok(v.clone()),
            Self::Error { error } => Err(error.clone()),
        }
    }
}

/// Each field is a value or `{"error": {...}}`; a missing field means
/// "no fixture" (the call fails loudly).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemFixture {
    computer_name: Option<Answer<String>>,
    elevated: Option<Answer<bool>>,
    join: Option<Answer<JoinStatus>>,
    /// `null` in JSON = "not in a domain"; missing = no fixture.
    #[serde(default, deserialize_with = "present")]
    domain_dns_name: Option<Answer<Option<String>>>,
    #[serde(default, deserialize_with = "present")]
    computer_object_dn: Option<Answer<Option<String>>>,
    user_sid: Option<Answer<String>>,
    account_name: Option<Answer<String>>,
    #[serde(default, deserialize_with = "present")]
    session_user: Option<Answer<Option<String>>>,
}

/// Keeps a field set to `null` (`Some(Value(None))`) apart from a missing
/// one (`None`); plain `Option` would turn both into `None`.
fn present<'de, D, T>(de: D) -> Result<Option<Answer<Option<T>>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Answer::<Option<T>>::deserialize(de).map(Some)
}

#[derive(Debug, Clone, Deserialize)]
struct WmiEntry {
    namespace: String,
    query: String,
    #[serde(flatten)]
    answer: WmiAnswer,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WmiAnswer {
    Rows(Vec<WmiRow>),
    Error(ProbeError),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegKey {
    hive: Hive,
    path: String,
    #[serde(default)]
    values: BTreeMap<String, RegValue>,
    #[serde(default)]
    subkeys: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetFixture {
    adapters: Option<Vec<Adapter>>,
    #[serde(default)]
    ping: Vec<PingEntry>,
    #[serde(default)]
    dns: Vec<DnsEntry>,
    #[serde(default)]
    tcp: Vec<TcpEntry>,
    #[serde(default)]
    http: Vec<HttpEntry>,
    #[serde(default)]
    sntp: Vec<SntpEntry>,
    wifi: Option<Answer<Vec<WifiInterface>>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SntpEntry {
    addr: IpAddr,
    /// `null` = no valid answer.
    reply: Option<SntpReply>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PingEntry {
    addr: IpAddr,
    /// `null` = no reply.
    reply_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct DnsEntry {
    name: String,
    #[serde(rename = "type")]
    record: DnsRecordType,
    #[serde(default)]
    server: Option<IpAddr>,
    /// Answer only after this long, like a DNS server that does not reply
    /// (tests use tokio's paused clock, so nobody waits).
    #[serde(default)]
    delay_ms: u64,
    #[serde(flatten)]
    answer: Answer<DnsAnswers>,
}

#[derive(Debug, Clone, Deserialize)]
struct DnsAnswers {
    answers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TcpEntry {
    addr: IpAddr,
    port: u16,
    open: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct HttpEntry {
    url: String,
    #[serde(flatten)]
    answer: Answer<HttpResponse>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    #[serde(default)]
    system: SystemFixture,
    #[serde(default)]
    wmi: Vec<WmiEntry>,
    #[serde(default)]
    registry: Vec<RegKey>,
    #[serde(default)]
    net: NetFixture,
    events: Option<Vec<EventEntry>>,
    #[serde(default)]
    event_errors: BTreeMap<String, ProbeError>,
    #[serde(default)]
    fs: FsFixture,
    #[serde(default)]
    domain: DomainFixture,
}

/// `"domain": {"dc": {...} | null | {"error": ...},
///             "secure_channel": {"dc": "dc01.firma.local", "status": 0},
///             "secure_channel_verify": {"dc": ..., "status": 0, "verification": 0},
///             "user": "FIRMA\\a.nowak",
///             "tickets": [{"server": "krbtgt/FIRMA.LOCAL", ...}]}`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainFixture {
    #[serde(default, deserialize_with = "present")]
    dc: Option<Answer<Option<DcInfo>>>,
    secure_channel: Option<Answer<SecureChannel>>,
    secure_channel_verify: Option<Answer<SecureChannel>>,
    user: Option<Answer<String>>,
    tickets: Option<Answer<Vec<KerberosTicket>>>,
    #[serde(default)]
    ldap: Vec<LdapEntry>,
}

/// `{"host": "dc01.firma.local", "ssl": false, "outcome": {...}}`; the
/// mock answers whatever `bind` is asked, so a test that cares about it
/// looks at the recorded calls. No `deny_unknown_fields`: serde does not
/// support it together with `flatten` (as in the DNS entries).
#[derive(Debug, Clone, Deserialize)]
struct LdapEntry {
    host: String,
    ssl: bool,
    #[serde(flatten)]
    answer: Answer<LdapAnswer>,
}

#[derive(Debug, Clone, Deserialize)]
struct LdapAnswer {
    outcome: LdapOutcome,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FsFixture {
    #[serde(default)]
    folders: BTreeMap<Folder, Answer<String>>,
    #[serde(default)]
    dirs: BTreeMap<String, Answer<Option<Vec<FileEntry>>>>,
    #[serde(default)]
    files: BTreeMap<String, Answer<Option<FileText>>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileText {
    text: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventEntry {
    log: String,
    provider: String,
    id: u32,
    /// `2026-12-01T10:00:00Z`.
    time: String,
    /// 2 error, 3 warning, 4 information (0 when left out).
    #[serde(default)]
    level: u8,
    /// `Security UserID`, e.g. `S-1-5-18`.
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    data: BTreeMap<String, String>,
}

/// A fake computer described by a fixture.
#[derive(Debug, Default)]
pub struct MockMachine {
    fixture: Fixture,
    calls: Mutex<Vec<String>>,
}

impl MockMachine {
    /// Builds a machine from fixture JSON.
    ///
    /// # Errors
    /// Malformed fixture (unknown fields are rejected, to catch typos).
    pub fn from_json(json: &str) -> Result<Arc<Self>, serde_json::Error> {
        Ok(Arc::new(Self {
            fixture: serde_json::from_str(json)?,
            calls: Mutex::new(Vec::new()),
        }))
    }

    /// A machine with no data at all: every probe call fails.
    #[must_use]
    pub fn empty() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The machine as the probe set a `Ctx` needs.
    #[must_use]
    pub fn probes(self: &Arc<Self>) -> Probes {
        Probes {
            wmi: self.clone(),
            registry: self.clone(),
            net: self.clone(),
            system: self.clone(),
            events: self.clone(),
            fs: self.clone(),
            domain: self.clone(),
        }
    }

    /// Every probe call so far, e.g. `net.http_get http://...`.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn record(&self, call: String) {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(call);
    }
}

fn missing<T>(what: &str) -> ProbeResult<T> {
    Err(ProbeError::Other(format!("mock: no fixture for {what}")))
}

fn fixture_value<T: Clone>(value: Option<&T>, what: &str) -> ProbeResult<T> {
    value.cloned().map_or_else(|| missing(what), Ok)
}

fn fixture_answer<T: Clone>(value: Option<&Answer<T>>, what: &str) -> ProbeResult<T> {
    value.map_or_else(|| missing(what), Answer::get)
}

/// WQL and namespaces are case-insensitive; whitespace is not significant.
fn normalize(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

#[async_trait]
impl WmiProbe for MockMachine {
    async fn query(&self, namespace: &str, wql: &str) -> ProbeResult<Vec<WmiRow>> {
        self.record(format!("wmi.query {namespace} {wql}"));
        let (ns, q) = (normalize(namespace), normalize(wql));
        let entry = self
            .fixture
            .wmi
            .iter()
            .find(|e| normalize(&e.namespace) == ns && normalize(&e.query) == q);
        match entry.map(|e| &e.answer) {
            Some(WmiAnswer::Rows(rows)) => Ok(rows.clone()),
            Some(WmiAnswer::Error(err)) => Err(err.clone()),
            None => missing(&format!("WMI {namespace}: {wql}")),
        }
    }
}

impl MockMachine {
    fn reg_key(&self, hive: Hive, path: &str) -> Option<&RegKey> {
        let path = path.trim_matches('\\').to_lowercase();
        self.fixture
            .registry
            .iter()
            .find(|k| k.hive == hive && k.path.trim_matches('\\').to_lowercase() == path)
    }
}

#[async_trait]
impl RegistryProbe for MockMachine {
    async fn value(&self, hive: Hive, path: &str, name: &str) -> ProbeResult<Option<RegValue>> {
        self.record(format!("registry.value {hive:?}\\{path} {name}"));
        Ok(self.reg_key(hive, path).and_then(|k| {
            k.values
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        }))
    }

    async fn values(&self, hive: Hive, path: &str) -> ProbeResult<Option<Vec<(String, RegValue)>>> {
        self.record(format!("registry.values {hive:?}\\{path}"));
        Ok(self.reg_key(hive, path).map(|k| {
            k.values
                .iter()
                .map(|(n, v)| (n.clone(), v.clone()))
                .collect()
        }))
    }

    async fn subkeys(&self, hive: Hive, path: &str) -> ProbeResult<Vec<String>> {
        self.record(format!("registry.subkeys {hive:?}\\{path}"));
        Ok(self
            .reg_key(hive, path)
            .map(|k| k.subkeys.clone())
            .unwrap_or_default())
    }

    async fn key_exists(&self, hive: Hive, path: &str) -> ProbeResult<bool> {
        self.record(format!("registry.key_exists {hive:?}\\{path}"));
        Ok(self.reg_key(hive, path).is_some())
    }
}

#[async_trait]
impl SystemProbe for MockMachine {
    async fn computer_name(&self) -> ProbeResult<String> {
        self.record("system.computer_name".into());
        fixture_answer(self.fixture.system.computer_name.as_ref(), "computer_name")
    }

    async fn is_elevated(&self) -> ProbeResult<bool> {
        self.record("system.is_elevated".into());
        fixture_answer(self.fixture.system.elevated.as_ref(), "elevated")
    }

    async fn join_status(&self) -> ProbeResult<JoinStatus> {
        self.record("system.join_status".into());
        fixture_answer(self.fixture.system.join.as_ref(), "join")
    }

    async fn domain_dns_name(&self) -> ProbeResult<Option<String>> {
        self.record("system.domain_dns_name".into());
        fixture_answer(
            self.fixture.system.domain_dns_name.as_ref(),
            "domain_dns_name",
        )
    }

    async fn computer_object_dn(&self) -> ProbeResult<Option<String>> {
        self.record("system.computer_object_dn".into());
        fixture_answer(
            self.fixture.system.computer_object_dn.as_ref(),
            "computer_object_dn",
        )
    }

    async fn user_sid(&self) -> ProbeResult<String> {
        self.record("system.user_sid".into());
        fixture_answer(self.fixture.system.user_sid.as_ref(), "user_sid")
    }

    async fn account_name(&self) -> ProbeResult<String> {
        self.record("system.account_name".into());
        fixture_answer(self.fixture.system.account_name.as_ref(), "account_name")
    }

    async fn session_user(&self) -> ProbeResult<Option<String>> {
        self.record("system.session_user".into());
        fixture_answer(self.fixture.system.session_user.as_ref(), "session_user")
    }
}

#[async_trait]
impl NetProbe for MockMachine {
    async fn adapters(&self) -> ProbeResult<Vec<Adapter>> {
        self.record("net.adapters".into());
        fixture_value(self.fixture.net.adapters.as_ref(), "net.adapters")
    }

    async fn ping(&self, addr: IpAddr, _timeout: Duration) -> ProbeResult<Option<Duration>> {
        self.record(format!("net.ping {addr}"));
        match self.fixture.net.ping.iter().find(|p| p.addr == addr) {
            Some(p) => Ok(p.reply_ms.map(Duration::from_millis)),
            None => missing(&format!("ping {addr}")),
        }
    }

    async fn dns_query(
        &self,
        name: &str,
        record: DnsRecordType,
        server: Option<IpAddr>,
    ) -> ProbeResult<Vec<String>> {
        let via = server.map_or_else(|| "system".to_owned(), |s| s.to_string());
        self.record(format!("net.dns_query {name} {record:?} via {via}"));
        let entry = self.fixture.net.dns.iter().find(|d| {
            d.name.eq_ignore_ascii_case(name) && d.record == record && d.server == server
        });
        match entry {
            Some(d) => {
                if d.delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(d.delay_ms)).await;
                }
                d.answer.get().map(|a| a.answers)
            }
            None => missing(&format!("DNS {name} {record:?} via {via}")),
        }
    }

    async fn tcp_connect(&self, addr: IpAddr, port: u16, _timeout: Duration) -> ProbeResult<bool> {
        self.record(format!("net.tcp_connect {addr}:{port}"));
        match self
            .fixture
            .net
            .tcp
            .iter()
            .find(|t| t.addr == addr && t.port == port)
        {
            Some(t) => Ok(t.open),
            None => missing(&format!("TCP {addr}:{port}")),
        }
    }

    async fn wifi(&self) -> ProbeResult<Vec<WifiInterface>> {
        self.record("net.wifi".into());
        fixture_answer(self.fixture.net.wifi.as_ref(), "wifi")
    }

    async fn sntp(&self, addr: IpAddr, _timeout: Duration) -> ProbeResult<Option<SntpReply>> {
        self.record(format!("net.sntp {addr}"));
        self.fixture
            .net
            .sntp
            .iter()
            .find(|e| e.addr == addr)
            .map_or_else(|| missing(&format!("sntp {addr}")), |e| Ok(e.reply))
    }

    async fn http_get(&self, url: &str, _timeout: Duration) -> ProbeResult<HttpResponse> {
        self.record(format!("net.http_get {url}"));
        match self.fixture.net.http.iter().find(|h| h.url == url) {
            Some(h) => h.answer.get(),
            None => missing(&format!("HTTP GET {url}")),
        }
    }
}

#[async_trait]
impl EventLogProbe for MockMachine {
    async fn read(&self, log: &str, filter: &EventFilter) -> ProbeResult<Vec<Event>> {
        self.record(format!("events.read {log} {:?}", filter.ids));
        if let Some((_, error)) = self
            .fixture
            .event_errors
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(log))
        {
            return Err(error.clone());
        }
        let Some(entries) = &self.fixture.events else {
            return missing("events");
        };
        let mut events = Vec::new();
        for e in entries.iter().filter(|e| e.log.eq_ignore_ascii_case(log)) {
            let time = crate::probe::events::parse_system_time(&e.time)
                .ok_or_else(|| ProbeError::Other(format!("mock: bad event time {}", e.time)))?;
            let wanted = (filter.ids.is_empty() || filter.ids.contains(&e.id))
                && (filter.providers.is_empty()
                    || filter
                        .providers
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&e.provider)))
                && filter
                    .max_level
                    .is_none_or(|max| (1..=max).contains(&e.level))
                && time >= filter.since;
            if wanted {
                events.push(Event {
                    provider: e.provider.clone(),
                    id: e.id,
                    time,
                    level: e.level,
                    user: e.user.clone(),
                    data: e.data.clone(),
                });
            }
        }
        events.sort_by_key(|e| std::cmp::Reverse(e.time));
        events.truncate(filter.max_events);
        Ok(events)
    }
}

#[async_trait]
impl FsProbe for MockMachine {
    async fn folder(&self, folder: Folder) -> ProbeResult<String> {
        self.record(format!("fs.folder {folder:?}"));
        fixture_answer(
            self.fixture.fs.folders.get(&folder),
            &format!("folder {folder:?}"),
        )
    }

    async fn list_dir(&self, path: &str) -> ProbeResult<Option<Vec<FileEntry>>> {
        self.record(format!("fs.list_dir {path}"));
        let entry = self
            .fixture
            .fs
            .dirs
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(path));
        fixture_answer(entry.map(|(_, a)| a), &format!("dir {path}"))
    }

    async fn read_tail(&self, path: &str, max_bytes: u64) -> ProbeResult<Option<Vec<u8>>> {
        self.record(format!("fs.read_tail {path}"));
        let entry = self
            .fixture
            .fs
            .files
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(path));
        let file = fixture_answer(entry.map(|(_, a)| a), &format!("file {path}"))?;
        Ok(file.map(|f| {
            let bytes = f.text.into_bytes();
            let keep = usize::try_from(max_bytes)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            bytes[bytes.len() - keep..].to_vec()
        }))
    }
}

#[async_trait]
impl DomainProbe for MockMachine {
    async fn find_dc(&self, domain: &str, rediscover: bool) -> ProbeResult<Option<DcInfo>> {
        self.record(format!("domain.find_dc {domain} rediscover={rediscover}"));
        fixture_answer(self.fixture.domain.dc.as_ref(), "domain.dc")
    }

    async fn secure_channel(&self, domain: &str) -> ProbeResult<SecureChannel> {
        self.record(format!("domain.secure_channel {domain}"));
        fixture_answer(
            self.fixture.domain.secure_channel.as_ref(),
            "domain.secure_channel",
        )
    }

    async fn verify_secure_channel(&self, domain: &str) -> ProbeResult<SecureChannel> {
        self.record(format!("domain.secure_channel_verify {domain}"));
        fixture_answer(
            self.fixture.domain.secure_channel_verify.as_ref(),
            "domain.secure_channel_verify",
        )
    }

    async fn logon_user(&self) -> ProbeResult<String> {
        self.record("domain.logon_user".to_owned());
        fixture_answer(self.fixture.domain.user.as_ref(), "domain.user")
    }

    async fn kerberos_tickets(&self) -> ProbeResult<Vec<KerberosTicket>> {
        self.record("domain.kerberos_tickets".to_owned());
        fixture_answer(self.fixture.domain.tickets.as_ref(), "domain.tickets")
    }

    async fn ldap(&self, host: &str, ssl: bool, bind: bool) -> ProbeResult<LdapOutcome> {
        self.record(format!("domain.ldap {host} ssl={ssl} bind={bind}"));
        self.fixture
            .domain
            .ldap
            .iter()
            .find(|e| e.host.eq_ignore_ascii_case(host) && e.ssl == ssl)
            .map_or_else(
                || missing(&format!("domain.ldap {host} ssl={ssl}")),
                |e| e.answer.get().map(|a| a.outcome),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{
        "system": {
            "computer_name": "PC-DOM-01",
            "elevated": false,
            "join": {"status": "workgroup", "name": "WORKGROUP"},
            "domain_dns_name": null
        },
        "wmi": [
            {"namespace": "root\\cimv2",
             "query": "SELECT DeviceID, Size FROM Win32_LogicalDisk",
             "rows": [{"DeviceID": "C:", "Size": "128034676736"}]},
            {"namespace": "root\\Microsoft\\Windows\\Storage",
             "query": "SELECT * FROM MSFT_PhysicalDisk",
             "error": {"kind": "access_denied"}}
        ],
        "registry": [
            {"hive": "HKLM",
             "path": "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
             "values": {"DisplayVersion": {"sz": "24H2"}, "UBR": {"dword": 2605}},
             "subkeys": ["Winlogon"]}
        ],
        "net": {
            "adapters": [{"name": "Wi-Fi", "description": "Intel Wi-Fi", "kind": "wifi",
                          "up": true, "addresses": ["192.0.2.10"],
                          "gateways": ["192.0.2.1"], "dns_servers": ["192.0.2.1"]}],
            "ping": [{"addr": "192.0.2.1", "reply_ms": 3},
                     {"addr": "192.0.2.99", "reply_ms": null}],
            "dns": [{"name": "dns.msftncsi.com", "type": "A",
                     "answers": ["131.107.255.255"]},
                    {"name": "_ldap._tcp.dc._msdcs.firma.local", "type": "Srv",
                     "server": "192.0.2.1", "error": {"kind": "timeout"}}],
            "tcp": [{"addr": "192.0.2.1", "port": 53, "open": true}],
            "http": [{"url": "http://www.msftconnecttest.com/connecttest.txt",
                      "status": 200, "body": "Microsoft Connect Test"}]
        }
    }"#;

    fn machine() -> Arc<MockMachine> {
        MockMachine::from_json(FIXTURE).unwrap()
    }

    #[tokio::test]
    async fn wmi_matches_regardless_of_case_and_spacing() {
        let m = machine();
        let rows = m
            .query(
                "ROOT\\CIMV2",
                "select  DeviceID,\n Size from win32_logicaldisk",
            )
            .await
            .unwrap();
        assert_eq!(rows[0]["Size"].as_u64(), Some(128_034_676_736));

        let err = m
            .query(
                "root\\Microsoft\\Windows\\Storage",
                "SELECT * FROM MSFT_PhysicalDisk",
            )
            .await
            .unwrap_err();
        assert_eq!(err, ProbeError::AccessDenied);
    }

    #[tokio::test]
    async fn missing_fixture_fails_loudly() {
        let err = machine()
            .query("root\\cimv2", "SELECT * FROM Win32_BIOS")
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ProbeError::Other(m) if m.contains("no fixture") && m.contains("Win32_BIOS")),
            "{err}"
        );
        assert!(MockMachine::empty().computer_name().await.is_err());
    }

    #[tokio::test]
    async fn registry_is_case_insensitive_and_absent_means_none() {
        let m = machine();
        let path = "software\\microsoft\\windows nt\\currentversion";
        let v = m
            .value(Hive::LocalMachine, path, "displayversion")
            .await
            .unwrap();
        assert_eq!(v.unwrap().as_str(), Some("24H2"));
        assert_eq!(
            m.value(Hive::LocalMachine, path, "UBR")
                .await
                .unwrap()
                .unwrap()
                .as_u64(),
            Some(2605)
        );
        assert_eq!(
            m.value(Hive::LocalMachine, path, "Nope").await.unwrap(),
            None
        );
        assert_eq!(m.value(Hive::CurrentUser, path, "UBR").await.unwrap(), None);
        assert!(m.key_exists(Hive::LocalMachine, path).await.unwrap());
        assert_eq!(
            m.subkeys(Hive::LocalMachine, path).await.unwrap(),
            ["Winlogon"]
        );
        assert!(
            m.subkeys(Hive::LocalMachine, "SOFTWARE\\Nope")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn null_domain_differs_from_missing_fixture() {
        let m = machine();
        assert_eq!(m.domain_dns_name().await.unwrap(), None);
        assert!(m.computer_object_dn().await.is_err());
        assert_eq!(
            m.join_status().await.unwrap(),
            JoinStatus::Workgroup("WORKGROUP".into())
        );
    }

    #[tokio::test]
    async fn network_answers_and_errors_come_from_the_fixture() {
        let m = machine();
        let gw: IpAddr = "192.0.2.1".parse().unwrap();
        let t = Duration::from_secs(1);
        assert_eq!(m.adapters().await.unwrap()[0].gateways, [gw]);
        assert_eq!(m.ping(gw, t).await.unwrap(), Some(Duration::from_millis(3)));
        assert_eq!(
            m.ping("192.0.2.99".parse().unwrap(), t).await.unwrap(),
            None
        );
        assert_eq!(
            m.dns_query("DNS.MSFTNCSI.COM", DnsRecordType::A, None)
                .await
                .unwrap(),
            ["131.107.255.255"]
        );
        assert_eq!(
            m.dns_query(
                "_ldap._tcp.dc._msdcs.firma.local",
                DnsRecordType::Srv,
                Some(gw)
            )
            .await
            .unwrap_err(),
            ProbeError::Timeout
        );
        // Same name through the system resolver is a different fixture entry.
        assert!(
            m.dns_query("_ldap._tcp.dc._msdcs.firma.local", DnsRecordType::Srv, None)
                .await
                .is_err()
        );
        assert!(m.tcp_connect(gw, 53, t).await.unwrap());
        let http = m
            .http_get("http://www.msftconnecttest.com/connecttest.txt", t)
            .await
            .unwrap();
        assert_eq!(
            (http.status, http.body.as_str()),
            (200, "Microsoft Connect Test")
        );
    }

    #[tokio::test]
    async fn calls_are_recorded_in_order() {
        let m = machine();
        let probes = m.probes();
        let _ = probes.system.computer_name().await;
        let _ = probes
            .net
            .http_get("http://example.invalid/", Duration::from_secs(1))
            .await;
        assert_eq!(
            m.calls(),
            [
                "system.computer_name",
                "net.http_get http://example.invalid/"
            ]
        );
    }

    #[test]
    fn typo_in_fixture_is_rejected() {
        let err = MockMachine::from_json(r#"{"sytem": {}}"#).unwrap_err();
        assert!(err.to_string().contains("sytem"), "{err}");
        let err = MockMachine::from_json(r#"{"system": {"elevatd": true}}"#).unwrap_err();
        assert!(err.to_string().contains("elevatd"), "{err}");
    }

    #[tokio::test]
    async fn system_fields_can_be_errors() {
        let m = MockMachine::from_json(
            r#"{"system": {"domain_dns_name": "firma.local",
                           "computer_object_dn": {"error": {"kind": "unavailable", "message": "no DC"}},
                           "elevated": {"error": {"kind": "access_denied"}}}}"#,
        )
        .unwrap();
        assert_eq!(m.domain_dns_name().await, Ok(Some("firma.local".into())));
        assert_eq!(
            m.computer_object_dn().await,
            Err(ProbeError::Unavailable("no DC".into()))
        );
        assert_eq!(m.is_elevated().await, Err(ProbeError::AccessDenied));
        assert!(m.user_sid().await.is_err(), "no fixture, no SID");
    }

    #[tokio::test]
    async fn events_are_filtered_like_the_real_log() {
        let m = MockMachine::from_json(
            r#"{"events": [
                {"log": "Application", "provider": "Application Error", "id": 1000, "time": "2026-12-01T10:00:00Z",
                 "data": {"AppName": "a.exe"}},
                {"log": "Application", "provider": "HidHideWatchdog", "id": 1000, "time": "2026-12-02T10:00:00Z"},
                {"log": "Application", "provider": "Application Error", "id": 1000, "time": "2026-12-03T10:00:00Z"},
                {"log": "Application", "provider": "Application Error", "id": 1000, "time": "2026-10-01T10:00:00Z"},
                {"log": "System", "provider": "Application Error", "id": 1000, "time": "2026-12-04T10:00:00Z"}]}"#,
        )
        .unwrap();
        let filter = EventFilter {
            ids: vec![1000],
            providers: vec!["application error".into()],
            since: crate::probe::events::parse_system_time("2026-11-01T00:00:00Z").unwrap(),
            max_events: 10,
            max_level: None,
        };
        let events = EventLogProbe::read(m.as_ref(), "Application", &filter)
            .await
            .unwrap();
        let days: Vec<i64> = events.iter().map(|e| e.time).collect();
        assert_eq!(days.len(), 2);
        assert!(days[0] > days[1], "newest first");
        assert_eq!(events[1].data["AppName"], "a.exe");
        // No level in the fixture is level 0: left out by a level filter.
        let errors = EventFilter {
            max_level: Some(2),
            ..filter.clone()
        };
        assert!(
            EventLogProbe::read(m.as_ref(), "Application", &errors)
                .await
                .unwrap()
                .is_empty()
        );
        let denied = MockMachine::from_json(
            r#"{"events": [], "event_errors": {"Microsoft-Windows-GroupPolicy/Operational": {"kind": "access_denied"}}}"#,
        )
        .unwrap();
        assert_eq!(
            EventLogProbe::read(
                denied.as_ref(),
                "microsoft-windows-grouppolicy/operational",
                &filter
            )
            .await,
            Err(ProbeError::AccessDenied)
        );
        assert_eq!(
            EventLogProbe::read(denied.as_ref(), "System", &filter).await,
            Ok(vec![])
        );
        let none = MockMachine::from_json("{}").unwrap();
        assert!(
            EventLogProbe::read(none.as_ref(), "System", &filter)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn file_system_fixture() {
        let m = MockMachine::from_json(
            r#"{"fs": {"folders": {"windows": "C:\\Windows", "startup": {"error": {"kind": "access_denied"}}},
                "dirs": {"C:\\Windows\\Minidump": [{"name": "a.dmp", "size": 5}], "C:\\Gone": null},
                "files": {"C:\\log.txt": {"text": "0123456789"}, "C:\\none.txt": null}}}"#,
        )
        .unwrap();
        assert_eq!(m.folder(Folder::Windows).await.unwrap(), r"C:\Windows");
        assert_eq!(
            m.folder(Folder::Startup).await,
            Err(ProbeError::AccessDenied)
        );
        assert!(m.folder(Folder::CommonStartup).await.is_err());
        let dir = m.list_dir(r"c:\windows\MINIDUMP").await.unwrap().unwrap();
        assert_eq!(
            (dir[0].name.as_str(), dir[0].size, dir[0].is_dir),
            ("a.dmp", 5, false)
        );
        assert_eq!(m.list_dir(r"C:\Gone").await.unwrap(), None);
        assert!(m.list_dir(r"C:\Other").await.is_err());
        assert_eq!(
            m.read_tail(r"C:\log.txt", 4).await.unwrap().unwrap(),
            b"6789"
        );
        assert_eq!(
            m.read_tail(r"C:\log.txt", 100)
                .await
                .unwrap()
                .unwrap()
                .len(),
            10
        );
        assert_eq!(m.read_tail(r"C:\none.txt", 4).await.unwrap(), None);
    }
}
