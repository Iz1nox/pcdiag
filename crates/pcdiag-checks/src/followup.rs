//! Did a fix work? A command that ends without an error has often only
//! asked for something: `ipconfig /registerdns` answers at once, and
//! Windows talks to the DNS server later. This only reads, like a check,
//! and is asked again until it has an answer.

use std::net::IpAddr;
use std::time::Duration;

use pcdiag_core::fix::{Action, Fix};
use pcdiag_core::probe::events::format_system_time;
use pcdiag_core::probe::{DnsRecordType, EventFilter, Folder};
use pcdiag_core::{Check, Ctx, Severity, Status, Text};

use crate::common::Clock;
use crate::home::integrity_hint::{TAIL_BYTES, Trace, classify, log_path};
use crate::home::time_sync::TimeSync;

const DNS: &str = "net.register_dns";
const CLOCK: &str = "time.resync";
const SFC: &str = "integrity.sfc";

/// Events of `Microsoft-Windows-DNS-Client` in the System log: the
/// adapter or the name of the computer (A, AAAA) was not registered...
const NOT_REGISTERED: [std::ops::RangeInclusive<u32>; 2] = [8003..=8008, 8015..=8020];
/// ...or only the way back from the address to the name (PTR). Usual
/// without a reverse zone, and mostly harmless (lab: 8010).
const NO_POINTER: std::ops::RangeInclusive<u32> = 8009..=8014;
/// A refusal comes within seconds (lab: 12). Without one for this long
/// the answer of the server counts.
const REFUSAL_WAIT: Duration = Duration::from_secs(60);

/// When to look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub first: Duration,
    pub every: Duration,
    /// The last look: from here on there is always an answer.
    pub limit: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Too early to tell.
    Waiting,
    Good(Text),
    /// It works, but; or it cannot be told.
    Note(Text),
    Bad(Text),
}

/// `None` for a fix whose own answer says everything, or whose effect
/// cannot be seen from here.
#[must_use]
pub fn plan(fix: &Fix, in_domain: bool) -> Option<Plan> {
    let seconds = Duration::from_secs;
    if fix.id == DNS {
        // Windows itself says "in 15 minutes". Outside a domain there is
        // usually no server that takes the name.
        return in_domain.then(|| Plan {
            first: seconds(15),
            every: seconds(15),
            limit: seconds(15 * 60),
        });
    }
    let once = |after| Plan {
        first: seconds(after),
        every: seconds(5),
        limit: seconds(after + 15),
    };
    match fix.action {
        // A service that cannot work ends soon after its start.
        Action::RestartService(_) => Some(once(10)),
        _ if fix.id == CLOCK => Some(once(5)),
        // Windows writes the end of its log a moment later.
        _ if fix.id == SFC => Some(once(10)),
        _ => None,
    }
}

/// One look; the probes have shorter limits of their own.
const LOOK_LIMIT: Duration = Duration::from_secs(30);

/// Looks until there is an answer: never `Waiting`. To be called when the
/// fix has just ended.
pub async fn wait(fix: &Fix, plan: Plan, ctx: &Ctx, since: i64) -> Verdict {
    let ended = tokio::time::Instant::now();
    let mut pause = plan.first;
    loop {
        tokio::time::sleep(pause).await;
        pause = plan.every;
        let elapsed = ended.elapsed();
        match tokio::time::timeout(LOOK_LIMIT, look(fix, ctx, since, elapsed)).await {
            Ok(Verdict::Waiting) => {}
            Ok(verdict) => return verdict,
            Err(_) if elapsed >= plan.limit => {
                return Verdict::Note(Text::new("followup.unknown"));
            }
            Err(_) => {}
        }
    }
}

/// One look, `elapsed` after the fix ended. `since` is when it started,
/// in seconds since 1970.
pub async fn look(fix: &Fix, ctx: &Ctx, since: i64, elapsed: Duration) -> Verdict {
    let last = plan(fix, true).is_none_or(|plan| elapsed >= plan.limit);
    let verdict = match fix.action {
        Action::RestartService(name) => service(ctx, name).await,
        _ if fix.id == DNS => registration(ctx, since, elapsed, last).await,
        _ if fix.id == CLOCK => clock(ctx).await,
        _ if fix.id == SFC => files(ctx, since).await,
        _ => None,
    };
    match verdict {
        Some(verdict) => verdict,
        None if last => Verdict::Note(Text::new("followup.unknown")),
        None => Verdict::Waiting,
    }
}

async fn service(ctx: &Ctx, name: &str) -> Option<Verdict> {
    let query = format!("SELECT State FROM Win32_Service WHERE Name = '{name}'");
    let rows = ctx.probes.wmi.query(r"root\cimv2", &query).await.ok()?;
    let state = rows.first()?.get("State")?.as_str()?;
    Some(match state {
        "Running" => Verdict::Good(Text::new("followup.service.runs").arg("name", name)),
        "Start Pending" => return None,
        _ => Verdict::Bad(Text::new("followup.service.stopped").arg("name", name)),
    })
}

/// What sfc wrote to CBS.log since the start: its answer is in the
/// language of Windows, and its exit code says little.
async fn files(ctx: &Ctx, since: i64) -> Option<Verdict> {
    let offset = Clock::read(ctx).await?.offset_minutes * 60;
    // `2026-12-22 22:10:05` in local time, in the order of the clock.
    let mut start = format_system_time(since + offset);
    start.truncate(19);
    let start = start.replace('T', " ");

    let fs = &ctx.probes.fs;
    let path = log_path(&fs.folder(Folder::Windows).await.ok()?);
    let bytes = fs.read_tail(&path, TAIL_BYTES).await.ok()??;
    let text = String::from_utf8_lossy(&bytes);
    let (mut checked, mut damaged, mut repaired) = (false, 0, 0);
    for line in text
        .lines()
        .filter(|line| line.contains("[SR]") && line.get(..19).is_some_and(|time| *time >= *start))
    {
        checked |= line.contains("Verify complete");
        match classify(line) {
            Some(Trace::SfcUnrepaired) => damaged += 1,
            Some(Trace::SfcRepaired) => repaired += 1,
            _ => {}
        }
    }
    if damaged > 0 {
        Some(Verdict::Bad(Text::new("followup.sfc.damaged")))
    } else if !checked {
        None
    } else if repaired > 0 {
        Some(Verdict::Good(Text::new("followup.sfc.repaired")))
    } else {
        Some(Verdict::Good(Text::new("followup.sfc.clean")))
    }
}

/// The check of the clock, asked again.
async fn clock(ctx: &Ctx) -> Option<Verdict> {
    let result = TimeSync.run(ctx).await;
    let summary = result.summary().clone();
    match (result.status(), result.findings().first()) {
        (Status::Ok, _) => Some(Verdict::Good(summary)),
        (_, Some(finding)) if finding.severity == Severity::Fail => {
            Some(Verdict::Bad(finding.what.clone()))
        }
        (_, Some(finding)) => Some(Verdict::Note(finding.what.clone())),
        (Status::Skipped, None) => Some(Verdict::Note(summary)),
        _ => None,
    }
}

async fn registration(ctx: &Ctx, since: i64, elapsed: Duration, last: bool) -> Option<Verdict> {
    let events = ctx
        .probes
        .events
        .read(
            "System",
            &EventFilter {
                ids: (8003..=8020).collect(),
                providers: vec!["Microsoft-Windows-DNS-Client".into()],
                since,
                max_events: 50,
                max_level: None,
            },
        )
        .await
        .ok()?;
    if let Some(event) = events
        .iter()
        .find(|event| NOT_REGISTERED.iter().any(|ids| ids.contains(&event.id)))
    {
        return Some(Verdict::Bad(
            Text::new("followup.dns.refused").arg("event", event.id),
        ));
    }

    let system = &ctx.probes.system;
    let domain = ctx.env.domain.as_deref()?;
    let name = format!("{}.{domain}", system.computer_name().await.ok()?);
    let adapters = ctx.probes.net.adapters().await.ok()?;
    let own: Vec<IpAddr> = adapters
        .iter()
        .filter(|adapter| adapter.up)
        .flat_map(|adapter| adapter.addresses.iter().copied())
        .collect();
    let mut known = Vec::new();
    let mut answered = false;
    // The servers themselves, past the cache of this computer. One of a
    // VPN or a home router may not know the domain.
    for server in adapters
        .iter()
        .filter(|adapter| adapter.up)
        .flat_map(|adapter| &adapter.dns_servers)
    {
        if let Ok(answers) = ctx
            .probes
            .net
            .dns_query(&name, DnsRecordType::A, Some(*server))
            .await
        {
            answered = true;
            known = answers;
            if !known.is_empty() {
                break;
            }
        }
    }
    let mine = known
        .iter()
        .find(|address| address.parse().is_ok_and(|a| own.contains(&a)));
    if let Some(address) = mine {
        if elapsed < REFUSAL_WAIT {
            return None;
        }
        let text = |key: &str| Text::new(key).arg("name", &name).arg("address", address);
        // The entry may have been right before the fix, so this says that
        // it is right, not that the fix has made it so.
        return Some(if events.iter().any(|e| NO_POINTER.contains(&e.id)) {
            Verdict::Note(text("followup.dns.no_pointer"))
        } else {
            Verdict::Good(text("followup.dns.known"))
        });
    }
    if !last || !answered {
        return None;
    }
    Some(Verdict::Bad(if known.is_empty() {
        Text::new("followup.dns.missing").arg("name", &name)
    } else {
        Text::new("followup.dns.other")
            .arg("name", &name)
            .arg("address", known.join(", "))
    }))
}

#[cfg(test)]
mod tests {
    use pcdiag_core::Environment;
    use pcdiag_core::locale::Catalog;
    use pcdiag_core::mock::MockMachine;
    use serde_json::{Value, json};

    use super::*;

    const START: &str = "2026-12-22T20:29:00Z";
    const SINCE: i64 = 1_797_971_340;

    fn fix(id: &str) -> &'static Fix {
        Fix::find(id).unwrap()
    }

    async fn ask(id: &str, machine: &Value, elapsed: u64) -> Verdict {
        let machine = MockMachine::from_json(&machine.to_string()).unwrap();
        let env = Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        };
        let ctx = Ctx::new(env, machine.probes());
        let verdict = look(fix(id), &ctx, SINCE, Duration::from_secs(elapsed)).await;
        if let Verdict::Good(text) | Verdict::Note(text) | Verdict::Bad(text) = &verdict {
            assert_ne!(Catalog::polish().render(text), text.key);
        }
        verdict
    }

    /// The client of the lab; `answers` of its DNS server, events by id.
    fn client(answers: &[&str], events: &[u32]) -> Value {
        json!({
            "system": {"computer_name": "PC-KSIEGOWA-07"},
            "net": {
                "adapters": [
                    {"name": "Ethernet", "description": "Hyper-V", "kind": "ethernet", "up": true,
                     "addresses": ["192.0.2.50"], "dns_servers": ["192.0.2.10"]},
                    {"name": "Wi-Fi", "description": "Wi-Fi", "kind": "wifi", "up": false,
                     "addresses": ["192.0.2.51"], "dns_servers": ["192.0.2.99"]}
                ],
                "dns": [{"name": "PC-KSIEGOWA-07.firma.local", "type": "A",
                         "server": "192.0.2.10", "answers": answers}]
            },
            "events": events.iter().map(|id| json!({
                "log": "System", "provider": "Microsoft-Windows-DNS-Client",
                "id": id, "time": "2026-12-22T20:29:20Z"
            })).collect::<Vec<_>>()
        })
    }

    fn key(verdict: &Verdict) -> &str {
        match verdict {
            Verdict::Waiting => "waiting",
            Verdict::Good(text) | Verdict::Note(text) | Verdict::Bad(text) => &text.key,
        }
    }

    #[tokio::test]
    async fn registration_in_dns() {
        assert_eq!(
            pcdiag_core::probe::events::parse_system_time(START),
            Some(SINCE)
        );
        let good = client(&["192.0.2.50"], &[]);
        // A refusal may still come.
        assert_eq!(ask(DNS, &good, 15).await, Verdict::Waiting);
        let verdict = ask(DNS, &good, 60).await;
        assert!(matches!(verdict, Verdict::Good(_)), "{verdict:?}");

        // What the lab showed.
        let lab = ask(DNS, &client(&["192.0.2.50"], &[8010]), 60).await;
        assert!(matches!(lab, Verdict::Note(_)), "{lab:?}");
        assert_eq!(key(&lab), "followup.dns.no_pointer");

        let refused = ask(DNS, &client(&["192.0.2.50"], &[8010, 8018]), 15).await;
        assert!(matches!(refused, Verdict::Bad(_)), "{refused:?}");

        for (answers, expected) in [
            (&["192.0.2.77"][..], "followup.dns.other"),
            // The address of an adapter that is off.
            (&["192.0.2.51"], "followup.dns.other"),
            (&[], "followup.dns.missing"),
        ] {
            let machine = client(answers, &[]);
            assert_eq!(ask(DNS, &machine, 600).await, Verdict::Waiting);
            let verdict = ask(DNS, &machine, 900).await;
            assert!(matches!(verdict, Verdict::Bad(_)), "{verdict:?}");
            assert_eq!(key(&verdict), expected);
        }
    }

    #[tokio::test]
    async fn an_old_event_and_a_silent_server_prove_nothing() {
        let mut old = client(&["192.0.2.50"], &[8018]);
        old["events"][0]["time"] = "2026-12-22T20:00:00Z".into();
        assert!(matches!(ask(DNS, &old, 60).await, Verdict::Good(_)));

        let mut silent = client(&[], &[]);
        let entry = silent["net"]["dns"][0].as_object_mut().unwrap();
        entry.remove("answers");
        entry.insert("error".into(), json!({"kind": "timeout"}));
        assert_eq!(ask(DNS, &silent, 600).await, Verdict::Waiting);
        assert_eq!(key(&ask(DNS, &silent, 900).await), "followup.unknown");
    }

    #[tokio::test]
    async fn a_service_must_still_run() {
        for (state, expected) in [
            ("Running", "followup.service.runs"),
            ("Stopped", "followup.service.stopped"),
            ("Start Pending", "waiting"),
        ] {
            let machine = json!({"wmi": [{
                "namespace": "root\\cimv2",
                "query": "SELECT State FROM Win32_Service WHERE Name = 'Spooler'",
                "rows": [{"State": state}]
            }]});
            let verdict = ask("service.print_spooler", &machine, 10).await;
            assert_eq!(key(&verdict), expected);
        }
        // WMI does not answer.
        let verdict = ask("service.print_spooler", &json!({}), 25).await;
        assert_eq!(key(&verdict), "followup.unknown");
    }

    #[tokio::test]
    async fn sfc_is_judged_by_its_log() {
        // Local time is an hour ahead: the fix started at 21:29.
        let verdict = |lines: &'static str| async move {
            let machine = json!({
                "wmi": [{"namespace": "root\\cimv2", "query": Clock::QUERY,
                    "rows": [{"LocalDateTime": "20261222214500.000000+060"}]}],
                "fs": {"folders": {"windows": "C:\\Windows"},
                    "files": {"C:\\Windows\\Logs\\CBS\\CBS.log": {"text": lines}}}
            });
            let verdict = ask(SFC, &machine, 10).await;
            (key(&verdict).to_owned(), matches!(verdict, Verdict::Bad(_)))
        };
        const OLD: &str = "2026-12-22 21:28:59, Info  CSI  00000001 [SR] Cannot repair member file [l:10]'x.dll'\n2026-12-22 21:28:59, Info  CSI  00000002 [SR] Verify complete\n";
        assert_eq!(verdict(OLD).await.0, "waiting", "an earlier run");
        assert_eq!(
            verdict("2026-12-22 21:30:00, Info  CSI  00000003 [SR] Verify complete\n").await,
            ("followup.sfc.clean".into(), false)
        );
        assert_eq!(
            verdict("2026-12-22 21:30:00, Info  CSI  00000003 [SR] Repairing corrupted file x\n2026-12-22 21:30:01, Info  CSI  00000004 [SR] Verify complete\n").await,
            ("followup.sfc.repaired".into(), false)
        );
        assert_eq!(
            verdict("2026-12-22 21:30:00, Info  CSI  00000003 [SR] Cannot repair member file x\n2026-12-22 21:30:01, Info  CSI  00000004 [SR] Verify complete\n").await,
            ("followup.sfc.damaged".into(), true)
        );
    }

    #[tokio::test]
    async fn the_clock_is_compared_again() {
        let machine = |offset: i64| {
            json!({
                "registry": [{"hive": "HKLM",
                    "path": "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
                    "values": {"Type": {"sz": "NTP"}, "NtpServer": {"sz": "time.example.org,0x9"}}}],
                "wmi": [{"namespace": "root\\cimv2",
                    "query": "SELECT State, StartMode FROM Win32_Service WHERE Name = 'W32Time'",
                    "rows": [{"State": "Running", "StartMode": "Manual"}]}],
                "net": {"dns": [{"name": "time.example.org", "type": "A", "answers": ["203.0.113.5"]}],
                    "sntp": [{"addr": "203.0.113.5",
                        "reply": {"offset_ms": offset, "delay_ms": 12, "stratum": 3}}]}
            })
        };
        assert!(matches!(
            ask(CLOCK, &machine(-40), 5).await,
            Verdict::Good(_)
        ));
        assert!(matches!(
            ask(CLOCK, &machine(400_000), 5).await,
            Verdict::Bad(_)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_ends_with_an_answer() {
        let machine = MockMachine::from_json(&client(&["192.0.2.50"], &[]).to_string()).unwrap();
        let env = Environment {
            domain: Some("firma.local".into()),
            ..Environment::default()
        };
        let ctx = Ctx::new(env, machine.probes());
        let started = tokio::time::Instant::now();
        let dns = plan(fix(DNS), true).unwrap();
        let verdict = wait(fix(DNS), dns, &ctx, SINCE).await;
        assert_eq!(key(&verdict), "followup.dns.known");
        assert_eq!(started.elapsed().as_secs(), 60);

        // Nothing answers: the last look still ends it.
        let machine = MockMachine::from_json("{}").unwrap();
        let ctx = Ctx::new(Environment::default(), machine.probes());
        let spooler = fix("service.print_spooler");
        let verdict = wait(spooler, plan(spooler, true).unwrap(), &ctx, SINCE).await;
        assert_eq!(key(&verdict), "followup.unknown");
    }

    #[test]
    fn plans() {
        assert!(plan(fix(DNS), true).is_some());
        assert!(plan(fix(DNS), false).is_none());
        assert!(plan(fix("service.netlogon"), true).is_some());
        assert!(plan(fix(CLOCK), false).is_some());
        assert!(plan(fix("domain.klist_purge"), true).is_none());
        assert!(plan(fix("sys.open_device_manager"), true).is_none());
    }
}
