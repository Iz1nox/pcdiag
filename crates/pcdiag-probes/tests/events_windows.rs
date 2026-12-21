//! Integration tests for `WindowsEventLog`, cross-checked against
//! `wevtutil` (a separate client of the event log service).

#![cfg(windows)]

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use pcdiag_core::ProbeError;
use pcdiag_core::probe::events::{format_system_time, parse_system_time};
use pcdiag_core::probe::{EventFilter, EventLogProbe};
use pcdiag_probes::events::WindowsEventLog;

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// `TimeCreated` values of what `wevtutil` returns, newest first.
fn wevtutil_times(log: &str, xpath: &str, max: usize) -> Vec<i64> {
    let out = Command::new("wevtutil")
        .args([
            "qe",
            log,
            &format!("/q:{xpath}"),
            &format!("/c:{max}"),
            "/rd:true",
            "/f:xml",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    text.split("SystemTime='")
        .skip(1)
        .filter_map(|rest| parse_system_time(&rest[..rest.find('\'')?]))
        .collect()
}

#[tokio::test]
async fn agrees_with_wevtutil() {
    // Kernel-General events every Windows writes: 12/13 on boot and
    // shutdown, 16 on registry hive access. (Service state changes, 7036,
    // are not logged by the Service Control Manager on Windows 11 any more,
    // and other providers reuse that ID.)
    let filter = EventFilter {
        ids: vec![12, 13, 16],
        providers: vec![],
        since: now() - 365 * 86_400,
        max_events: 40,
        max_level: None,
    };
    let events = WindowsEventLog.read("System", &filter).await.unwrap();
    assert!(!events.is_empty(), "no events in 30 days?");
    assert!(
        events.windows(2).all(|w| w[0].time >= w[1].time),
        "newest first"
    );
    assert!(
        events
            .iter()
            .all(|e| filter.ids.contains(&e.id) && e.time >= filter.since)
    );
    let xpath = format!(
        "*[System[(EventID=12 or EventID=13 or EventID=16) and TimeCreated[@SystemTime>='{}']]]",
        format_system_time(filter.since)
    );
    let times: Vec<i64> = events.iter().map(|e| e.time).collect();
    let expected = wevtutil_times("System", &xpath, 40);
    // A new service event may land between the two reads.
    assert!(
        times == expected || times[..times.len() - 1] == expected[1..],
        "probe {times:?}\nwevtutil {expected:?}"
    );
    // Kernel-General writes these as information (level 4).
    assert!(events.iter().all(|e| e.level == 4), "{events:?}");
    // 16 has named data, e.g. the hive path.
    let hive = events
        .iter()
        .find(|e| e.provider == "Microsoft-Windows-Kernel-General" && e.id == 16)
        .unwrap();
    assert!(
        !hive.data.get("HiveName").is_none_or(String::is_empty),
        "{hive:?}"
    );
}

#[tokio::test]
async fn provider_filter_and_limit() {
    let filter = EventFilter {
        ids: vec![],
        providers: vec!["Microsoft-Windows-Kernel-General".into()],
        since: 0,
        max_events: 3,
        max_level: None,
    };
    let events = WindowsEventLog.read("System", &filter).await.unwrap();
    assert_eq!(events.len(), 3);
    let none = EventFilter {
        providers: vec!["No-Such-Provider-pcdiag".into()],
        ..filter
    };
    assert!(
        WindowsEventLog
            .read("System", &none)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn level_filter_agrees_with_wevtutil() {
    // Errors and warnings of the last 30 days; every Windows has some
    // (DCOM, DNS client, Kernel-Power...), but an empty log is fine too.
    let filter = EventFilter {
        ids: vec![],
        providers: vec![],
        since: now() - 30 * 86_400,
        max_events: 50,
        max_level: Some(3),
    };
    let events = WindowsEventLog.read("System", &filter).await.unwrap();
    assert!(
        events.iter().all(|e| (1..=3).contains(&e.level)),
        "{events:?}"
    );
    let xpath = format!(
        "*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[@SystemTime>='{}']]]",
        format_system_time(filter.since)
    );
    let times: Vec<i64> = events.iter().map(|e| e.time).collect();
    let expected = wevtutil_times("System", &xpath, 50);
    assert!(
        times == expected || times.get(..times.len().saturating_sub(1)) == expected.get(1..),
        "probe {times:?}\nwevtutil {expected:?}"
    );
}

#[tokio::test]
async fn long_filters_are_not_rejected() {
    // The event log service rejects an XPath query with more than about
    // 22 terms ("the specified query is invalid"): 22 providers, three
    // levels and the time. Kernel-General is among them, so something
    // is found.
    let mut providers: Vec<String> = (0..21).map(|i| format!("No-Such-Provider-{i}")).collect();
    providers.push("Microsoft-Windows-Kernel-General".into());
    let ids: Vec<u32> = (1..=30).collect();
    let filter = EventFilter {
        ids,
        providers,
        since: 0,
        max_events: 5,
        max_level: Some(4),
    };
    let events = WindowsEventLog.read("System", &filter).await.unwrap();
    assert_eq!(events.len(), 5);
    assert!(
        events
            .iter()
            .all(|e| e.provider == "Microsoft-Windows-Kernel-General" && e.id <= 30)
    );
    assert!(
        events.windows(2).all(|w| w[0].time >= w[1].time),
        "newest first"
    );
}

#[tokio::test]
async fn missing_log() {
    let filter = EventFilter {
        ids: vec![1],
        providers: vec![],
        since: 0,
        max_events: 1,
        max_level: None,
    };
    let err = WindowsEventLog
        .read("No-Such-Log-pcdiag", &filter)
        .await
        .unwrap_err();
    assert!(matches!(err, ProbeError::Unavailable(_)), "{err:?}");
}

/// The Group Policy Operational log is readable only by SYSTEM,
/// administrators and service accounts (its channelAccess). A plain
/// user must get AccessDenied, not an empty list: the GPO checks tell
/// the two apart (found in the lab, run as a.nowak).
#[tokio::test]
async fn group_policy_operational_needs_admin() {
    let out = Command::new("whoami").arg("/groups").output().unwrap();
    let groups = String::from_utf8_lossy(&out.stdout);
    let elevated = groups.contains("S-1-16-12288") || groups.contains("S-1-16-16384");
    let filter = EventFilter {
        ids: vec![],
        providers: vec![],
        since: 0,
        max_events: 1,
        max_level: None,
    };
    let read = WindowsEventLog
        .read("Microsoft-Windows-GroupPolicy/Operational", &filter)
        .await;
    if elevated {
        assert!(read.is_ok(), "{read:?}");
    } else {
        assert!(matches!(read, Err(ProbeError::AccessDenied)), "{read:?}");
    }
}
