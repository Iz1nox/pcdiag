//! Windows Event Log access (read only).

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::ProbeResult;

/// One event, reduced to what checks use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub provider: String,
    pub id: u32,
    /// `TimeCreated`, seconds since 1970 (UTC).
    pub time: i64,
    /// `Level`: 1 critical, 2 error, 3 warning, 4 information; 0 when the
    /// event has none.
    #[serde(default)]
    pub level: u8,
    /// `Security UserID`: SID of the account the event is about, e.g.
    /// `S-1-5-18` for Group Policy of the computer; `None` without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// `EventData`: named `<Data Name='AppName'>` values by name, unnamed
    /// ones by position ("1", "2"...).
    #[serde(default)]
    pub data: BTreeMap<String, String>,
}

/// Which events to read. The probe filters in the event log service
/// (XPath), so only matching events cross the process boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventFilter {
    /// Event IDs, any of them; empty means every ID.
    pub ids: Vec<u32>,
    /// Provider names, any of them; empty means every provider. An ID alone is not enough: other
    /// programs reuse common IDs (on the developer PC "HidHideWatchdog"
    /// logs dozens of informational events with ID 1000).
    pub providers: Vec<String>,
    /// Only events created at or after this time (seconds since 1970).
    pub since: i64,
    /// Newest first, at most this many.
    pub max_events: usize,
    /// Only events this severe or more: 1 critical, 2 error, 3 warning,
    /// 4 information (events without a level are left out then).
    pub max_level: Option<u8>,
}

#[async_trait]
pub trait EventLogProbe: Send + Sync {
    /// Events of one log ("System", "Application"...), newest first.
    async fn read(&self, log: &str, filter: &EventFilter) -> ProbeResult<Vec<Event>>;
}

/// `2026-10-18T14:48:32.1296343Z` → seconds since 1970. The event log
/// always writes UTC with a `Z`.
#[must_use]
pub fn parse_system_time(text: &str) -> Option<i64> {
    let digits = |range: std::ops::Range<usize>| -> Option<i64> { text.get(range)?.parse().ok() };
    if text.get(4..5) != Some("-") || text.get(10..11) != Some("T") {
        return None;
    }
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hh, mm, ss) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (H. Hinnant).
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// The inverse for XPath filters: `2026-10-18T14:48:32.000Z`.
#[must_use]
pub fn format_system_time(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_times() {
        assert_eq!(parse_system_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_system_time("2026-10-18T14:48:32.1296343Z"),
            Some(1_792_334_912)
        );
        assert_eq!(parse_system_time("2026-13-18T14:48:32Z"), None);
        assert_eq!(parse_system_time("garbage"), None);
        assert_eq!(
            format_system_time(1_792_334_912),
            "2026-10-18T14:48:32.000Z"
        );
        assert_eq!(
            parse_system_time(&format_system_time(951_782_400)),
            Some(951_782_400)
        );
    }
}
