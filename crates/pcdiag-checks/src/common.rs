//! Helpers shared by checks.

use pcdiag_core::{Category, CheckId, CheckResult, ProbeError, Text};

/// Result for a check that could not get its data from a probe.
pub(crate) fn probe_failed(id: CheckId, category: Category, err: &ProbeError) -> CheckResult {
    let text = match err {
        ProbeError::AccessDenied => Text::new("error.access_denied"),
        ProbeError::Timeout => Text::new("error.probe_timeout"),
        ProbeError::BlockedOffline => Text::new("error.blocked_offline"),
        ProbeError::Unavailable(detail) | ProbeError::Other(detail) => {
            Text::new("error.probe").arg("detail", detail)
        }
    };
    CheckResult::error(id, category, text)
}

/// `part` as a percentage of `whole`, one decimal place, e.g. "4.6".
pub(crate) fn percent_text(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "0.0".to_owned();
    }
    // Integer math in tenths of a percent, rounded down, so the shown value
    // never looks better than the one the thresholds were checked against.
    let tenths = u128::from(part) * 1000 / u128::from(whole);
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// Seconds since 1970 (UTC) of a CIM datetime such as
/// `20261215083012.500000+060` (local time, offset in minutes).
pub(crate) fn cim_datetime_seconds(text: &str) -> Option<i64> {
    let digits = |range: std::ops::Range<usize>| -> Option<i64> { text.get(range)?.parse().ok() };
    let (year, month, day) = (digits(0..4)?, digits(4..6)?, digits(6..8)?);
    let (hour, minute, second) = (digits(8..10)?, digits(10..12)?, digits(12..14)?);
    let sign = match text.get(21..22)? {
        "+" => 1,
        "-" => -1,
        _ => return None,
    };
    let offset_minutes = sign * digits(22..25)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let local = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    Some(local - offset_minutes * 60)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's
/// algorithm).
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `(year, month, day)` of days since 1970: the inverse of
/// [`days_from_civil`].
pub(crate) fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// `YYYY-MM-DD` of days since 1970.
pub(crate) fn date_text(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The computer's clock as WMI reports it (`Win32_OperatingSystem`
/// `LocalDateTime`), so checks need no system clock and tests are
/// repeatable, with the time zone rules (`Win32_TimeZone`) to show past
/// times in the local time that applied then (summer or winter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Clock {
    /// Seconds since 1970, UTC.
    pub now: i64,
    /// Local time zone offset now, minutes east of UTC.
    pub offset_minutes: i64,
    pub zone: Option<ZoneRules>,
}

/// Yearly daylight saving rules of the local time zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZoneRules {
    /// Minutes east of UTC in winter and in summer.
    standard_offset: i64,
    daylight_offset: i64,
    /// When summer time starts (in winter time) and ends (in summer time).
    daylight_start: Transition,
    standard_start: Transition,
}

/// "The `week`-th `weekday` of `month` at `hour`", week 5 meaning the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Transition {
    month: i64,
    week: i64,
    weekday: i64,
    hour: i64,
}

impl Transition {
    /// Local days since 1970 and the hour of the transition in `year`.
    fn local_seconds(self, year: i64) -> i64 {
        let first = days_from_civil(year, self.month, 1);
        // 1970-01-01 was a Thursday (4; Sunday is 0).
        let first_weekday = (first + 4).rem_euclid(7);
        let mut day = 1 + (self.weekday - first_weekday).rem_euclid(7) + 7 * (self.week - 1);
        let next_month = if self.month == 12 {
            days_from_civil(year + 1, 1, 1)
        } else {
            days_from_civil(year, self.month + 1, 1)
        };
        while day > next_month - first {
            day -= 7;
        }
        (first + day - 1) * 86_400 + self.hour * 3600
    }
}

impl ZoneRules {
    pub(crate) const QUERY: &'static str = "SELECT Bias, DaylightBias, StandardBias, DaylightMonth, DaylightDay, \
        DaylightDayOfWeek, DaylightHour, StandardMonth, StandardDay, StandardDayOfWeek, StandardHour FROM Win32_TimeZone";

    /// `None` for a zone without summer time or with missing fields.
    fn from_row(row: &pcdiag_core::probe::WmiRow) -> Option<Self> {
        let int = |name: &str| -> Option<i64> {
            match row.get(name)? {
                pcdiag_core::probe::WmiValue::I64(v) => Some(*v),
                other => other.as_u64().and_then(|v| i64::try_from(v).ok()),
            }
        };
        let transition = |prefix: &str| -> Option<Transition> {
            Some(Transition {
                month: int(&format!("{prefix}Month"))?,
                week: int(&format!("{prefix}Day"))?,
                weekday: int(&format!("{prefix}DayOfWeek"))?,
                hour: int(&format!("{prefix}Hour"))?,
            })
        };
        let daylight_start = transition("Daylight")?;
        let standard_start = transition("Standard")?;
        let valid = |t: Transition| {
            (1..=12).contains(&t.month) && (1..=5).contains(&t.week) && (0..=6).contains(&t.weekday)
        };
        if !valid(daylight_start) || !valid(standard_start) {
            return None;
        }
        // WMI's Bias is minutes east of UTC; the other two are added to
        // the TIME_ZONE_INFORMATION bias (minutes west), so subtracted here.
        let bias = int("Bias")?;
        Some(Self {
            standard_offset: bias - int("StandardBias").unwrap_or(0),
            daylight_offset: bias - int("DaylightBias")?,
            daylight_start,
            standard_start,
        })
    }

    /// Offset in minutes east of UTC at a UTC time.
    fn offset_at(&self, utc: i64) -> i64 {
        let year =
            crate::common::civil_from_days((utc + self.standard_offset * 60).div_euclid(86_400)).0;
        let start = self.daylight_start.local_seconds(year) - self.standard_offset * 60;
        let end = self.standard_start.local_seconds(year) - self.daylight_offset * 60;
        let summer = if start < end {
            (start..end).contains(&utc)
        } else {
            // Southern hemisphere: summer time spans the new year.
            utc >= start || utc < end
        };
        if summer {
            self.daylight_offset
        } else {
            self.standard_offset
        }
    }
}

impl Clock {
    pub(crate) const QUERY: &'static str = "SELECT LocalDateTime FROM Win32_OperatingSystem";

    pub(crate) fn from_cim(text: &str) -> Option<Self> {
        let now = cim_datetime_seconds(text)?;
        let sign = if text.get(21..22)? == "-" { -1 } else { 1 };
        let offset_minutes = sign * text.get(22..25)?.parse::<i64>().ok()?;
        Some(Self {
            now,
            offset_minutes,
            zone: None,
        })
    }

    /// The clock; without time zone rules (query failed, no summer time)
    /// past times use today's offset.
    pub(crate) async fn read(ctx: &pcdiag_core::Ctx) -> Option<Self> {
        let wmi = &ctx.probes.wmi;
        let rows = wmi.query(r"root\cimv2", Self::QUERY).await.ok()?;
        let mut clock = Self::from_cim(rows.first()?.get("LocalDateTime")?.as_str()?)?;
        clock.zone = wmi
            .query(r"root\cimv2", ZoneRules::QUERY)
            .await
            .ok()
            .and_then(|rows| ZoneRules::from_row(rows.first()?))
            // Rules that disagree with the current offset are not the
            // ones in force (e.g. changed in the meantime): ignore them.
            .filter(|zone| zone.offset_at(clock.now) == clock.offset_minutes);
        Some(clock)
    }

    /// `YYYY-MM-DD HH:MM` in local time of a UTC time.
    pub(crate) fn local_text(&self, utc: i64) -> String {
        let offset = self.zone.map_or(self.offset_minutes, |z| z.offset_at(utc));
        let local = utc + offset * 60;
        let seconds = local.rem_euclid(86_400);
        format!(
            "{} {:02}:{:02}",
            date_text(local.div_euclid(86_400)),
            seconds / 3600,
            seconds / 60 % 60
        )
    }
}

/// A security product registered in Windows Security Center
/// (`root\SecurityCenter2`: `AntiVirusProduct`, `FirewallProduct`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecurityProduct {
    pub name: String,
    pub enabled: bool,
    pub up_to_date: bool,
}

impl SecurityProduct {
    /// `productState` is undocumented but stable: the nibble at bits
    /// 12..16 is 1 when the product is on, the nibble at bits 4..8 is 0
    /// when its definitions are up to date. Example: 0x61100 = on, current.
    pub(crate) fn from_row(row: &pcdiag_core::probe::WmiRow) -> Option<Self> {
        let state = row.get("productState")?.as_u64()?;
        Some(Self {
            name: row.get("displayName")?.as_str()?.to_owned(),
            enabled: (state >> 12) & 0xF == 1,
            up_to_date: (state >> 4) & 0xF == 0,
        })
    }

    pub(crate) fn is_windows_defender(&self) -> bool {
        self.name.eq_ignore_ascii_case("Windows Defender")
            || self
                .name
                .eq_ignore_ascii_case("Microsoft Defender Antivirus")
    }
}

/// Products of one Security Center class; none when the namespace is
/// missing (Windows Server) or unreadable.
pub(crate) async fn security_products(ctx: &pcdiag_core::Ctx, class: &str) -> Vec<SecurityProduct> {
    let wql = format!("SELECT displayName, productState FROM {class}");
    match ctx.probes.wmi.query(r"root\SecurityCenter2", &wql).await {
        Ok(rows) => rows.iter().filter_map(SecurityProduct::from_row).collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use pcdiag_core::mock::MockMachine;
    use pcdiag_core::{Check, CheckResult, Ctx, Environment};

    /// Runs `check` on a fixture machine in the given environment.
    pub(crate) async fn run_with(
        check: &dyn Check,
        fixture: &str,
        env: Environment,
    ) -> CheckResult {
        let machine = MockMachine::from_json(fixture).unwrap();
        check.run(&Ctx::new(env, machine.probes())).await
    }

    pub(crate) async fn run_on(check: &dyn Check, fixture: &str) -> CheckResult {
        run_with(check, fixture, Environment::default()).await
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn clock_from_wmi() {
        let clock = Clock::from_cim("20261217221000.000000+060").unwrap();
        assert_eq!(clock.offset_minutes, 60);
        assert_eq!(clock.local_text(clock.now), "2026-12-17 22:10");
        assert_eq!(clock.local_text(clock.now - 22 * 3600), "2026-12-17 00:10");
        let west = Clock::from_cim("20260101003000.000000-300").unwrap();
        assert_eq!(west.local_text(west.now), "2026-01-01 00:30");
        assert_eq!(date_text(0), "1970-01-01");
        assert_eq!(civil_from_days(days_from_civil(2024, 2, 29)), (2024, 2, 29));
    }

    fn zone(json: &str) -> ZoneRules {
        let row: pcdiag_core::probe::WmiRow = serde_json::from_str(json).unwrap();
        ZoneRules::from_row(&row).unwrap()
    }

    /// Central Europe as WMI reports it on the developer PC.
    const WARSAW: &str = r#"{"Bias": 60, "DaylightBias": -60, "StandardBias": 0,
        "DaylightMonth": 3, "DaylightDay": 5, "DaylightDayOfWeek": 0, "DaylightHour": 2,
        "StandardMonth": 10, "StandardDay": 5, "StandardDayOfWeek": 0, "StandardHour": 3}"#;

    #[test]
    fn summer_time_rules() {
        let utc = |text: &str| cim_datetime_seconds(&format!("{text}.000000+000")).unwrap();
        let warsaw = zone(WARSAW);
        // 2026: summer time 29 March 01:00 UTC to 25 October 01:00 UTC.
        assert_eq!(warsaw.offset_at(utc("20260329005959")), 60);
        assert_eq!(warsaw.offset_at(utc("20260329010000")), 120);
        assert_eq!(warsaw.offset_at(utc("20261018144832")), 120);
        assert_eq!(warsaw.offset_at(utc("20261025005959")), 120);
        assert_eq!(warsaw.offset_at(utc("20261025010000")), 60);
        // Seen on the developer PC: Kernel-Power 41 at 14:48:32 UTC,
        // Event Viewer shows 16:48.
        let mut clock = Clock::from_cim("20261217221000.000000+060").unwrap();
        clock.zone = Some(warsaw);
        assert_eq!(clock.local_text(utc("20261018144832")), "2026-10-18 16:48");
        assert_eq!(clock.local_text(clock.now), "2026-12-17 22:10");

        // Sydney: summer time from the first Sunday of October to the
        // first Sunday of April, across the new year.
        let sydney = zone(
            r#"{"Bias": 600, "DaylightBias": -60, "StandardBias": 0,
                "DaylightMonth": 10, "DaylightDay": 1, "DaylightDayOfWeek": 0, "DaylightHour": 2,
                "StandardMonth": 4, "StandardDay": 1, "StandardDayOfWeek": 0, "StandardHour": 3}"#,
        );
        assert_eq!(sydney.offset_at(utc("20260115000000")), 660);
        assert_eq!(sydney.offset_at(utc("20260701000000")), 600);
        // 2026-10-04 02:00 local standard = 2026-10-03 16:00 UTC.
        assert_eq!(sydney.offset_at(utc("20261003155959")), 600);
        assert_eq!(sydney.offset_at(utc("20261003160000")), 660);

        // No summer time.
        let row: pcdiag_core::probe::WmiRow = serde_json::from_str(
            r#"{"Bias": 0, "DaylightBias": 0, "StandardBias": 0, "DaylightMonth": 0, "DaylightDay": 0,
                "DaylightDayOfWeek": 0, "DaylightHour": 0, "StandardMonth": 0, "StandardDay": 0,
                "StandardDayOfWeek": 0, "StandardHour": 0}"#,
        )
        .unwrap();
        assert_eq!(ZoneRules::from_row(&row), None);
    }

    use super::*;

    #[test]
    fn security_center_product_state() {
        let product = |state: u64| {
            let mut row = pcdiag_core::probe::WmiRow::new();
            row.insert(
                "displayName".into(),
                pcdiag_core::probe::WmiValue::String("X".into()),
            );
            row.insert(
                "productState".into(),
                pcdiag_core::probe::WmiValue::U64(state),
            );
            SecurityProduct::from_row(&row).unwrap()
        };
        // Windows Defender on the developer PC: on, current.
        let p = product(397_568);
        assert!(p.enabled && p.up_to_date);
        // Off (0x60100) and out of date (0x61110).
        assert!(!product(0x60100).enabled);
        assert!(!product(0x61110).up_to_date);
    }

    #[test]
    fn cim_datetimes() {
        assert_eq!(cim_datetime_seconds("19700101000000.000000+000"), Some(0));
        // 01:00 in UTC+1 is midnight UTC.
        assert_eq!(cim_datetime_seconds("19700101010000.000000+060"), Some(0));
        assert_eq!(cim_datetime_seconds("19691231190000.000000-300"), Some(0));
        // 2024 is a leap year: 2024-03-01 is 60 days after 2024-01-01.
        let jan = cim_datetime_seconds("20240101000000.000000+000").unwrap();
        let mar = cim_datetime_seconds("20240301000000.000000+000").unwrap();
        assert_eq!(mar - jan, 60 * 86_400);
        assert_eq!(
            cim_datetime_seconds("20261217213322.500000+060"),
            Some(1_797_539_602)
        );
        for bad in [
            "",
            "2026",
            "20261317213322.500000+060",
            "20261217213322.500000*060",
            "abcd1217213322.500000+060",
        ] {
            assert_eq!(cim_datetime_seconds(bad), None, "{bad}");
        }
    }

    #[test]
    fn percent_is_rounded_down_to_one_decimal() {
        assert_eq!(percent_text(49, 1000), "4.9");
        assert_eq!(percent_text(4999, 100_000), "4.9");
        assert_eq!(percent_text(50, 1000), "5.0");
        assert_eq!(percent_text(1, 3), "33.3");
        assert_eq!(percent_text(5, 0), "0.0");
        assert_eq!(percent_text(u64::MAX, u64::MAX), "100.0");
    }
}
