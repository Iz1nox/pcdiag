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
