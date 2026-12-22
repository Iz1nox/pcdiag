//! Times of reports as the user reads them.

/// "21.12.2026, 21:07" by the clock of the user, from the UTC time of a
/// report.
#[must_use]
pub fn local_time(utc: &str) -> Option<String> {
    let number = |range: std::ops::Range<usize>| utc.get(range)?.parse::<u16>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute) = (number(11..13)?, number(14..16)?);
    let [year, month, day, hour, minute] = to_local([year, month, day, hour, minute])?;
    Some(format!("{day:02}.{month:02}.{year}, {hour:02}:{minute:02}"))
}

#[cfg(windows)]
fn to_local([year, month, day, hour, minute]: [u16; 5]) -> Option<[u16; 5]> {
    use windows::Win32::Foundation::SYSTEMTIME;
    use windows::Win32::System::Time::SystemTimeToTzSpecificLocalTime;
    let utc = SYSTEMTIME {
        wYear: year,
        wMonth: month,
        wDay: day,
        wHour: hour,
        wMinute: minute,
        ..Default::default()
    };
    let mut local = SYSTEMTIME::default();
    // SAFETY: both structures are local; no zone means the current one.
    unsafe { SystemTimeToTzSpecificLocalTime(None, &raw const utc, &raw mut local) }.ok()?;
    Some([
        local.wYear,
        local.wMonth,
        local.wDay,
        local.wHour,
        local.wMinute,
    ])
}

#[cfg(not(windows))]
fn to_local(utc: [u16; 5]) -> Option<[u16; 5]> {
    Some(utc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_times() {
        // The zone of the test computer is not known: minutes and shape.
        let text = local_time("2026-12-21T12:07:33Z").unwrap();
        assert_eq!(text.len(), "21.12.2026, 13:07".len(), "{text}");
        assert!(text.contains(".12.2026, "), "{text}");
        assert_eq!(local_time(""), None);
        assert_eq!(local_time("wczoraj po południu"), None);
        assert_eq!(local_time("2026-99-21T12:07:33Z"), None);
    }
}
