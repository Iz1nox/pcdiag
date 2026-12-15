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

#[cfg(test)]
mod tests {
    use super::*;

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
