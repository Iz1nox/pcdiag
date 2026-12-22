//! Exit codes of `pcdiag-cli` (PLAN.md section 7). For `run` the first
//! matching rule wins, and reports carry the code too.

use crate::{CheckResult, Status};

pub const OK: u8 = 0;
pub const WARNING: u8 = 1;
pub const FAIL: u8 = 2;
pub const INCOMPLETE: u8 = 3;
/// `fix`: nothing was changed, or the user stopped it.
pub const NOT_RUN: u8 = 4;
/// Bad arguments (EX_USAGE). clap's own default, 2, would mean "Fail".
pub const USAGE: u8 = 64;
/// Internal error (EX_SOFTWARE), e.g. the report cannot be written.
pub const INTERNAL: u8 = 70;

#[must_use]
pub fn code(results: &[CheckResult]) -> u8 {
    let any = |status| results.iter().any(|r| r.status() == status);
    if any(Status::Fail) {
        FAIL
    } else if any(Status::Error) {
        INCOMPLETE
    } else if any(Status::Warning) {
        WARNING
    } else {
        OK
    }
}

#[cfg(test)]
mod tests {
    use crate::{Category, CheckId, Finding, Severity, Text};

    use super::*;

    fn result(status: Status) -> CheckResult {
        let (id, cat, t) = (CheckId::new("t.t"), Category::System, Text::new("t"));
        match status {
            Status::Ok => CheckResult::evaluated(id, cat, t, vec![]),
            Status::Warning | Status::Fail => {
                let severity = if status == Status::Fail {
                    Severity::Fail
                } else {
                    Severity::Warning
                };
                CheckResult::evaluated(
                    id,
                    cat,
                    t.clone(),
                    vec![Finding::new(severity, t.clone(), t)],
                )
            }
            Status::Skipped => CheckResult::skipped(id, cat, t),
            Status::Error => CheckResult::error(id, cat, t),
        }
    }

    fn code_of(statuses: &[Status]) -> u8 {
        code(&statuses.iter().map(|s| result(*s)).collect::<Vec<_>>())
    }

    #[test]
    fn first_matching_rule_wins() {
        use Status::*;
        assert_eq!(code_of(&[]), OK);
        assert_eq!(code_of(&[Ok, Skipped]), OK);
        assert_eq!(code_of(&[Ok, Warning, Skipped]), WARNING);
        assert_eq!(code_of(&[Warning, Error]), INCOMPLETE);
        assert_eq!(code_of(&[Error, Fail, Warning]), FAIL);
        assert_eq!(code_of(&[Skipped, Skipped]), OK);
    }
}
