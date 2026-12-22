//! pcdiag engine: the `Check` trait, the runner, the result model,
//! the fix registry and reports (PLAN.md section 3).

pub mod check;
pub mod data_dir;
pub mod exit;
pub mod fix;
pub mod html;
pub mod id;
pub mod locale;
#[cfg(any(test, feature = "test-support"))]
pub mod mock;
pub mod model;
pub mod probe;
pub mod redact;
pub mod registry;
pub mod report;
pub mod runner;
pub mod summary;
pub mod text;

pub use check::{Check, Ctx, DESK_ONLY, Environment, HOME_AND_DESK};
pub use data_dir::DataDir;
pub use id::{CheckId, FixId, InvalidId};
pub use model::{Category, CheckResult, Detail, Finding, Mode, Severity, Status};
pub use probe::{ProbeError, ProbeResult, Probes};
pub use registry::{DuplicateCheck, Registry, UnknownSelector, gate};
pub use runner::{CancelToken, RunEvent, RunOptions, run_checks};
pub use text::Text;

/// Program version, shared by both executables.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_is_semver_triplet() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3, "unexpected version: {VERSION}");
        assert!(parts.iter().all(|p| p.parse::<u32>().is_ok()));
    }
}
