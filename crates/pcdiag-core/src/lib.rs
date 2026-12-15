//! pcdiag engine: the `Check` trait, the runner, the result model,
//! the fix registry and reports (PLAN.md section 3).
//!
//! M0: skeleton only. The model and the runner arrive in M1.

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
