//! pcdiag system access layer: Windows implementations of the probe
//! traits defined in `pcdiag_core::probe` (PLAN.md section 3.1).

pub mod pool;

#[cfg(windows)]
pub mod wmi;

#[cfg(windows)]
pub mod system;
