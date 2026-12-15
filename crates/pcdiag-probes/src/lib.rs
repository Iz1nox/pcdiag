//! pcdiag system access layer: Windows implementations of the probe
//! traits defined in `pcdiag_core::probe` (PLAN.md section 3.1).

mod blocking;
#[cfg(windows)]
mod dns;
mod http;
#[cfg(windows)]
mod icmp;
pub mod pool;
mod tcp;

#[cfg(windows)]
pub mod wmi;

#[cfg(windows)]
pub mod system;

#[cfg(windows)]
pub mod registry;

#[cfg(windows)]
pub mod net;
