//! pcdiag system access layer: Windows implementations of the probe
//! traits defined in `pcdiag_core::probe` (PLAN.md section 3.1).

mod blocking;
#[cfg(windows)]
mod dns;
pub mod domain;
pub mod events;
pub mod fs;
mod http;
#[cfg(windows)]
mod icmp;
pub mod pool;
mod tcp;
mod wifi;

#[cfg(windows)]
pub mod wmi;

#[cfg(windows)]
pub mod system;

#[cfg(windows)]
pub mod registry;

#[cfg(windows)]
pub mod net;
mod ntp;

/// The probes of this machine: WMI (pooled, 8 s per query), registry,
/// network and system information.
#[cfg(windows)]
#[must_use]
pub fn windows_probes() -> pcdiag_core::Probes {
    use std::sync::Arc;
    pcdiag_core::Probes {
        wmi: Arc::new(wmi::WindowsWmi::default()),
        registry: Arc::new(registry::WindowsRegistry),
        net: Arc::new(net::WindowsNet),
        system: Arc::new(system::WindowsSystem),
        events: Arc::new(events::WindowsEventLog),
        fs: Arc::new(fs::WindowsFs),
        domain: Arc::new(domain::WindowsDomain),
    }
}
