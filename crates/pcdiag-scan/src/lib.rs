//! A scan in a worker process (PLAN.md section 3.2, layer 4), shared by
//! `pcdiag.exe` and `pcdiag-cli.exe`.
//!
//! - [`supervise`] runs the checks through a [`Launcher`]: normally a
//!   [`ProcessLauncher`], which starts this same exe with the hidden
//!   command `worker`, and turns a worker that dies or hangs into an
//!   `Error` for the check it was running.
//! - [`serve`] is that `worker` command: both exes call it when started
//!   as `<exe> worker --checks a.b,c.d --timeout 10 [--offline]`.
//!
//! [`apply`] runs a fix, always after the user agreed to it, and
//! [`local_time`] tells the time of a report.

#[cfg(windows)]
mod apply;
mod clock;
mod serve;
#[cfg(windows)]
mod service;
mod supervisor;

#[cfg(windows)]
pub use apply::{Control, apply};
pub use clock::local_time;
pub use serve::{SHUTDOWN_GRACE, WorkerArgs, serve};
#[cfg(windows)]
pub use supervisor::ProcessLauncher;
pub use supervisor::{End, InProcess, Launcher, Message, WATCHDOG_SLACK, code_text, supervise};
