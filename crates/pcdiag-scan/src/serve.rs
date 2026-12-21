//! The worker side: `<exe> worker --checks a.b,c.d --timeout 10
//! [--offline]` runs the checks and writes every event as one JSON line
//! on stdout, flushed at once, so the supervisor knows which checks were
//! running if this process dies.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use pcdiag_core::{
    CancelToken, Check, Ctx, Environment, Probes, Registry, RunEvent, RunOptions, run_checks,
};

use crate::Message;

/// After a run, tasks still stuck in probes get this long before the
/// process ends anyway (PLAN.md section 3.2: the program closes at once).
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// Arguments of the `worker` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerArgs {
    /// Check ids, as the supervisor chose them.
    pub checks: Vec<String>,
    /// Timeout of one check, seconds.
    pub timeout: u64,
    pub offline: bool,
}

impl WorkerArgs {
    /// The command line after the exe: `worker --checks ... --timeout ...`.
    #[must_use]
    pub fn to_args(&self) -> Vec<String> {
        let mut args = vec![
            "worker".to_owned(),
            "--checks".to_owned(),
            self.checks.join(","),
            "--timeout".to_owned(),
            self.timeout.to_string(),
        ];
        if self.offline {
            args.push("--offline".to_owned());
        }
        args
    }

    /// Reads what [`Self::to_args`] wrote, without the exe name. `None`
    /// when `args` is not a `worker` command at all.
    #[must_use]
    pub fn parse(args: &[String]) -> Option<Result<Self, String>> {
        let (first, rest) = args.split_first()?;
        if first != "worker" {
            return None;
        }
        let mut parsed = Self {
            checks: Vec::new(),
            timeout: 10,
            offline: false,
        };
        let mut rest = rest.iter();
        while let Some(arg) = rest.next() {
            match arg.as_str() {
                "--checks" => match rest.next() {
                    Some(list) => {
                        parsed.checks = list.split(',').map(str::to_owned).collect();
                    }
                    None => return Some(Err("--checks needs a value".into())),
                },
                "--timeout" => match rest.next().map(|t| t.parse::<u64>()) {
                    Some(Ok(seconds)) => parsed.timeout = seconds,
                    _ => return Some(Err("--timeout needs seconds".into())),
                },
                "--offline" => parsed.offline = true,
                other => return Some(Err(format!("unknown argument {other}"))),
            }
        }
        if parsed.checks.is_empty() {
            return Some(Err("--checks is required".into()));
        }
        Some(Ok(parsed))
    }
}

/// The `worker` command; returns the exit code (0, or 70 when the
/// runtime cannot start).
pub fn serve(args: &WorkerArgs, registry: &Registry, probes: Probes) -> u8 {
    let checks: Vec<Arc<dyn Check>> = registry
        .all()
        .iter()
        .filter(|c| args.checks.iter().any(|id| id == c.id().as_str()))
        .cloned()
        .collect();
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return 70;
    };
    runtime.block_on(async {
        let env = Environment::detect(probes.system.as_ref(), args.offline).await;
        let ctx = Arc::new(Ctx::new(env, probes));
        let options = RunOptions {
            timeout: Duration::from_secs(args.timeout),
            ..RunOptions::default()
        };
        // Ctrl+C reaches every process of the console: the supervisor
        // kills this one, nothing to do here but not to die before it.
        let cancel = CancelToken::new();
        let on_ctrl_c = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    cancel.cancel();
                }
            })
        };
        let (events, received) = tokio::sync::mpsc::unbounded_channel();
        let writer = tokio::spawn(write_events(received));
        run_checks(checks, ctx, options, cancel, events).await;
        let _ = writer.await;
        on_ctrl_c.abort();
    });
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    0
}

async fn write_events(mut events: tokio::sync::mpsc::UnboundedReceiver<RunEvent>) {
    let crash_on = test_hook("PCDIAG_TEST_CRASH");
    let hang_on = test_hook("PCDIAG_TEST_HANG");
    while let Some(event) = events.recv().await {
        let started = match &event {
            RunEvent::Started(id) => Some(id.as_str().to_owned()),
            RunEvent::Finished(_) => None,
        };
        let message = Message::from(event);
        if let Ok(line) = serde_json::to_string(&message) {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}").and_then(|()| out.flush());
        }
        if started.is_some() && started == crash_on {
            std::process::abort();
        }
        if started.is_some() && started == hang_on {
            // Nothing more reaches the supervisor, as if the whole
            // process hung.
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
    }
}

/// Debug builds only, for tests of the worker; release builds ignore
/// both variables. When the check they name starts:
/// - `PCDIAG_TEST_CRASH`: the worker ends the way a native fault in a
///   probe ends it (`abort` is a fail fast, 0xC0000409): no unwinding, no
///   results;
/// - `PCDIAG_TEST_HANG`: the worker goes silent for good.
fn test_hook(variable: &str) -> Option<String> {
    if cfg!(debug_assertions) {
        std::env::var(variable).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn arguments_round_trip() {
        for offline in [false, true] {
            let args = WorkerArgs {
                checks: strings(&["sys.info", "gpo.errors"]),
                timeout: 25,
                offline,
            };
            assert_eq!(WorkerArgs::parse(&args.to_args()), Some(Ok(args)));
        }
    }

    #[test]
    fn other_commands_are_not_workers() {
        assert_eq!(WorkerArgs::parse(&strings(&["run", "--only", "gpo"])), None);
        assert_eq!(WorkerArgs::parse(&[]), None);
    }

    #[test]
    fn bad_worker_arguments_are_errors() {
        for bad in [
            &["worker"][..],
            &["worker", "--checks"],
            &["worker", "--checks", "a.b", "--timeout", "x"],
            &["worker", "--checks", "a.b", "--nope"],
        ] {
            assert!(
                matches!(WorkerArgs::parse(&strings(bad)), Some(Err(_))),
                "{bad:?}"
            );
        }
    }
}
