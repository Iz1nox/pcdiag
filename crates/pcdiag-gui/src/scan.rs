//! A scan as the window sees it: which checks run and what they found.
//! No Slint here; `start.rs` draws it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use pcdiag_core::{CancelToken, Check, CheckId, CheckResult, Mode, Registry, Severity, Status};
use pcdiag_scan::Message;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use crate::areas::Area;

/// Seconds per check, as in the CLI.
const TIMEOUT_SECONDS: u64 = 10;

/// Runs the checks in worker processes, watched from a thread of its
/// own. The channel closes when the scan is over.
#[cfg(windows)]
pub fn run(checks: Vec<Arc<dyn Check>>, cancel: CancelToken) -> UnboundedReceiver<Message> {
    let (sender, receiver) = unbounded_channel();
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let launcher = pcdiag_scan::ProcessLauncher::new(TIMEOUT_SECONDS, false);
        runtime.block_on(pcdiag_scan::supervise(
            &checks,
            &launcher,
            &cancel,
            Duration::from_secs(TIMEOUT_SECONDS),
            &|message| {
                let _ = sender.send(message.clone());
            },
        ));
        runtime.shutdown_background();
    });
    receiver
}

/// One scan, running or finished.
pub struct Scan {
    pub mode: Mode,
    pub cancel: CancelToken,
    pub finished: bool,
    checks: Vec<CheckId>,
    /// Started and not finished, in starting order.
    running: Vec<CheckId>,
    results: BTreeMap<CheckId, CheckResult>,
}

/// What a group of checks found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub checks: usize,
    /// Checks that ended with an answer, whatever it was.
    pub done: usize,
    pub running: usize,
    /// Findings, not checks: one check can report several.
    pub problems: usize,
    pub warnings: usize,
    /// Checks by result.
    pub ok: usize,
    pub skipped: usize,
    pub errors: usize,
}

impl Scan {
    pub fn new(mode: Mode, registry: &Registry) -> Self {
        Self {
            mode,
            cancel: CancelToken::new(),
            finished: false,
            checks: registry.for_mode(mode).map(|c| c.id()).collect(),
            running: Vec::new(),
            results: BTreeMap::new(),
        }
    }

    pub fn receive(&mut self, message: Message) {
        match message {
            // A second start of the same check: its worker crashed and it
            // runs again.
            Message::Started(id) => {
                if !self.running.contains(&id) {
                    self.running.push(id);
                }
            }
            Message::Finished(result) => {
                self.running.retain(|id| id != result.id());
                // A cancelled check has no answer: the supervisor's
                // placeholder is not a result.
                if result.summary().key != "error.cancelled" {
                    self.results.insert(result.id().clone(), result);
                }
            }
        }
    }

    pub fn finish(&mut self) {
        self.finished = true;
        self.running.clear();
    }

    /// The check to name while scanning: the one running the longest,
    /// so the name does not flicker.
    pub fn current(&self) -> Option<&CheckId> {
        self.running.first()
    }

    /// Counts for one area, or for the whole scan.
    pub fn tally(&self, area: Option<&Area>) -> Tally {
        let mut tally = Tally::default();
        for id in &self.checks {
            if area.is_some_and(|area| !area.contains(id)) {
                continue;
            }
            tally.checks += 1;
            let Some(result) = self.results.get(id) else {
                if self.running.contains(id) {
                    tally.running += 1;
                }
                continue;
            };
            tally.done += 1;
            match result.status() {
                Status::Ok => tally.ok += 1,
                Status::Skipped => tally.skipped += 1,
                Status::Error => tally.errors += 1,
                Status::Warning | Status::Fail => {}
            }
            for finding in result.findings() {
                match finding.severity {
                    Severity::Fail => tally.problems += 1,
                    Severity::Warning => tally.warnings += 1,
                }
            }
        }
        tally
    }
}
