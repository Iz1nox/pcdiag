//! A scan as the window sees it: which checks run and what they found.
//! No Slint here; `start.rs` draws it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use pcdiag_core::locale::Catalog;
use pcdiag_core::redact::scan::redact_scan;
use pcdiag_core::report::{Facts, Saved, rfc3339};
use pcdiag_core::summary::summary;
use pcdiag_core::{CancelToken, Check, CheckId, CheckResult, Mode, Registry, Severity, Status};
use pcdiag_scan::{Message, local_time};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use crate::areas::Area;
use crate::settings::Settings;

/// Runs the checks in worker processes, watched from a thread of its
/// own. The channel closes when the scan is over.
#[cfg(windows)]
pub fn run(
    checks: Vec<Arc<dyn Check>>,
    cancel: CancelToken,
    settings: Settings,
) -> UnboundedReceiver<Message> {
    let (sender, receiver) = unbounded_channel();
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let launcher = pcdiag_scan::ProcessLauncher::new(settings.timeout, settings.offline);
        runtime.block_on(pcdiag_scan::supervise(
            &checks,
            &launcher,
            &cancel,
            settings.timeout(),
            &|message| {
                let _ = sender.send(message.clone());
            },
        ));
        runtime.shutdown_background();
    });
    receiver
}

/// Where a scan ran, for reports and tickets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Source {
    pub computer: String,
    pub system: String,
    pub user: String,
    pub domain: Option<String>,
    /// The program ran as another account, or empty.
    pub notice: String,
}

/// One scan, running or finished.
#[derive(Clone)]
pub struct Scan {
    pub mode: Mode,
    pub cancel: CancelToken,
    pub finished: bool,
    /// Local date and time, once finished.
    pub finished_at: String,
    /// The same in UTC, as reports have it.
    pub finished_utc: String,
    pub source: Source,
    /// Names and addresses are replaced.
    pub redacted: bool,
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
            finished_at: String::new(),
            finished_utc: String::new(),
            source: Source::default(),
            redacted: false,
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
        self.finished_utc = rfc3339(SystemTime::now());
        self.finished_at = local_time(&self.finished_utc).unwrap_or_default();
        self.running.clear();
    }

    /// A finished scan from its report.
    pub fn from_report(saved: Saved, registry: &Registry) -> Self {
        let mut scan = Self::new(saved.mode, registry);
        // The scan as it was then: this version may have other checks.
        // Those missing from an interrupted scan are shown as missing.
        if saved.planned <= saved.results.len() {
            scan.checks.clear();
        }
        for result in saved.results {
            if !scan.checks.contains(result.id()) {
                scan.checks.push(result.id().clone());
            }
            scan.receive(Message::Finished(result));
        }
        scan.finished = true;
        scan.finished_at =
            local_time(&saved.generated_at).unwrap_or_else(|| saved.generated_at.clone());
        scan.finished_utc = saved.generated_at;
        scan.source = Source {
            computer: saved.computer,
            system: saved.environment.system.unwrap_or_default(),
            user: saved.environment.user.unwrap_or_default(),
            domain: saved.environment.domain,
            notice: String::new(),
        };
        scan
    }

    /// What reports say about the scan besides its results.
    pub fn facts(&self) -> Facts<'_> {
        Facts {
            computer: &self.source.computer,
            system: &self.source.system,
            user: &self.source.user,
            domain: self.source.domain.as_deref(),
            notice: &self.source.notice,
            mode: self.mode,
            time: &self.finished_at,
            planned: self.planned(),
            redacted: self.redacted,
        }
    }

    /// The scan as it may leave the computer: without names when the
    /// user wants that.
    pub fn outgoing(&self, redact: bool) -> Self {
        let mut scan = self.clone();
        if !redact || self.redacted {
            return scan;
        }
        let results: Vec<&CheckResult> = self.results(None).collect();
        let clean = redact_scan(&self.facts(), &results);
        scan.source = Source {
            computer: clean.computer,
            system: self.source.system.clone(),
            user: clean.user,
            domain: clean.domain,
            notice: clean.notice,
        };
        scan.results = clean
            .results
            .into_iter()
            .map(|result| (result.id().clone(), result))
            .collect();
        scan.redacted = true;
        scan
    }

    /// The scan as a few lines for a ticket.
    pub fn summary(&self, registry: &Registry) -> String {
        let results: Vec<&CheckResult> = self.results(None).collect();
        summary(&self.facts(), &results, registry, Catalog::polish())
    }

    pub fn planned(&self) -> usize {
        self.checks.len()
    }

    /// The check to name while scanning: the one running the longest,
    /// so the name does not flicker.
    pub fn current(&self) -> Option<&CheckId> {
        self.running.first()
    }

    /// Results of one area, or all, in the order of the registry.
    pub fn results(&self, area: Option<&Area>) -> impl Iterator<Item = &CheckResult> {
        self.checks
            .iter()
            .filter(move |id| area.is_none_or(|area| area.contains(id)))
            .filter_map(|id| self.results.get(id))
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
