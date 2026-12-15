//! Runner: runs checks in parallel with a concurrency limit, a timeout per
//! check and cancellation, and reports progress through a channel
//! (PLAN.md section 3.2).
//!
//! This is layer 3 of the timeout design, the outer safety net. It does
//! not stop the work of a hung check (layers 1 and 2 do that in the
//! probes), but it guarantees the *result* arrives on time:
//!
//! - every check runs in its own task; a separate supervisor task waits
//!   for it with a timeout. So even a check that blocks its worker thread
//!   (synchronous code inside `run`) cannot stop the timeout from firing;
//! - after a timeout or cancellation the check task is aborted (it stops
//!   at its next `.await`) and the check gets an `Error` result;
//! - a panicking check also becomes an `Error` result instead of taking
//!   the whole run down.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use crate::check::{Check, Ctx};
use crate::id::CheckId;
use crate::model::CheckResult;
use crate::registry::gate;
use crate::text::Text;

/// Default timeout of one check (PLAN.md section 2, rule 5).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default number of checks running at the same time.
pub const DEFAULT_CONCURRENCY: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunOptions {
    pub timeout: Duration,
    pub concurrency: usize,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            concurrency: DEFAULT_CONCURRENCY,
        }
    }
}

/// Progress of a run, sent as it happens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEvent {
    /// The check got a slot and started running.
    Started(CheckId),
    /// Final result of one check (also for skipped ones, which never start).
    Finished(CheckResult),
}

/// Lets the UI ("Przerwij skan") or Ctrl+C stop a running scan.
#[derive(Debug, Clone)]
pub struct CancelToken {
    tx: Arc<watch::Sender<bool>>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tx: Arc::new(watch::channel(false).0),
        }
    }

    pub fn cancel(&self) {
        self.tx.send_replace(true);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    /// Completes once `cancel` has been called (immediately if it was).
    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        // The sender lives in `self`, so the channel cannot close here.
        let _ = rx.wait_for(|cancelled| *cancelled).await;
    }
}

/// Runs `checks` and returns their results in the same order.
///
/// Every result is also sent as [`RunEvent::Finished`] the moment it is
/// known. A closed `events` receiver is fine: the run goes on.
pub async fn run_checks(
    checks: Vec<Arc<dyn Check>>,
    ctx: Arc<Ctx>,
    options: RunOptions,
    cancel: CancelToken,
    events: mpsc::UnboundedSender<RunEvent>,
) -> Vec<CheckResult> {
    let slots = Arc::new(Semaphore::new(options.concurrency.max(1)));
    let mut supervisors = JoinSet::new();
    let mut results: Vec<Option<CheckResult>> = vec![None; checks.len()];

    for (index, check) in checks.into_iter().enumerate() {
        if let Some(skipped) = gate(check.as_ref(), &ctx.env) {
            let _ = events.send(RunEvent::Finished(skipped.clone()));
            results[index] = Some(skipped);
            continue;
        }
        let ctx = ctx.clone();
        let slots = slots.clone();
        let cancel = cancel.clone();
        let events = events.clone();
        supervisors.spawn(async move {
            let result = supervise(check, ctx, options.timeout, slots, cancel, &events).await;
            let _ = events.send(RunEvent::Finished(result.clone()));
            (index, result)
        });
    }

    while let Some(joined) = supervisors.join_next().await {
        // Supervisors never panic: check panics are caught one level down.
        let (index, result) = joined.expect("supervisor task failed");
        results[index] = Some(result);
    }

    results
        .into_iter()
        .map(|r| r.expect("every check produced a result"))
        .collect()
}

enum Outcome {
    Done(Result<CheckResult, tokio::task::JoinError>),
    TimedOut,
    Cancelled,
}

async fn supervise(
    check: Arc<dyn Check>,
    ctx: Arc<Ctx>,
    timeout: Duration,
    slots: Arc<Semaphore>,
    cancel: CancelToken,
    events: &mpsc::UnboundedSender<RunEvent>,
) -> CheckResult {
    let id = check.id();
    let category = check.category();

    // Wait for a free slot, unless the scan is cancelled meanwhile.
    let _slot = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return CheckResult::error(id, category, Text::new("error.cancelled"));
        }
        slot = slots.acquire_owned() => slot.expect("semaphore is never closed"),
    };

    let _ = events.send(RunEvent::Started(id.clone()));
    let started = Instant::now();
    let task_check = check.clone();
    let mut task = tokio::spawn(async move { task_check.run(&ctx).await });

    let outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => Outcome::Cancelled,
        joined = &mut task => Outcome::Done(joined),
        () = tokio::time::sleep(timeout) => Outcome::TimedOut,
    };
    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let result = match outcome {
        Outcome::Done(Ok(result)) => result,
        Outcome::Done(Err(err)) => {
            let reason = if err.is_panic() {
                "error.panic"
            } else {
                "error.cancelled"
            };
            CheckResult::error(id, category, Text::new(reason))
        }
        Outcome::TimedOut => {
            task.abort();
            CheckResult::error(
                id,
                category,
                Text::new("error.timeout").arg("seconds", timeout.as_secs_f64()),
            )
        }
        Outcome::Cancelled => {
            task.abort();
            CheckResult::error(id, category, Text::new("error.cancelled"))
        }
    };
    result.with_duration_ms(elapsed)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;

    use super::*;
    use crate::check::{Environment, HOME_AND_DESK};
    use crate::mock::MockMachine;
    use crate::model::{Category, Mode, Status};

    #[derive(Clone)]
    enum Behavior {
        Ok,
        /// Awaits forever (a hung async call).
        Pending,
        /// Blocks its worker thread (synchronous code inside `run`).
        Block(Duration),
        Panic,
        /// Async work that records how many checks run at once.
        Track {
            running: Arc<AtomicUsize>,
            peak: Arc<AtomicUsize>,
        },
    }

    struct TestCheck {
        id: &'static str,
        behavior: Behavior,
        requires_admin: bool,
        runs: Arc<AtomicUsize>,
    }

    fn check(id: &'static str, behavior: Behavior) -> TestCheck {
        TestCheck {
            id,
            behavior,
            requires_admin: false,
            runs: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[async_trait]
    impl Check for TestCheck {
        fn id(&self) -> CheckId {
            CheckId::new(self.id)
        }
        fn title(&self) -> Text {
            Text::new("test.title")
        }
        fn category(&self) -> Category {
            Category::System
        }
        fn modes(&self) -> &'static [Mode] {
            HOME_AND_DESK
        }
        fn requires_admin(&self) -> bool {
            self.requires_admin
        }
        async fn run(&self, _ctx: &Ctx) -> CheckResult {
            self.runs.fetch_add(1, Ordering::SeqCst);
            match &self.behavior {
                Behavior::Ok => {}
                Behavior::Pending => std::future::pending::<()>().await,
                Behavior::Block(d) => std::thread::sleep(*d),
                Behavior::Panic => panic!("check exploded"),
                Behavior::Track { running, peak } => {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    running.fetch_sub(1, Ordering::SeqCst);
                }
            }
            CheckResult::evaluated(self.id(), self.category(), Text::new("test.ok"), vec![])
        }
    }

    fn ctx() -> Arc<Ctx> {
        Arc::new(Ctx {
            env: Environment::default(),
            probes: MockMachine::empty().probes(),
        })
    }

    async fn run(
        checks: Vec<TestCheck>,
        options: RunOptions,
        cancel: CancelToken,
    ) -> (Vec<CheckResult>, Vec<RunEvent>, Duration) {
        let checks: Vec<Arc<dyn Check>> = checks
            .into_iter()
            .map(|c| Arc::new(c) as Arc<dyn Check>)
            .collect();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let start = Instant::now();
        let results = run_checks(checks, ctx(), options, cancel, tx).await;
        let elapsed = start.elapsed();
        let mut events = Vec::new();
        while let Ok(e) = rx.try_recv() {
            events.push(e);
        }
        (results, events, elapsed)
    }

    fn opts(timeout_ms: u64) -> RunOptions {
        RunOptions {
            timeout: Duration::from_millis(timeout_ms),
            concurrency: 8,
        }
    }

    fn keys(results: &[CheckResult]) -> Vec<(String, Status, String)> {
        results
            .iter()
            .map(|r| (r.id().to_string(), r.status(), r.summary().key.clone()))
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hung_check_times_out_and_others_still_finish() {
        let (results, _, elapsed) = run(
            vec![
                check("a.first", Behavior::Ok),
                check("a.hung", Behavior::Pending),
                check("a.last", Behavior::Ok),
            ],
            opts(200),
            CancelToken::new(),
        )
        .await;

        assert_eq!(
            keys(&results),
            [
                ("a.first".into(), Status::Ok, "test.ok".into()),
                ("a.hung".into(), Status::Error, "error.timeout".into()),
                ("a.last".into(), Status::Ok, "test.ok".into()),
            ]
        );
        assert_eq!(results[1].summary().get("seconds"), Some("0.2"));
        assert!(
            results[1].duration_ms() >= 200,
            "{}",
            results[1].duration_ms()
        );
        assert!(elapsed < Duration::from_secs(2), "run took {elapsed:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn check_blocking_its_thread_still_times_out_on_time() {
        // The check holds its worker thread for 1.5 s; the timeout is
        // 200 ms. The result must not wait for the thread to come back.
        let (results, _, elapsed) = run(
            vec![check(
                "a.blocking",
                Behavior::Block(Duration::from_millis(1500)),
            )],
            opts(200),
            CancelToken::new(),
        )
        .await;
        assert_eq!(results[0].summary().key, "error.timeout");
        assert!(
            elapsed < Duration::from_millis(1000),
            "run took {elapsed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn panicking_check_becomes_an_error_result() {
        let (results, _, _) = run(
            vec![
                check("a.boom", Behavior::Panic),
                check("a.fine", Behavior::Ok),
            ],
            opts(1000),
            CancelToken::new(),
        )
        .await;
        assert_eq!(results[0].status(), Status::Error);
        assert_eq!(results[0].summary().key, "error.panic");
        assert_eq!(results[1].status(), Status::Ok);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_limit_is_respected() {
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let ids = ["c.a", "c.b", "c.c", "c.d", "c.e", "c.f", "c.g"];
        let checks = ids
            .into_iter()
            .map(|id| {
                check(
                    id,
                    Behavior::Track {
                        running: running.clone(),
                        peak: peak.clone(),
                    },
                )
            })
            .collect();
        let options = RunOptions {
            timeout: Duration::from_secs(5),
            concurrency: 2,
        };
        let (results, _, _) = run(checks, options, CancelToken::new()).await;
        assert!(results.iter().all(|r| r.status() == Status::Ok));
        assert_eq!(peak.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancel_stops_running_and_waiting_checks_quickly() {
        let cancel = CancelToken::new();
        let trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            trigger.cancel();
        });
        let options = RunOptions {
            timeout: Duration::from_secs(60),
            concurrency: 1,
        };
        let (results, _, elapsed) = run(
            vec![
                check("x.running", Behavior::Pending),
                check("x.waiting", Behavior::Pending),
            ],
            options,
            cancel,
        )
        .await;
        assert!(elapsed < Duration::from_secs(2), "run took {elapsed:?}");
        for r in &results {
            assert_eq!(
                (r.status(), r.summary().key.as_str()),
                (Status::Error, "error.cancelled")
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gated_check_never_runs_and_events_cover_every_check() {
        let admin_only = TestCheck {
            requires_admin: true,
            ..check("s.admin_only", Behavior::Ok)
        };
        let runs = admin_only.runs.clone();
        let (results, events, _) = run(
            vec![admin_only, check("s.plain", Behavior::Ok)],
            opts(1000),
            CancelToken::new(),
        )
        .await;

        assert_eq!(runs.load(Ordering::SeqCst), 0);
        assert_eq!(results[0].status(), Status::Skipped);
        assert_eq!(results[0].summary().key, "skip.requires_admin");

        let started: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                RunEvent::Started(id) => Some(id.to_string()),
                RunEvent::Finished(_) => None,
            })
            .collect();
        let finished: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                RunEvent::Finished(r) => Some(r.id().to_string()),
                RunEvent::Started(_) => None,
            })
            .collect();
        assert_eq!(started, ["s.plain"]);
        assert_eq!(finished.len(), 2);
        assert!(finished.contains(&"s.admin_only".to_string()));
    }

    #[tokio::test]
    async fn closed_event_receiver_does_not_stop_the_run() {
        let (tx, rx) = mpsc::unbounded_channel();
        drop(rx);
        let checks: Vec<Arc<dyn Check>> = vec![Arc::new(check("e.one", Behavior::Ok))];
        let results = run_checks(checks, ctx(), opts(1000), CancelToken::new(), tx).await;
        assert_eq!(results[0].status(), Status::Ok);
    }
}
