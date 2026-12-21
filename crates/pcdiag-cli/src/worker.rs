//! Worker process: layer 4 of the safety net (PLAN.md section 3.2).
//!
//! A Rust panic in a check is caught by the runner, but a native fault
//! (an access violation in a probe, as in the lab with TC_QUERY; a stack
//! overflow; a fail fast inside a Windows library) ends the process and
//! every result with it. So `run` does not run the checks itself: it
//! starts `pcdiag-cli worker`, a hidden command that runs them and sends
//! one JSON line per event on stdout, and watches it.
//!
//! When the worker dies:
//! - the one check that was running gets an `Error` "ended the program"
//!   with the exit code;
//! - with several running, each is run again alone in a new worker, so
//!   only the one that crashes again gets that error;
//! - checks not started yet go to a new worker.
//!
//! A worker that sends nothing for longer than the check timeout plus
//! [`WATCHDOG_SLACK`] is killed (the runner's own timeouts did not fire,
//! so the whole process hangs): its running checks get a timeout error.
//! The worker sits in a Job Object that kills it when `run` ends.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::{
    CancelToken, Category, Check, CheckId, CheckResult, Ctx, RunEvent, RunOptions, Text, run_checks,
};
use serde::{Deserialize, Serialize};

/// How long the worker may stay silent beyond the check timeout.
pub(crate) const WATCHDOG_SLACK: Duration = Duration::from_secs(10);

/// One line of the worker's stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Message {
    /// The check got a slot and started.
    Started(CheckId),
    /// Final result of one check.
    Finished(CheckResult),
}

/// How a worker ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum End {
    /// The process exited with this code (0: all done).
    Exited(i32),
    /// Silent for too long; killed.
    Hung,
    /// The scan was cancelled; killed.
    Cancelled,
    /// The process could not be started.
    SpawnFailed(String),
}

/// Everything one worker said, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkerRun {
    pub messages: Vec<Message>,
    pub end: End,
}

/// Starts a worker for a batch of checks and waits for it.
#[async_trait]
pub(crate) trait Launcher: Send + Sync {
    async fn run(&self, batch: &[CheckId], cancel: &CancelToken) -> WorkerRun;
}

/// Runs the batch in this process: for tests on mock probes, where a
/// crash would end the test anyway.
pub(crate) struct InProcess {
    pub checks: Vec<Arc<dyn Check>>,
    pub ctx: Arc<Ctx>,
    pub options: RunOptions,
}

#[async_trait]
impl Launcher for InProcess {
    async fn run(&self, batch: &[CheckId], cancel: &CancelToken) -> WorkerRun {
        let checks: Vec<Arc<dyn Check>> = self
            .checks
            .iter()
            .filter(|c| batch.contains(&c.id()))
            .cloned()
            .collect();
        let (events, mut received) = tokio::sync::mpsc::unbounded_channel();
        run_checks(
            checks,
            self.ctx.clone(),
            self.options,
            cancel.clone(),
            events,
        )
        .await;
        let mut messages = Vec::new();
        while let Ok(event) = received.try_recv() {
            messages.push(Message::from(event));
        }
        WorkerRun {
            messages,
            end: End::Exited(0),
        }
    }
}

impl From<RunEvent> for Message {
    fn from(event: RunEvent) -> Self {
        match event {
            RunEvent::Started(id) => Self::Started(id),
            RunEvent::Finished(result) => Self::Finished(result),
        }
    }
}

/// `0xC0000005` for an access violation: how Windows and WinDbg write it.
pub(crate) fn code_text(code: i32) -> String {
    format!("0x{:08X}", u32::from_ne_bytes(code.to_ne_bytes()))
}

/// Runs `checks` in workers started by `launcher`; results in the same
/// order as `checks`.
pub(crate) async fn supervise(
    checks: &[Arc<dyn Check>],
    launcher: &dyn Launcher,
    cancel: &CancelToken,
    timeout: Duration,
) -> Vec<CheckResult> {
    let categories: BTreeMap<CheckId, Category> =
        checks.iter().map(|c| (c.id(), c.category())).collect();
    let error = |id: &CheckId, text: Text| CheckResult::error(id.clone(), categories[id], text);
    let mut results: BTreeMap<CheckId, CheckResult> = BTreeMap::new();
    let mut queue: VecDeque<Vec<CheckId>> =
        VecDeque::from([checks.iter().map(|c| c.id()).collect()]);

    while let Some(batch) = queue.pop_front() {
        if cancel.is_cancelled() {
            for id in &batch {
                results.insert(id.clone(), error(id, Text::new("error.cancelled")));
            }
            continue;
        }
        let run = launcher.run(&batch, cancel).await;
        let mut started: Vec<CheckId> = Vec::new();
        for message in run.messages {
            match message {
                Message::Started(id) if batch.contains(&id) => started.push(id),
                Message::Finished(result) if batch.contains(result.id()) => {
                    results.insert(result.id().clone(), result);
                }
                // A worker answering for checks it was not given is
                // ignored: those get their own result anyway.
                Message::Started(_) | Message::Finished(_) => {}
            }
        }
        let running: Vec<CheckId> = started
            .into_iter()
            .filter(|id| !results.contains_key(id))
            .collect();
        let waiting: Vec<CheckId> = batch
            .iter()
            .filter(|id| !results.contains_key(*id) && !running.contains(id))
            .cloned()
            .collect();
        match run.end {
            End::Exited(0) if running.is_empty() && waiting.is_empty() => {}
            End::Cancelled => {
                for id in running.iter().chain(&waiting) {
                    results.insert(id.clone(), error(id, Text::new("error.cancelled")));
                }
            }
            End::SpawnFailed(why) => {
                for id in running.iter().chain(&waiting) {
                    results.insert(
                        id.clone(),
                        error(id, Text::new("error.worker_failed").arg("error", &why)),
                    );
                }
            }
            End::Hung => {
                for id in &running {
                    results.insert(
                        id.clone(),
                        error(
                            id,
                            Text::new("error.timeout").arg("seconds", timeout.as_secs_f64()),
                        ),
                    );
                }
                if !waiting.is_empty() {
                    queue.push_back(waiting);
                }
            }
            End::Exited(code) => {
                let crashed = |id: &CheckId| {
                    error(id, Text::new("error.crashed").arg("code", code_text(code)))
                };
                if running.is_empty() {
                    // Died outside any check (start-up, shutdown): give
                    // up on what is left rather than loop.
                    for id in &waiting {
                        results.insert(id.clone(), crashed(id));
                    }
                } else if running.len() == 1 {
                    results.insert(running[0].clone(), crashed(&running[0]));
                    if !waiting.is_empty() {
                        queue.push_back(waiting);
                    }
                } else {
                    // Which one? Each alone in its own worker first.
                    for id in running {
                        queue.push_front(vec![id]);
                    }
                    if !waiting.is_empty() {
                        queue.push_back(waiting);
                    }
                }
            }
        }
    }

    checks
        .iter()
        .map(|c| {
            results
                .remove(&c.id())
                .unwrap_or_else(|| error(&c.id(), Text::new("error.cancelled")))
        })
        .collect()
}

#[cfg(windows)]
pub(crate) use process::ProcessLauncher;

#[cfg(windows)]
mod process {
    use std::process::Stdio;

    use async_trait::async_trait;
    use pcdiag_core::{CancelToken, CheckId};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::Command;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows::core::PCWSTR;

    use super::{End, Launcher, Message, WATCHDOG_SLACK, WorkerRun};

    /// After the last result the worker shuts down in about a second
    /// (`SHUTDOWN_GRACE`); this is the most it gets.
    const EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    /// Starts `pcdiag-cli worker` (this same exe).
    pub(crate) struct ProcessLauncher {
        pub timeout_seconds: u64,
        pub offline: bool,
        job: Job,
    }

    impl ProcessLauncher {
        pub(crate) fn new(timeout_seconds: u64, offline: bool) -> Self {
            Self {
                timeout_seconds,
                offline,
                job: Job::new(),
            }
        }
    }

    /// A Job Object that kills its processes when the last handle closes,
    /// that is when `run` ends, however it ends.
    struct Job(Option<HANDLE>);

    // SAFETY: a job handle is a kernel handle, usable from any thread.
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    impl Job {
        fn new() -> Self {
            // SAFETY: plain Win32 calls with a local, fully initialised
            // structure; failure leaves the worker without a job, which
            // only loses the clean-up when `run` itself is killed.
            let handle = unsafe {
                CreateJobObjectW(None, PCWSTR::null()).ok().filter(|job| {
                    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                    SetInformationJobObject(
                        *job,
                        JobObjectExtendedLimitInformation,
                        (&raw const limits).cast(),
                        u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                            .unwrap_or(0),
                    )
                    .is_ok()
                })
            };
            Self(handle)
        }

        fn assign(&self, child: &tokio::process::Child) {
            if let (Some(job), Some(process)) = (self.0, child.raw_handle()) {
                // SAFETY: both handles are open for the call.
                let _ = unsafe { AssignProcessToJobObject(job, HANDLE(process)) };
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            if let Some(job) = self.0 {
                // SAFETY: the handle was opened by CreateJobObjectW.
                let _ = unsafe { CloseHandle(job) };
            }
        }
    }

    #[async_trait]
    impl Launcher for ProcessLauncher {
        async fn run(&self, batch: &[CheckId], cancel: &CancelToken) -> WorkerRun {
            let exe = match std::env::current_exe() {
                Ok(exe) => exe,
                Err(err) => {
                    return WorkerRun {
                        messages: Vec::new(),
                        end: End::SpawnFailed(err.to_string()),
                    };
                }
            };
            let ids: Vec<&str> = batch.iter().map(CheckId::as_str).collect();
            let mut command = Command::new(exe);
            command
                .arg("worker")
                .arg("--checks")
                .arg(ids.join(","))
                .arg("--timeout")
                .arg(self.timeout_seconds.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            if self.offline {
                command.arg("--offline");
            }
            let mut child = match command.spawn() {
                Ok(child) => child,
                Err(err) => {
                    return WorkerRun {
                        messages: Vec::new(),
                        end: End::SpawnFailed(err.to_string()),
                    };
                }
            };
            self.job.assign(&child);
            let Some(stdout) = child.stdout.take() else {
                let _ = child.kill().await;
                return WorkerRun {
                    messages: Vec::new(),
                    end: End::SpawnFailed("no stdout".into()),
                };
            };
            let mut lines = BufReader::new(stdout).lines();
            let silence = std::time::Duration::from_secs(self.timeout_seconds) + WATCHDOG_SLACK;
            let mut messages = Vec::new();
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        let _ = child.kill().await;
                        return WorkerRun { messages, end: End::Cancelled };
                    }
                    line = tokio::time::timeout(silence, lines.next_line()) => match line {
                        Ok(Ok(Some(line))) => {
                            // A line that is not a message (it cannot be
                            // one of ours) is skipped, not fatal.
                            if let Ok(message) = serde_json::from_str::<Message>(&line) {
                                messages.push(message);
                            }
                        }
                        Ok(Ok(None) | Err(_)) => break,
                        Err(_) => {
                            let _ = child.kill().await;
                            return WorkerRun { messages, end: End::Hung };
                        }
                    },
                }
            }
            let end = match tokio::time::timeout(EXIT_WAIT, child.wait()).await {
                Ok(Ok(status)) => End::Exited(status.code().unwrap_or(-1)),
                Ok(Err(_)) => End::Exited(-1),
                Err(_) => {
                    let _ = child.kill().await;
                    // Every result arrived; only the shutdown hung.
                    End::Exited(0)
                }
            };
            WorkerRun { messages, end }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use pcdiag_core::{Ctx, HOME_AND_DESK, Mode, Status};

    use super::*;

    struct Named(&'static str);

    #[async_trait]
    impl Check for Named {
        fn id(&self) -> CheckId {
            CheckId::new(self.0)
        }
        fn title(&self) -> Text {
            Text::new("t")
        }
        fn category(&self) -> Category {
            Category::System
        }
        fn modes(&self) -> &'static [Mode] {
            HOME_AND_DESK
        }
        async fn run(&self, _: &Ctx) -> CheckResult {
            unreachable!("the fake launcher runs nothing")
        }
    }

    fn checks(ids: &[&'static str]) -> Vec<Arc<dyn Check>> {
        ids.iter()
            .map(|id| Arc::new(Named(id)) as Arc<dyn Check>)
            .collect()
    }

    fn ok(id: &str) -> Message {
        Message::Finished(CheckResult::evaluated(
            CheckId::new(id),
            Category::System,
            Text::new("ok"),
            Vec::new(),
        ))
    }

    fn started(id: &str) -> Message {
        Message::Started(CheckId::new(id))
    }

    /// Plays a script: for each batch, the messages and the end. Records
    /// the batches it was given.
    type Play = Box<dyn Fn(&[&str]) -> WorkerRun + Send + Sync>;

    struct Script {
        play: Play,
        batches: Mutex<Vec<Vec<String>>>,
    }

    impl Script {
        fn new(play: impl Fn(&[&str]) -> WorkerRun + Send + Sync + 'static) -> Self {
            Self {
                play: Box::new(play),
                batches: Mutex::new(Vec::new()),
            }
        }

        fn batches(&self) -> Vec<Vec<String>> {
            self.batches.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl Launcher for Script {
        async fn run(&self, batch: &[CheckId], _: &CancelToken) -> WorkerRun {
            let ids: Vec<&str> = batch.iter().map(CheckId::as_str).collect();
            self.batches
                .lock()
                .unwrap()
                .push(ids.iter().map(|s| (*s).to_owned()).collect());
            (self.play)(&ids)
        }
    }

    /// Every check that is started succeeds, except `crash`, which ends
    /// the worker at once (after the others that started with it).
    fn crashing_on(crash: &'static str, parallel: usize) -> Script {
        Script::new(move |batch| {
            let mut messages = Vec::new();
            let wave = &batch[..batch.len().min(parallel)];
            for id in wave {
                messages.push(started(id));
            }
            if wave.contains(&crash) {
                return WorkerRun {
                    messages,
                    end: End::Exited(i32::from_ne_bytes(0xC000_0005_u32.to_ne_bytes())),
                };
            }
            for id in batch {
                if !wave.contains(id) {
                    messages.push(started(id));
                }
                messages.push(ok(id));
            }
            WorkerRun {
                messages,
                end: End::Exited(0),
            }
        })
    }

    fn keys(results: &[CheckResult]) -> Vec<(&str, &str)> {
        results
            .iter()
            .map(|r| (r.id().as_str(), r.summary().key.as_str()))
            .collect()
    }

    async fn run(ids: &[&'static str], launcher: &Script) -> Vec<CheckResult> {
        supervise(
            &checks(ids),
            launcher,
            &CancelToken::new(),
            Duration::from_secs(10),
        )
        .await
    }

    #[tokio::test]
    async fn healthy_worker_runs_once() {
        let script = crashing_on("none.check", 8);
        let results = run(&["a.one", "b.two"], &script).await;
        assert_eq!(keys(&results), [("a.one", "ok"), ("b.two", "ok")]);
        assert_eq!(script.batches().len(), 1);
    }

    #[tokio::test]
    async fn the_only_running_check_is_blamed() {
        // One at a time: b.two is alone when the worker dies.
        let script = crashing_on("b.two", 1);
        let results = run(&["b.two", "a.one", "c.three"], &script).await;
        assert_eq!(
            keys(&results),
            [
                ("b.two", "error.crashed"),
                ("a.one", "ok"),
                ("c.three", "ok")
            ]
        );
        assert_eq!(results[0].status(), Status::Error);
        assert_eq!(results[0].summary().get("code"), Some("0xC0000005"));
        assert_eq!(
            script.batches(),
            [vec!["b.two", "a.one", "c.three"], vec!["a.one", "c.three"]]
        );
    }

    #[tokio::test]
    async fn several_running_are_retried_alone() {
        // a.one and b.two run together when b.two crashes: only b.two,
        // run alone, crashes again; a.one gets its own result.
        let script = crashing_on("b.two", 2);
        let results = run(&["a.one", "b.two", "c.three"], &script).await;
        assert_eq!(
            keys(&results),
            [
                ("a.one", "ok"),
                ("b.two", "error.crashed"),
                ("c.three", "ok")
            ]
        );
        let batches = script.batches();
        assert_eq!(batches[0], ["a.one", "b.two", "c.three"]);
        assert!(batches.contains(&vec!["a.one".to_owned()]));
        assert!(batches.contains(&vec!["b.two".to_owned()]));
        assert!(batches.contains(&vec!["c.three".to_owned()]));
    }

    #[tokio::test]
    async fn a_worker_dying_before_any_check_does_not_loop() {
        let script = Script::new(|_| WorkerRun {
            messages: Vec::new(),
            end: End::Exited(i32::from_ne_bytes(0xC000_0409_u32.to_ne_bytes())),
        });
        let results = run(&["a.one", "b.two"], &script).await;
        assert_eq!(
            keys(&results),
            [("a.one", "error.crashed"), ("b.two", "error.crashed")]
        );
        assert_eq!(script.batches().len(), 1);
    }

    #[tokio::test]
    async fn a_silent_worker_times_its_running_checks_out() {
        let script = Script::new(|batch| {
            if batch.len() > 1 {
                WorkerRun {
                    messages: vec![started("a.one")],
                    end: End::Hung,
                }
            } else {
                WorkerRun {
                    messages: vec![started(batch[0]), ok(batch[0])],
                    end: End::Exited(0),
                }
            }
        });
        let results = run(&["a.one", "b.two"], &script).await;
        assert_eq!(
            keys(&results),
            [("a.one", "error.timeout"), ("b.two", "ok")]
        );
    }

    #[tokio::test]
    async fn cancelling_starts_no_new_worker() {
        let cancel = CancelToken::new();
        let script = {
            let cancel = cancel.clone();
            Script::new(move |_| {
                cancel.cancel();
                WorkerRun {
                    messages: vec![started("a.one"), ok("a.one"), started("b.two")],
                    end: End::Cancelled,
                }
            })
        };
        let results = supervise(
            &checks(&["a.one", "b.two", "c.three"]),
            &script,
            &cancel,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(
            keys(&results),
            [
                ("a.one", "ok"),
                ("b.two", "error.cancelled"),
                ("c.three", "error.cancelled")
            ]
        );
        assert_eq!(script.batches().len(), 1);
    }

    #[test]
    fn messages_round_trip_as_json_lines() {
        for message in [started("a.one"), ok("a.one")] {
            let line = serde_json::to_string(&message).unwrap();
            assert!(!line.contains('\n'));
            assert_eq!(serde_json::from_str::<Message>(&line).unwrap(), message);
        }
    }

    /// Texts the supervisor writes itself, with the arguments it gives.
    #[test]
    fn supervisor_texts_have_templates() {
        let c = pcdiag_core::locale::Catalog::polish();
        for text in [
            Text::new("error.crashed").arg("code", "0xC0000005"),
            Text::new("error.worker_failed").arg("error", "x"),
        ] {
            assert!(c.contains(&text.key), "{}", text.key);
            for arg in c.required_args(&text.key) {
                assert!(text.get(&arg).is_some(), "{} needs {arg}", text.key);
            }
        }
    }

    #[test]
    fn codes_are_written_like_windows_does() {
        assert_eq!(
            code_text(i32::from_ne_bytes(0xC000_0005_u32.to_ne_bytes())),
            "0xC0000005"
        );
        assert_eq!(code_text(1), "0x00000001");
    }
}
