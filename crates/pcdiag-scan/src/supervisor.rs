//! Worker process: layer 4 of the safety net (PLAN.md section 3.2).
//!
//! A Rust panic in a check is caught by the runner, but a native fault
//! (an access violation in a probe, as in the lab with TC_QUERY; a stack
//! overflow; a fail fast inside a Windows library) ends the process and
//! every result with it. So a scan does not run the checks itself: it
//! starts the same exe again with the hidden command `worker` (see
//! [`crate::serve`]), which runs them and sends one JSON line per event
//! on stdout, and watches it.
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
//! The worker sits in a Job Object that kills it when the scanning
//! process ends.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::{
    CancelToken, Category, Check, CheckId, CheckResult, Ctx, RunEvent, RunOptions, Text, run_checks,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

/// How long the worker may stay silent beyond the check timeout.
pub const WATCHDOG_SLACK: Duration = Duration::from_secs(10);

/// One line of the worker's stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Message {
    /// The check got a slot and started.
    Started(CheckId),
    /// Final result of one check.
    Finished(CheckResult),
}

/// How a worker ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// The process exited with this code (0: all done).
    Exited(i32),
    /// Silent for too long; killed.
    Hung,
    /// The scan was cancelled; killed.
    Cancelled,
    /// The process could not be started.
    SpawnFailed(String),
}

/// Starts a worker for a batch of checks and waits for it. What the
/// worker says goes to `messages` at once, not when it ends.
#[async_trait]
pub trait Launcher: Send + Sync {
    async fn run(
        &self,
        batch: &[CheckId],
        cancel: &CancelToken,
        messages: UnboundedSender<Message>,
    ) -> End;
}

/// Runs the batch in this process: for tests on mock probes, where a
/// crash would end the test anyway.
pub struct InProcess {
    pub checks: Vec<Arc<dyn Check>>,
    pub ctx: Arc<Ctx>,
    pub options: RunOptions,
}

#[async_trait]
impl Launcher for InProcess {
    async fn run(
        &self,
        batch: &[CheckId],
        cancel: &CancelToken,
        messages: UnboundedSender<Message>,
    ) -> End {
        let checks: Vec<Arc<dyn Check>> = self
            .checks
            .iter()
            .filter(|c| batch.contains(&c.id()))
            .cloned()
            .collect();
        let (events, mut received) = unbounded_channel();
        let mut run = std::pin::pin!(run_checks(
            checks,
            self.ctx.clone(),
            self.options,
            cancel.clone(),
            events,
        ));
        loop {
            tokio::select! {
                biased;
                Some(event) = received.recv() => {
                    let _ = messages.send(event.into());
                }
                _ = &mut run => break,
            }
        }
        while let Ok(event) = received.try_recv() {
            let _ = messages.send(event.into());
        }
        End::Exited(0)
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
pub fn code_text(code: i32) -> String {
    format!("0x{:08X}", u32::from_ne_bytes(code.to_ne_bytes()))
}

/// Results so far. Every result goes through [`Board::finish`], so each
/// check is reported as finished exactly once.
struct Board<'a> {
    categories: BTreeMap<CheckId, Category>,
    results: BTreeMap<CheckId, CheckResult>,
    progress: &'a (dyn Fn(&Message) + Sync),
}

impl Board<'_> {
    fn finish(&mut self, result: CheckResult) {
        if !self.has(result.id()) {
            let id = result.id().clone();
            let message = Message::Finished(result);
            (self.progress)(&message);
            if let Message::Finished(result) = message {
                self.results.insert(id, result);
            }
        }
    }

    fn fail(&mut self, id: &CheckId, text: Text) {
        self.finish(CheckResult::error(id.clone(), self.categories[id], text));
    }

    fn has(&self, id: &CheckId) -> bool {
        self.results.contains_key(id)
    }

    /// Takes one message about `batch`. A worker answering for checks it
    /// was not given is ignored: those get their own result anyway.
    fn receive(&mut self, message: Message, batch: &[CheckId], started: &mut Vec<CheckId>) {
        match message {
            Message::Started(id) if batch.contains(&id) => {
                (self.progress)(&Message::Started(id.clone()));
                started.push(id);
            }
            Message::Finished(result) if batch.contains(result.id()) => self.finish(result),
            Message::Started(_) | Message::Finished(_) => {}
        }
    }
}

/// Runs `checks` in workers started by `launcher`; results in the same
/// order as `checks`.
///
/// `progress` hears about every start and result as it happens. Each
/// check finishes exactly once; it can start twice, when it is run again
/// after a crash.
pub async fn supervise(
    checks: &[Arc<dyn Check>],
    launcher: &dyn Launcher,
    cancel: &CancelToken,
    timeout: Duration,
    progress: &(dyn Fn(&Message) + Sync),
) -> Vec<CheckResult> {
    let mut board = Board {
        categories: checks.iter().map(|c| (c.id(), c.category())).collect(),
        results: BTreeMap::new(),
        progress,
    };
    let mut queue: VecDeque<Vec<CheckId>> =
        VecDeque::from([checks.iter().map(|c| c.id()).collect()]);

    while let Some(batch) = queue.pop_front() {
        if cancel.is_cancelled() {
            for id in &batch {
                board.fail(id, Text::new("error.cancelled"));
            }
            continue;
        }
        let mut started: Vec<CheckId> = Vec::new();
        let (messages, mut inbox) = unbounded_channel();
        let mut run = launcher.run(&batch, cancel, messages);
        let end = loop {
            tokio::select! {
                biased;
                Some(message) = inbox.recv() => board.receive(message, &batch, &mut started),
                end = &mut run => break end,
            }
        };
        drop(run);
        while let Ok(message) = inbox.try_recv() {
            board.receive(message, &batch, &mut started);
        }
        let running: Vec<CheckId> = started.into_iter().filter(|id| !board.has(id)).collect();
        let waiting: Vec<CheckId> = batch
            .iter()
            .filter(|id| !board.has(id) && !running.contains(id))
            .cloned()
            .collect();
        match end {
            End::Exited(0) if running.is_empty() && waiting.is_empty() => {}
            End::Cancelled => {
                for id in running.iter().chain(&waiting) {
                    board.fail(id, Text::new("error.cancelled"));
                }
            }
            End::SpawnFailed(why) => {
                for id in running.iter().chain(&waiting) {
                    board.fail(id, Text::new("error.worker_failed").arg("error", &why));
                }
            }
            End::Hung => {
                for id in &running {
                    board.fail(
                        id,
                        Text::new("error.timeout").arg("seconds", timeout.as_secs_f64()),
                    );
                }
                if !waiting.is_empty() {
                    queue.push_back(waiting);
                }
            }
            End::Exited(code) => {
                let crashed = Text::new("error.crashed").arg("code", code_text(code));
                if running.is_empty() {
                    // Died outside any check (start-up, shutdown): give
                    // up on what is left rather than loop.
                    for id in &waiting {
                        board.fail(id, crashed.clone());
                    }
                } else if running.len() == 1 {
                    board.fail(&running[0], crashed);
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

    for check in checks {
        // Does nothing for a check that has its result.
        board.fail(&check.id(), Text::new("error.cancelled"));
    }
    checks
        .iter()
        .filter_map(|c| board.results.remove(&c.id()))
        .collect()
}

#[cfg(windows)]
pub(crate) use process::Job;
#[cfg(windows)]
pub use process::ProcessLauncher;

#[cfg(windows)]
mod process {
    use std::os::windows::io::RawHandle;
    use std::process::Stdio;

    use async_trait::async_trait;
    use pcdiag_core::{CancelToken, CheckId};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::Command;
    use tokio::sync::mpsc::UnboundedSender;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows::core::PCWSTR;

    use super::{End, Launcher, Message, WATCHDOG_SLACK};
    use crate::WorkerArgs;

    /// After the last result the worker shuts down in about a second
    /// (`SHUTDOWN_GRACE`); this is the most it gets.
    const EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    /// Starts `<this exe> worker`: `pcdiag-cli.exe` and `pcdiag.exe` both
    /// understand it.
    pub struct ProcessLauncher {
        pub timeout_seconds: u64,
        pub offline: bool,
        job: Job,
    }

    impl ProcessLauncher {
        pub fn new(timeout_seconds: u64, offline: bool) -> Self {
            Self {
                timeout_seconds,
                offline,
                job: Job::new(),
            }
        }
    }

    /// A Job Object that kills its processes when the last handle closes,
    /// that is when the scanning process ends, however it ends.
    pub(crate) struct Job(Option<HANDLE>);

    // SAFETY: a job handle is a kernel handle, usable from any thread.
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    impl Job {
        pub(crate) fn new() -> Self {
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

        /// `process` must be open.
        pub(crate) fn assign(&self, process: Option<RawHandle>) {
            if let (Some(job), Some(process)) = (self.0, process) {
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
        async fn run(
            &self,
            batch: &[CheckId],
            cancel: &CancelToken,
            messages: UnboundedSender<Message>,
        ) -> End {
            let exe = match std::env::current_exe() {
                Ok(exe) => exe,
                Err(err) => {
                    return End::SpawnFailed(err.to_string());
                }
            };
            let args = WorkerArgs {
                checks: batch.iter().map(|id| id.as_str().to_owned()).collect(),
                timeout: self.timeout_seconds,
                offline: self.offline,
            };
            let mut command = Command::new(exe);
            command
                .args(args.to_args())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let mut child = match command.spawn() {
                Ok(child) => child,
                Err(err) => {
                    return End::SpawnFailed(err.to_string());
                }
            };
            self.job.assign(child.raw_handle());
            let Some(stdout) = child.stdout.take() else {
                let _ = child.kill().await;
                return End::SpawnFailed("no stdout".into());
            };
            let mut lines = BufReader::new(stdout).lines();
            let silence = std::time::Duration::from_secs(self.timeout_seconds) + WATCHDOG_SLACK;
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        let _ = child.kill().await;
                        return End::Cancelled;
                    }
                    line = tokio::time::timeout(silence, lines.next_line()) => match line {
                        Ok(Ok(Some(line))) => {
                            // A line that is not a message (it cannot be
                            // one of ours) is skipped, not fatal.
                            if let Ok(message) = serde_json::from_str::<Message>(&line) {
                                let _ = messages.send(message);
                            }
                        }
                        Ok(Ok(None) | Err(_)) => break,
                        Err(_) => {
                            let _ = child.kill().await;
                            return End::Hung;
                        }
                    },
                }
            }
            match tokio::time::timeout(EXIT_WAIT, child.wait()).await {
                Ok(Ok(status)) => End::Exited(status.code().unwrap_or(-1)),
                Ok(Err(_)) => End::Exited(-1),
                Err(_) => {
                    let _ = child.kill().await;
                    // Every result arrived; only the shutdown hung.
                    End::Exited(0)
                }
            }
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

    /// Everything one worker says, and how it ends.
    struct WorkerRun {
        messages: Vec<Message>,
        end: End,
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
        async fn run(
            &self,
            batch: &[CheckId],
            _: &CancelToken,
            messages: UnboundedSender<Message>,
        ) -> End {
            let ids: Vec<&str> = batch.iter().map(CheckId::as_str).collect();
            self.batches
                .lock()
                .unwrap()
                .push(ids.iter().map(|s| (*s).to_owned()).collect());
            let run = (self.play)(&ids);
            for message in run.messages {
                messages.send(message).unwrap();
            }
            run.end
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

    /// Runs the script; also checks that the progress reported exactly
    /// the results that came back, each once.
    async fn run(ids: &[&'static str], launcher: &Script) -> Vec<CheckResult> {
        let finished = Mutex::new(Vec::new());
        let results = supervise(
            &checks(ids),
            launcher,
            &CancelToken::new(),
            Duration::from_secs(10),
            &|message| {
                if let Message::Finished(result) = message {
                    finished.lock().unwrap().push(result.clone());
                }
            },
        )
        .await;
        let mut finished = finished.into_inner().unwrap();
        finished.sort_by_key(|r| ids.iter().position(|id| *id == r.id().as_str()));
        assert_eq!(finished, results);
        results
    }

    /// The window shows progress, so a result must arrive while the
    /// worker still runs, not when it ends.
    #[tokio::test]
    async fn progress_is_reported_while_the_worker_runs() {
        struct Waiting(tokio::sync::Notify);

        #[async_trait]
        impl Launcher for Waiting {
            async fn run(
                &self,
                _: &[CheckId],
                _: &CancelToken,
                messages: UnboundedSender<Message>,
            ) -> End {
                messages.send(started("a.one")).unwrap();
                messages.send(ok("a.one")).unwrap();
                self.0.notified().await;
                End::Exited(0)
            }
        }

        let launcher = Waiting(tokio::sync::Notify::new());
        let scan = async {
            supervise(
                &checks(&["a.one"]),
                &launcher,
                &CancelToken::new(),
                Duration::from_secs(10),
                // The worker ends only after its result was reported.
                &|message| {
                    if matches!(message, Message::Finished(_)) {
                        launcher.0.notify_one();
                    }
                },
            )
            .await
        };
        let results = tokio::time::timeout(Duration::from_secs(5), scan)
            .await
            .expect("the result came only after the end of the worker");
        assert_eq!(keys(&results), [("a.one", "ok")]);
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
            &|_| {},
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
