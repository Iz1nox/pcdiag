//! Worker thread pool for blocking calls that need per-thread state, such
//! as COM (PLAN.md section 3.2, layer 2).
//!
//! - Each worker creates its own state on its own thread (for COM:
//!   `CoInitializeEx` plus cached connections), so the state never has to
//!   be `Send`.
//! - A caller waits for its job with a deadline. When the deadline passes,
//!   the worker running the job is assumed stuck ("poisoned") and a spare
//!   worker is started in its place, up to `max_spares`.
//! - When the spares are used up, the pool is exhausted: every later call
//!   fails at once with `Unavailable` instead of queueing behind stuck
//!   threads. That itself is a useful diagnosis ("WMI is not responding").
//!
//! Stuck threads are never joined; they end with the process.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use pcdiag_core::{ProbeError, ProbeResult};
use tokio::sync::oneshot;

/// Work done on a pool thread.
pub trait Executor: Send + Sync + 'static {
    /// Per-thread state, created on the worker thread.
    type State;
    type Request: Send + 'static;
    type Response: Send + 'static;

    /// Called once on each new worker thread.
    fn init(&self) -> ProbeResult<Self::State>;

    /// Runs one request. `timeout` is the time left until the caller's
    /// deadline; executors that can stop on their own (layer 1) should
    /// return `ProbeError::Timeout` within it.
    fn run(
        &self,
        state: &mut Self::State,
        request: Self::Request,
        timeout: Duration,
    ) -> ProbeResult<Self::Response>;
}

struct Job<E: Executor> {
    request: E::Request,
    deadline: Instant,
    reply: oneshot::Sender<ProbeResult<E::Response>>,
}

struct Shared<E: Executor> {
    executor: E,
    queue: Mutex<mpsc::Receiver<Job<E>>>,
    name: String,
}

/// A pool of worker threads running one executor.
pub struct Pool<E: Executor> {
    shared: Arc<Shared<E>>,
    sender: Mutex<mpsc::Sender<Job<E>>>,
    spares_left: AtomicUsize,
    exhausted: AtomicBool,
    grace: Duration,
}

impl<E: Executor> Pool<E> {
    /// Starts `workers` threads named `name-N`.
    ///
    /// `grace` is how long past the deadline the caller still waits for
    /// an executor that times out on its own, before declaring the worker
    /// stuck. It keeps a slow-but-working call from burning a spare.
    #[must_use]
    pub fn new(
        name: &str,
        executor: E,
        workers: usize,
        max_spares: usize,
        grace: Duration,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();
        let pool = Self {
            shared: Arc::new(Shared {
                executor,
                queue: Mutex::new(receiver),
                name: name.to_owned(),
            }),
            sender: Mutex::new(sender),
            spares_left: AtomicUsize::new(max_spares),
            exhausted: AtomicBool::new(false),
            grace,
        };
        for n in 0..workers.max(1) {
            pool.start_worker(n);
        }
        pool
    }

    fn start_worker(&self, n: usize) {
        let shared = self.shared.clone();
        let spawned = thread::Builder::new()
            .name(format!("{}-{n}", shared.name))
            .spawn(move || worker_loop(&shared));
        // If the OS refuses a new thread, callers time out and the pool
        // ends up exhausted, which is the honest outcome.
        drop(spawned);
    }

    /// True once all spares were used for stuck workers.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.exhausted.load(Ordering::SeqCst)
    }

    /// Runs `request` on a pool thread. `timeout` counts from now, so time
    /// spent in the queue is included.
    pub async fn call(&self, request: E::Request, timeout: Duration) -> ProbeResult<E::Response> {
        if self.is_exhausted() {
            return Err(exhausted_error(&self.shared.name));
        }
        let (reply, answer) = oneshot::channel();
        let job = Job {
            request,
            deadline: Instant::now() + timeout,
            reply,
        };
        if self
            .sender
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(job)
            .is_err()
        {
            return Err(ProbeError::Unavailable(format!(
                "{} worker pool stopped",
                self.shared.name
            )));
        }

        match tokio::time::timeout(timeout + self.grace, answer).await {
            Ok(Ok(result)) => result,
            // Worker died without answering (panic inside the executor).
            Ok(Err(_)) => Err(ProbeError::Other(format!(
                "{} worker stopped while running a request",
                self.shared.name
            ))),
            Err(_) => {
                self.replace_stuck_worker();
                Err(ProbeError::Timeout)
            }
        }
    }

    fn replace_stuck_worker(&self) {
        match self.take_spare() {
            Some(left) => self.start_worker(1000 + left),
            None => self.exhausted.store(true, Ordering::SeqCst),
        }
    }

    /// Takes one spare; returns how many are left, or `None` when there
    /// was none. (A plain CAS loop: `fetch_update` is deprecated in newer
    /// Rust and its replacement does not exist in our minimum version.)
    fn take_spare(&self) -> Option<usize> {
        let mut left = self.spares_left.load(Ordering::SeqCst);
        loop {
            let next = left.checked_sub(1)?;
            match self
                .spares_left
                .compare_exchange(left, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Some(next),
                Err(actual) => left = actual,
            }
        }
    }
}

fn exhausted_error(name: &str) -> ProbeError {
    ProbeError::Unavailable(format!("{name} is not responding"))
}

fn worker_loop<E: Executor>(shared: &Shared<E>) {
    let mut state = match shared.executor.init() {
        Ok(state) => Some(state),
        Err(err) => {
            // Keep serving the queue so callers get the init error quickly
            // instead of a timeout.
            serve_failing(shared, &err);
            return;
        }
    };
    loop {
        let Some(job) = next_job(shared) else { return };
        let state = state.as_mut().expect("state exists after init");
        let left = job.deadline.saturating_duration_since(Instant::now());
        let result = if left.is_zero() {
            // Waited in the queue past the deadline; the caller is gone.
            Err(ProbeError::Timeout)
        } else {
            shared.executor.run(state, job.request, left)
        };
        // The caller may have given up already; that is fine.
        let _ = job.reply.send(result);
    }
}

fn serve_failing<E: Executor>(shared: &Shared<E>, err: &ProbeError) {
    while let Some(job) = next_job(shared) {
        let _ = job.reply.send(Err(err.clone()));
    }
}

fn next_job<E: Executor>(shared: &Shared<E>) -> Option<Job<E>> {
    shared
        .queue
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .recv()
        .ok()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// Fake executor: "hang" blocks the thread for a long time, "ok"
    /// answers at once. Counts how many threads were initialised.
    struct Fake {
        inits: Arc<AtomicUsize>,
        fail_init: bool,
    }

    impl Executor for Fake {
        type State = ();
        type Request = &'static str;
        type Response = String;

        fn init(&self) -> ProbeResult<()> {
            self.inits.fetch_add(1, Ordering::SeqCst);
            if self.fail_init {
                Err(ProbeError::Unavailable("COM init failed".into()))
            } else {
                Ok(())
            }
        }

        fn run(&self, (): &mut (), request: &'static str, left: Duration) -> ProbeResult<String> {
            match request {
                // Layer 1 behaviour: gives up on its own at the deadline.
                "self_timeout" => {
                    thread::sleep(left);
                    return Err(ProbeError::Timeout);
                }
                "hang" => thread::sleep(Duration::from_secs(30)),
                "slow" => thread::sleep(Duration::from_millis(300)),
                _ => {}
            }
            Ok(format!("done {request}"))
        }
    }

    fn pool(workers: usize, spares: usize) -> (Pool<Fake>, Arc<AtomicUsize>) {
        let inits = Arc::new(AtomicUsize::new(0));
        let fake = Fake {
            inits: inits.clone(),
            fail_init: false,
        };
        (
            Pool::new("fake", fake, workers, spares, Duration::ZERO),
            inits,
        )
    }

    const SHORT: Duration = Duration::from_millis(150);
    const LONG: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn answers_requests() {
        let (pool, _) = pool(2, 0);
        assert_eq!(pool.call("a", LONG).await.unwrap(), "done a");
        assert_eq!(pool.call("b", LONG).await.unwrap(), "done b");
    }

    #[tokio::test]
    async fn stuck_worker_is_replaced_and_pool_keeps_working() {
        let (pool, inits) = pool(1, 1);
        assert_eq!(pool.call("hang", SHORT).await, Err(ProbeError::Timeout));
        // The only original worker is stuck; the spare answers.
        assert_eq!(pool.call("after", LONG).await.unwrap(), "done after");
        assert!(!pool.is_exhausted());
        // Workers init lazily on their thread; wait until both did.
        let start = Instant::now();
        while inits.load(Ordering::SeqCst) < 2 && start.elapsed() < LONG {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(inits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn without_spares_left_the_pool_fails_fast() {
        let (pool, _) = pool(1, 1);
        assert_eq!(pool.call("hang", SHORT).await, Err(ProbeError::Timeout));
        assert_eq!(pool.call("hang", SHORT).await, Err(ProbeError::Timeout));
        assert!(pool.is_exhausted());

        let start = Instant::now();
        let err = pool.call("ok", LONG).await.unwrap_err();
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(
            err,
            ProbeError::Unavailable("fake is not responding".into())
        );
    }

    #[tokio::test]
    async fn executor_timing_out_on_its_own_does_not_use_a_spare() {
        let fake = Fake {
            inits: Arc::new(AtomicUsize::new(0)),
            fail_init: false,
        };
        // No spares at all: a worker declared stuck would exhaust the pool.
        let pool = Pool::new("fake", fake, 1, 0, Duration::from_millis(500));
        assert_eq!(
            pool.call("self_timeout", SHORT).await,
            Err(ProbeError::Timeout)
        );
        assert!(!pool.is_exhausted());
        assert_eq!(pool.call("ok", LONG).await.unwrap(), "done ok");
    }

    #[tokio::test]
    async fn init_failure_is_reported_quickly() {
        let fake = Fake {
            inits: Arc::new(AtomicUsize::new(0)),
            fail_init: true,
        };
        let pool = Pool::new("fake", fake, 1, 0, Duration::ZERO);
        let start = Instant::now();
        let err = pool.call("a", LONG).await.unwrap_err();
        assert_eq!(err, ProbeError::Unavailable("COM init failed".into()));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn workers_run_in_parallel() {
        let (pool, _) = pool(4, 0);
        let pool = Arc::new(pool);
        let start = Instant::now();
        let calls: Vec<_> = (0..4)
            .map(|_| {
                let pool = pool.clone();
                tokio::spawn(async move { pool.call("slow", LONG).await })
            })
            .collect();
        for c in calls {
            assert!(c.await.unwrap().is_ok());
        }
        // Four 300 ms jobs: ~300 ms in parallel, 1.2 s one after another.
        assert!(
            start.elapsed() < Duration::from_millis(900),
            "{:?}",
            start.elapsed()
        );
    }
}
