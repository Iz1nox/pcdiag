//! After a fix: looks in the background whether it has worked, while the
//! program is open, and shows the answer at the bottom of the window.

use std::time::{Duration, Instant};

use pcdiag_checks::followup::{Plan, Verdict, look};
use pcdiag_core::fix::Fix;
use pcdiag_core::{Ctx, Environment, Text};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

/// One look; the probes have shorter limits of their own.
const LOOK_LIMIT: Duration = Duration::from_secs(30);

/// Sends one answer, never `Waiting`. Stops when the receiver is gone.
/// `since`: when the fix started, in seconds since 1970.
pub fn watch(
    fix: &'static Fix,
    plan: Plan,
    since: i64,
    offline: bool,
) -> UnboundedReceiver<Verdict> {
    let (sender, receiver) = unbounded_channel();
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        runtime.block_on(follow(fix, plan, since, offline, &sender));
        // A probe call that hangs must not keep this thread.
        runtime.shutdown_background();
    });
    receiver
}

async fn follow(
    fix: &'static Fix,
    plan: Plan,
    since: i64,
    offline: bool,
    sender: &UnboundedSender<Verdict>,
) {
    let ended = Instant::now();
    let mut pause = plan.first;
    loop {
        tokio::select! {
            () = sender.closed() => return,
            () = tokio::time::sleep(pause) => {}
        }
        pause = plan.every;
        let elapsed = ended.elapsed();
        let one = async {
            let probes = pcdiag_probes::windows_probes();
            let env = Environment::detect(probes.system.as_ref(), offline).await;
            look(fix, &Ctx::new(env, probes), since, elapsed).await
        };
        let verdict = match tokio::time::timeout(LOOK_LIMIT, one).await {
            Ok(verdict) => verdict,
            Err(_) if elapsed >= plan.limit => Verdict::Note(Text::new("followup.unknown")),
            Err(_) => Verdict::Waiting,
        };
        if verdict != Verdict::Waiting {
            let _ = sender.send(verdict);
            return;
        }
    }
}
