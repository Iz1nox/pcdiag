//! After a fix: looks in the background whether it has worked, while the
//! program is open, and shows the answer at the bottom of the window.

use pcdiag_checks::followup::{Plan, Verdict, wait};
use pcdiag_core::fix::Fix;
use pcdiag_core::{Ctx, Environment};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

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
        runtime.block_on(async {
            let answer = async {
                let probes = pcdiag_probes::windows_probes();
                let env = Environment::detect(probes.system.as_ref(), offline).await;
                wait(fix, plan, &Ctx::new(env, probes), since).await
            };
            tokio::select! {
                () = sender.closed() => {}
                verdict = answer => {
                    let _ = sender.send(verdict);
                }
            }
        });
        // A probe call that hangs must not keep this thread.
        runtime.shutdown_background();
    });
    receiver
}
