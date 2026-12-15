//! Running blocking OS calls from async probes.

use std::time::Duration;

use pcdiag_core::{ProbeError, ProbeResult};

/// Runs a blocking call on tokio's blocking pool with a time limit. A call
/// that never returns keeps its thread, but the caller gets `Timeout`.
pub(crate) async fn blocking<T, F>(timeout: Duration, f: F) -> ProbeResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> ProbeResult<T> + Send + 'static,
{
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(result)) => result,
        Ok(Err(join)) => Err(ProbeError::Other(format!("probe task failed: {join}"))),
        Err(_) => Err(ProbeError::Timeout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_the_result() {
        assert_eq!(blocking(Duration::from_secs(1), || Ok(7)).await, Ok(7));
    }

    #[tokio::test]
    async fn hung_call_times_out() {
        let start = std::time::Instant::now();
        let r: ProbeResult<()> = blocking(Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_millis(600));
            Ok(())
        })
        .await;
        assert_eq!(r, Err(ProbeError::Timeout));
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn panic_becomes_an_error() {
        let r: ProbeResult<()> = blocking(Duration::from_secs(1), || panic!("boom")).await;
        assert!(matches!(r, Err(ProbeError::Other(m)) if m.starts_with("probe task failed")));
    }
}
