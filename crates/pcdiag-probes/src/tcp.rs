//! TCP connect test.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use pcdiag_core::{ProbeError, ProbeResult};
use tokio::net::TcpStream;

/// `Ok(true)` when the handshake completes within `timeout`; `Ok(false)`
/// when the port is closed, the host or network is unreachable, or nothing
/// answers in time. Other socket errors are reported as errors.
///
/// Windows retries a connection refused with RST twice (after 0.5 s and
/// 1 s), so a closed port takes about 2 s to report; with a shorter
/// timeout the answer is the same `false`, just from the timeout.
pub(crate) async fn connect(addr: IpAddr, port: u16, timeout: Duration) -> ProbeResult<bool> {
    let target = SocketAddr::new(addr, port);
    match tokio::time::timeout(timeout, TcpStream::connect(target)).await {
        // Dropping the stream closes the connection right away.
        Ok(Ok(_stream)) => Ok(true),
        Ok(Err(err)) if is_no_answer(err.kind()) => Ok(false),
        Ok(Err(err)) => Err(ProbeError::Other(format!("connect {target}: {err}"))),
        Err(_) => Ok(false),
    }
}

fn is_no_answer(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::TimedOut
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
    )
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use tokio::net::TcpListener;

    use super::*;

    const LOCALHOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    #[tokio::test]
    async fn open_port_connects() {
        let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            connect(LOCALHOST, port, Duration::from_secs(2)).await,
            Ok(true)
        );
    }

    #[tokio::test]
    async fn closed_port_is_false() {
        // Bind and drop to get a port that is almost surely closed.
        let port = {
            let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
            listener.local_addr().unwrap().port()
        };
        assert_eq!(
            connect(LOCALHOST, port, Duration::from_secs(2)).await,
            Ok(false)
        );
    }

    #[tokio::test]
    async fn silent_host_is_false_within_timeout() {
        // TEST-NET-1 never answers.
        let start = Instant::now();
        let r = connect("192.0.2.1".parse().unwrap(), 80, Duration::from_millis(300)).await;
        assert_eq!(r, Ok(false));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
    }
}
