//! Integration tests for `WindowsNet`, cross-checked against WMI
//! `Win32_NetworkAdapterConfiguration` (a separate code path in Windows).

#![cfg(windows)]

use std::net::IpAddr;

use pcdiag_core::probe::{NetProbe, WmiProbe, WmiValue};
use pcdiag_probes::net::WindowsNet;
use pcdiag_probes::wmi::WindowsWmi;

fn ips(value: Option<&WmiValue>) -> Vec<IpAddr> {
    match value {
        Some(WmiValue::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str()?.parse().ok())
            .collect(),
        _ => Vec::new(),
    }
}

#[tokio::test]
async fn adapters_agree_with_wmi() {
    let adapters = WindowsNet.adapters().await.unwrap();
    assert!(!adapters.is_empty());
    assert!(
        adapters
            .iter()
            .all(|a| !a.name.is_empty() && !a.description.is_empty()),
        "{adapters:?}"
    );

    let configs = WindowsWmi::default()
        .query(
            r"root\cimv2",
            "SELECT Description, IPAddress, DefaultIPGateway, DNSServerSearchOrder \
             FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE",
        )
        .await
        .unwrap();

    let mut compared = 0;
    for config in &configs {
        let description = config["Description"].as_str().unwrap();
        let Some(adapter) = adapters.iter().find(|a| a.description == description) else {
            // WMI lists some adapters that GetAdaptersAddresses hides
            // (and the other way round); only compare common ones.
            continue;
        };
        compared += 1;
        for ip in ips(config.get("IPAddress")) {
            // WMI writes IPv6 without zone; compare by value.
            assert!(
                adapter.addresses.contains(&ip),
                "{description}: {ip} not in {adapter:?}"
            );
        }
        for gw in ips(config.get("DefaultIPGateway")) {
            assert!(
                adapter.gateways.contains(&gw),
                "{description}: gateway {gw} not in {adapter:?}"
            );
        }
        for dns in ips(config.get("DNSServerSearchOrder")) {
            assert!(
                adapter.dns_servers.contains(&dns),
                "{description}: DNS {dns} not in {adapter:?}"
            );
        }
    }
    assert!(compared > 0, "no adapter in common with WMI: {adapters:?}");
}

#[tokio::test]
async fn loopback_is_not_listed() {
    let adapters = WindowsNet.adapters().await.unwrap();
    assert!(
        adapters
            .iter()
            .all(|a| a.addresses.iter().all(|ip| !ip.is_loopback())),
        "{adapters:?}"
    );
}

#[tokio::test]
async fn ping_loopback_answers() {
    let timeout = std::time::Duration::from_secs(2);
    for addr in ["127.0.0.1", "::1"] {
        let rtt = WindowsNet
            .ping(addr.parse().unwrap(), timeout)
            .await
            .unwrap();
        assert!(rtt.is_some_and(|t| t < timeout), "{addr}: {rtt:?}");
    }
}

#[tokio::test]
async fn ping_without_answer_is_none_within_timeout() {
    // 192.0.2.0/24 (TEST-NET-1) is reserved for documentation and never
    // answers: either the request times out, or a router reports it
    // unreachable. Both are "no reply", not an error.
    let timeout = std::time::Duration::from_millis(500);
    let start = std::time::Instant::now();
    let rtt = WindowsNet.ping("192.0.2.1".parse().unwrap(), timeout).await;
    assert_eq!(rtt, Ok(None));
    assert!(
        start.elapsed() < std::time::Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

mod http {
    use std::time::{Duration, Instant};

    use pcdiag_core::ProbeError;
    use pcdiag_core::probe::NetProbe;
    use pcdiag_probes::net::WindowsNet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    /// One-shot server: reads the request, sends `answer`, then keeps the
    /// connection open (like a server ignoring `Connection: close`) unless
    /// `close` is set. Returns the URL and the request it received.
    async fn serve(answer: &'static [u8], close: bool) -> (String, oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/connecttest.txt", listener.local_addr().unwrap());
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 2048];
            let n = socket.read(&mut request).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&request[..n]).into_owned());
            socket.write_all(answer).await.unwrap();
            if !close {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
        (url, rx)
    }

    #[tokio::test]
    async fn answer_with_length_returns_without_waiting_for_close() {
        let (url, request) = serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nMicrosoft Connect Test",
            false,
        )
        .await;
        let start = Instant::now();
        let response = WindowsNet
            .http_get(&url, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(
            (response.status, response.body.as_str()),
            (200, "Microsoft Connect Test")
        );

        let request = request.await.unwrap();
        let host = url.trim_start_matches("http://").split('/').next().unwrap();
        assert!(
            request.starts_with("GET /connecttest.txt HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains(&format!("\r\nHost: {host}\r\n")),
            "{request}"
        );
        assert!(
            request.contains(&format!(
                "\r\nUser-Agent: pcdiag/{}\r\n",
                pcdiag_core::VERSION
            )),
            "{request}"
        );
        assert!(request.ends_with("\r\n\r\n"), "{request}");
    }

    #[tokio::test]
    async fn redirect_is_not_followed() {
        let (url, _) = serve(
            b"HTTP/1.1 302 Found\r\nLocation: http://portal.example/login\r\n\r\n",
            true,
        )
        .await;
        let response = WindowsNet
            .http_get(&url, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(
            response.location.as_deref(),
            Some("http://portal.example/login")
        );
    }

    #[tokio::test]
    async fn silent_server_times_out() {
        let (url, _) = serve(b"", false).await;
        let start = Instant::now();
        let result = WindowsNet.http_get(&url, Duration::from_millis(300)).await;
        assert_eq!(result, Err(ProbeError::Timeout));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn closed_port_is_unavailable() {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let result = WindowsNet
            .http_get(&format!("http://127.0.0.1:{port}/"), Duration::from_secs(5))
            .await;
        assert!(
            matches!(&result, Err(ProbeError::Unavailable(m)) if m.starts_with("connect")),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn unknown_host_is_unavailable() {
        // .invalid never resolves (RFC 6761).
        let result = WindowsNet
            .http_get("http://pcdiag-test.invalid/", Duration::from_secs(5))
            .await;
        assert!(
            matches!(&result, Err(ProbeError::Unavailable(m)) if m.starts_with("resolve")),
            "{result:?}"
        );
    }
}

mod dns {
    use pcdiag_core::probe::{AdapterKind, DnsRecordType, NetProbe};
    use pcdiag_probes::net::WindowsNet;

    #[tokio::test]
    async fn system_path_resolves_localhost_without_network() {
        let answer = WindowsNet
            .dns_query("localhost", DnsRecordType::A, None)
            .await;
        assert_eq!(answer, Ok(vec!["127.0.0.1".to_owned()]));
    }

    #[tokio::test]
    async fn missing_name_is_empty() {
        // .invalid never exists (RFC 6761).
        let answer = WindowsNet
            .dns_query("pcdiag-test.invalid", DnsRecordType::A, None)
            .await;
        assert_eq!(answer, Ok(vec![]));
    }

    /// Asks the first DNS server of a connected adapter directly, the way
    /// `domain.dns_srv` will. Needs internet (NCSI name), like the CI runner.
    #[tokio::test]
    async fn explicit_server_answers() {
        let adapters = WindowsNet.adapters().await.unwrap();
        let Some(server) = adapters
            .iter()
            .filter(|a| a.up && a.kind != AdapterKind::Other && !a.gateways.is_empty())
            .flat_map(|a| a.dns_servers.iter())
            .find(|ip| ip.is_ipv4())
        else {
            eprintln!("no connected adapter with an IPv4 DNS server; skipped");
            return;
        };
        let answer = WindowsNet
            .dns_query("dns.msftncsi.com", DnsRecordType::A, Some(*server))
            .await;
        assert_eq!(
            answer,
            Ok(vec!["131.107.255.255".to_owned()]),
            "via {server}"
        );
    }
}
