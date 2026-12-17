//! SNTP client (RFC 4330): one request, one answer, nothing kept.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pcdiag_core::probe::SntpReply;
use pcdiag_core::{ProbeError, ProbeResult};
use tokio::net::UdpSocket;

/// Seconds from 1900-01-01 (NTP era 0) to 1970-01-01.
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

/// NTP timestamp (32.32 fixed point seconds since 1900) of a system time.
fn to_ntp(time: SystemTime) -> u64 {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = (since.as_secs() + NTP_UNIX_OFFSET) & 0xFFFF_FFFF;
    let fraction = (u64::from(since.subsec_nanos()) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

/// NTP timestamp → nanoseconds since 1970 (era 0 and, after 2036, era 1:
/// seconds below the 1970 offset are read as the next era).
fn ntp_to_unix_nanos(stamp: u64) -> i128 {
    let seconds = i128::from(stamp >> 32);
    let seconds = if seconds < i128::from(NTP_UNIX_OFFSET) {
        seconds + (1 << 32)
    } else {
        seconds
    };
    let fraction = i128::from(stamp & 0xFFFF_FFFF);
    (seconds - i128::from(NTP_UNIX_OFFSET)) * 1_000_000_000
        + ((fraction * 1_000_000_000 + (1 << 31)) >> 32)
}

fn unix_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos()).unwrap_or(i128::MAX),
        Err(e) => -i128::try_from(e.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

/// A client request: version 4, mode 3 (client), the transmit timestamp
/// set so the answer can be matched to it.
fn request(transmit: u64) -> [u8; 48] {
    let mut packet = [0u8; 48];
    packet[0] = (4 << 3) | 3;
    packet[40..48].copy_from_slice(&transmit.to_be_bytes());
    packet
}

/// Reads a server answer to the request sent at `t1` and received at
/// `t4` (nanoseconds since 1970). `None` when it is not a valid answer to
/// that request.
fn parse(packet: &[u8], sent_stamp: u64, t1: i128, t4: i128) -> Option<SntpReply> {
    if packet.len() < 48 {
        return None;
    }
    let leap = packet[0] >> 6;
    let mode = packet[0] & 7;
    let stratum = packet[1];
    let stamp = |at: usize| u64::from_be_bytes(packet[at..at + 8].try_into().expect("8 bytes"));
    // Mode 4 = server; leap 3 = clock not synchronized; stratum 0 = "kiss
    // of death" (rate limit, deny); the originate stamp must echo ours.
    if mode != 4 || leap == 3 || stratum == 0 || stamp(24) != sent_stamp {
        return None;
    }
    let (t2, t3) = (ntp_to_unix_nanos(stamp(32)), ntp_to_unix_nanos(stamp(40)));
    let offset = ((t2 - t1) + (t3 - t4)) / 2;
    let delay = ((t4 - t1) - (t3 - t2)).max(0);
    // Nearest millisecond, halves away from zero.
    let ms = |nanos: i128| (nanos + nanos.signum() * 500_000) / 1_000_000;
    Some(SntpReply {
        offset_ms: i64::try_from(ms(offset)).ok()?,
        delay_ms: u64::try_from(ms(delay)).ok()?,
        stratum,
    })
}

pub(crate) async fn query(addr: IpAddr, timeout: Duration) -> ProbeResult<Option<SntpReply>> {
    query_port(addr, 123, timeout).await
}

async fn query_port(addr: IpAddr, port: u16, timeout: Duration) -> ProbeResult<Option<SntpReply>> {
    let local: SocketAddr = match addr {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let io = |e: std::io::Error| ProbeError::Other(format!("sntp {addr}: {e}"));
    let socket = UdpSocket::bind(local).await.map_err(io)?;
    // Connected: replies from any other address are dropped by the stack.
    if socket.connect((addr, port)).await.is_err() {
        return Ok(None);
    }
    let exchange = async {
        let sent_time = SystemTime::now();
        let sent_stamp = to_ntp(sent_time);
        socket.send(&request(sent_stamp)).await?;
        let mut buffer = [0u8; 512];
        loop {
            let len = socket.recv(&mut buffer).await?;
            let t4 = unix_nanos(SystemTime::now());
            if let Some(reply) = parse(&buffer[..len], sent_stamp, unix_nanos(sent_time), t4) {
                return Ok::<_, std::io::Error>(Some(reply));
            }
        }
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok(reply)) => Ok(reply),
        // ICMP port unreachable shows up as a reset on Windows.
        Ok(Err(_)) | Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(sent: u64, receive: u64, transmit: u64, first_byte: u8, stratum: u8) -> [u8; 48] {
        let mut p = [0u8; 48];
        p[0] = first_byte;
        p[1] = stratum;
        p[24..32].copy_from_slice(&sent.to_be_bytes());
        p[32..40].copy_from_slice(&receive.to_be_bytes());
        p[40..48].copy_from_slice(&transmit.to_be_bytes());
        p
    }

    #[test]
    fn timestamps() {
        let t = UNIX_EPOCH + Duration::new(1_797_539_602, 500_000_000);
        let stamp = to_ntp(t);
        assert_eq!(stamp >> 32, 1_797_539_602 + NTP_UNIX_OFFSET);
        assert_eq!(stamp & 0xFFFF_FFFF, 1 << 31);
        assert_eq!(ntp_to_unix_nanos(stamp), unix_nanos(t));
        // Era 1 (after 2036-02-07): small seconds values wrap.
        assert_eq!(
            ntp_to_unix_nanos(5 << 32),
            ((1i128 << 32) + 5 - i128::from(NTP_UNIX_OFFSET)) * 1_000_000_000
        );
        assert_eq!(request(stamp)[0], 0x23);
    }

    #[test]
    fn offset_and_delay() {
        // Local clock 2 s behind; 40 ms each way; server takes 1 ms.
        let base = UNIX_EPOCH + Duration::from_secs(1_797_539_602);
        let t1 = base;
        let t2 = base + Duration::from_millis(2_040);
        let t3 = base + Duration::from_millis(2_041);
        let t4 = base + Duration::from_millis(81);
        let sent = to_ntp(t1);
        let reply = parse(
            &answer(sent, to_ntp(t2), to_ntp(t3), 0x24, 2),
            sent,
            unix_nanos(t1),
            unix_nanos(t4),
        )
        .unwrap();
        assert_eq!(
            reply,
            SntpReply {
                offset_ms: 2_000,
                delay_ms: 80,
                stratum: 2
            }
        );
        // Local clock ahead.
        let reply = parse(
            &answer(
                sent,
                to_ntp(base - Duration::from_secs(300)),
                to_ntp(base - Duration::from_secs(300)),
                0x24,
                3,
            ),
            sent,
            unix_nanos(t1),
            unix_nanos(t1),
        )
        .unwrap();
        assert_eq!(reply.offset_ms, -300_000);
    }

    #[test]
    fn invalid_answers() {
        let sent = to_ntp(UNIX_EPOCH + Duration::from_secs(1_797_539_602));
        let ok = |p: &[u8]| parse(p, sent, 0, 0).is_some();
        assert!(ok(&answer(sent, sent, sent, 0x24, 2)));
        assert!(!ok(&answer(sent, sent, sent, 0x23, 2)), "client mode");
        assert!(!ok(&answer(sent, sent, sent, 0xE4, 2)), "unsynchronized");
        assert!(!ok(&answer(sent, sent, sent, 0x24, 0)), "kiss of death");
        assert!(
            !ok(&answer(sent + 1, sent, sent, 0x24, 2)),
            "not our request"
        );
        assert!(!ok(&[0x24; 47]), "short");
    }

    /// A fake server on localhost whose clock runs `skew` ahead; it first
    /// sends a stray packet that must be ignored.
    async fn fake_server(skew: Duration, stratum: u8) -> (u16, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 48];
            let (_, peer) = socket.recv_from(&mut buf).await.unwrap();
            let sent = u64::from_be_bytes(buf[40..48].try_into().unwrap());
            let now = to_ntp(SystemTime::now() + skew);
            socket
                .send_to(&answer(sent + 1, now, now, 0x24, 2), peer)
                .await
                .unwrap();
            socket
                .send_to(&answer(sent, now, now, 0x24, stratum), peer)
                .await
                .unwrap();
        });
        (port, task)
    }

    #[tokio::test]
    async fn real_socket_exchange() {
        let (port, server) = fake_server(Duration::from_secs(38), 2).await;
        let reply = query_port(Ipv4Addr::LOCALHOST.into(), port, Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();
        assert!((37_900..=38_100).contains(&reply.offset_ms), "{reply:?}");
        assert!(reply.delay_ms < 100, "{reply:?}");

        let (port, server) = fake_server(Duration::ZERO, 0).await;
        let started = std::time::Instant::now();
        let none = query_port(Ipv4Addr::LOCALHOST.into(), port, Duration::from_millis(300))
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(none, None, "kiss of death is no answer");
        assert!(started.elapsed() < Duration::from_secs(2));

        // Nothing listening: no answer, not an error.
        let closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        assert_eq!(
            query_port(Ipv4Addr::LOCALHOST.into(), port, Duration::from_millis(300))
                .await
                .unwrap(),
            None
        );
    }
}
