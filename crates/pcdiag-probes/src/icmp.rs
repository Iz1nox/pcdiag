//! ICMP echo through the IP Helper API (no raw sockets, no admin rights).
//!
//! The calls are synchronous and take their own timeout (layer 1); the
//! async wrapper in `net.rs` adds a safety margin on top.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::Foundation::{GetLastError, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_SUCCESS, Icmp6CreateFile, Icmp6ParseReplies,
    Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};
use windows::Win32::Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6};

/// Same payload size as ping.exe.
const PAYLOAD: &[u8; 32] = b"abcdefghijklmnopqrstuvwabcdefghi";

/// IP status codes (11000-11999, `IP_*` in ipexport.h) mean "the request
/// went out but no echo reply came back": timeout, unreachable, TTL
/// expired. Anything else is a failure of the API itself.
const IP_STATUS_BASE: u32 = 11000;
const IP_STATUS_END: u32 = 12000;

/// Closes an ICMP handle on drop.
struct IcmpHandle(HANDLE);

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: opened by IcmpCreateFile/Icmp6CreateFile, closed once.
        unsafe {
            let _ = IcmpCloseHandle(self.0);
        }
    }
}

/// One echo request. `Ok(None)` = no reply (timeout or an ICMP error).
pub(crate) fn ping(addr: IpAddr, timeout: Duration) -> ProbeResult<Option<Duration>> {
    let timeout_ms = u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX)
        .max(1);
    match addr {
        IpAddr::V4(v4) => ping_v4(v4, timeout_ms),
        IpAddr::V6(v6) => ping_v6(v6, timeout_ms),
    }
}

/// Reply buffer: the reply structure, the echoed payload, 8 bytes for an
/// ICMP error and room for an IO_STATUS_BLOCK, as the docs ask. Kept in
/// u64 for alignment.
fn reply_buffer(reply_struct: usize) -> Vec<u64> {
    vec![0; (reply_struct + PAYLOAD.len() + 8 + 16 + 64).div_ceil(8)]
}

fn ping_v4(addr: Ipv4Addr, timeout_ms: u32) -> ProbeResult<Option<Duration>> {
    // SAFETY: plain handle creation, closed by the guard.
    let handle = IcmpHandle(
        unsafe { IcmpCreateFile() }.map_err(|e| api_error("IcmpCreateFile", e.code().0 as u32))?,
    );
    let mut buffer = reply_buffer(size_of::<ICMP_ECHO_REPLY>());
    let buffer_len = u32::try_from(buffer.len() * 8).unwrap_or(u32::MAX);
    // SAFETY: payload and reply buffer are valid for the given sizes. The
    // address is passed in network byte order (as in memory).
    let replies = unsafe {
        IcmpSendEcho(
            handle.0,
            u32::from_ne_bytes(addr.octets()),
            PAYLOAD.as_ptr().cast(),
            PAYLOAD.len() as u16,
            None,
            buffer.as_mut_ptr().cast(),
            buffer_len,
            timeout_ms,
        )
    };
    if replies == 0 {
        return no_reply("IcmpSendEcho");
    }
    // SAFETY: on success the buffer starts with an ICMP_ECHO_REPLY.
    let reply = unsafe { &*buffer.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    Ok(rtt(reply.Status, reply.RoundTripTime))
}

fn ping_v6(addr: Ipv6Addr, timeout_ms: u32) -> ProbeResult<Option<Duration>> {
    // SAFETY: plain handle creation, closed by the guard.
    let handle = IcmpHandle(
        unsafe { Icmp6CreateFile() }
            .map_err(|e| api_error("Icmp6CreateFile", e.code().0 as u32))?,
    );
    // Unspecified source: Windows picks the route and source address.
    let source = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..Default::default()
    };
    let destination = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: addr.octets(),
            },
        },
        ..Default::default()
    };
    let mut buffer = reply_buffer(size_of::<ICMPV6_ECHO_REPLY_LH>());
    let buffer_len = u32::try_from(buffer.len() * 8).unwrap_or(u32::MAX);
    // SAFETY: as for IPv4; no event and no APC routine = synchronous call.
    let replies = unsafe {
        Icmp6SendEcho2(
            handle.0,
            None,
            None,
            None,
            &source,
            &destination,
            PAYLOAD.as_ptr().cast(),
            PAYLOAD.len() as u16,
            None,
            buffer.as_mut_ptr().cast(),
            buffer_len,
            timeout_ms,
        )
    };
    if replies == 0 {
        return no_reply("Icmp6SendEcho2");
    }
    // SAFETY: the buffer holds the reply written above.
    unsafe { Icmp6ParseReplies(buffer.as_mut_ptr().cast(), buffer_len) };
    // SAFETY: on success the buffer starts with an ICMPV6_ECHO_REPLY.
    let reply = unsafe { &*buffer.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>() };
    Ok(rtt(reply.Status, reply.RoundTripTime))
}

fn rtt(status: u32, round_trip_ms: u32) -> Option<Duration> {
    (status == IP_SUCCESS).then(|| Duration::from_millis(u64::from(round_trip_ms)))
}

/// After a call that returned no replies: an IP status means "no answer",
/// anything else is an error of the API.
fn no_reply(call: &str) -> ProbeResult<Option<Duration>> {
    // SAFETY: reads this thread's last error, set by the failed call.
    let code = unsafe { GetLastError() }.0;
    if (IP_STATUS_BASE..IP_STATUS_END).contains(&code) {
        Ok(None)
    } else {
        Err(api_error(call, code))
    }
}

fn api_error(call: &str, code: u32) -> ProbeError {
    ProbeError::Other(format!(
        "{call}: {code} ({})",
        windows::core::HRESULT::from_win32(code).message()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_success_has_a_round_trip_time() {
        assert_eq!(rtt(IP_SUCCESS, 12), Some(Duration::from_millis(12)));
        // IP_DEST_HOST_UNREACHABLE carried inside a reply.
        assert_eq!(rtt(11003, 0), None);
    }

    #[test]
    fn buffer_fits_reply_and_payload() {
        let bytes = reply_buffer(size_of::<ICMP_ECHO_REPLY>()).len() * 8;
        assert!(bytes >= size_of::<ICMP_ECHO_REPLY>() + PAYLOAD.len() + 8 + 16);
    }
}
