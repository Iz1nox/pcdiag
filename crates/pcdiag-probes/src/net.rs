//! `NetProbe` for Windows.
//!
//! Adapters, ping and DNS use the Windows API; TCP and HTTP use tokio
//! sockets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use async_trait::async_trait;
use pcdiag_core::probe::{
    Adapter, AdapterKind, DnsRecordType, HttpResponse, NetProbe, SntpReply, WifiInterface,
};
use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_SOFTWARE_LOOPBACK,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use windows::core::PWSTR;

use crate::blocking::blocking;
use crate::dns;
use crate::http;
use crate::icmp;
use crate::ntp;
use crate::tcp;
use crate::wifi;

const LOCAL_TIMEOUT: Duration = Duration::from_secs(5);
/// The resolver gives up on its own after its retries (about 10 s with
/// several servers); this caps how long a check waits for it.
const DNS_TIMEOUT: Duration = Duration::from_secs(8);
const PING_MARGIN: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
pub struct WindowsNet;

#[async_trait]
impl NetProbe for WindowsNet {
    async fn adapters(&self) -> ProbeResult<Vec<Adapter>> {
        blocking(LOCAL_TIMEOUT, adapters).await
    }

    async fn ping(&self, addr: IpAddr, timeout: Duration) -> ProbeResult<Option<Duration>> {
        // The ICMP call stops on its own at `timeout`; the margin only
        // catches a call that ignores it.
        blocking(timeout + PING_MARGIN, move || icmp::ping(addr, timeout)).await
    }

    async fn dns_query(
        &self,
        name: &str,
        record: DnsRecordType,
        server: Option<IpAddr>,
    ) -> ProbeResult<Vec<String>> {
        let name = name.to_owned();
        blocking(DNS_TIMEOUT, move || dns::query(&name, record, server)).await
    }

    async fn tcp_connect(&self, addr: IpAddr, port: u16, timeout: Duration) -> ProbeResult<bool> {
        tcp::connect(addr, port, timeout).await
    }

    async fn wifi(&self) -> ProbeResult<Vec<WifiInterface>> {
        blocking(LOCAL_TIMEOUT, wifi::interfaces).await
    }

    async fn sntp(&self, addr: IpAddr, timeout: Duration) -> ProbeResult<Option<SntpReply>> {
        ntp::query(addr, timeout).await
    }

    async fn http_get(&self, url: &str, timeout: Duration) -> ProbeResult<HttpResponse> {
        http::get(url, timeout).await
    }
}

/// All adapters except the loopback pseudo-interface, in system order.
fn adapters() -> ProbeResult<Vec<Adapter>> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    // 15 KB is Microsoft's recommended first guess; grow while adapters
    // appear between calls.
    let mut size: u32 = 15 * 1024;
    let mut buffer: Vec<u64>; // u64 keeps the structures aligned
    loop {
        buffer = vec![0; (size as usize).div_ceil(8)];
        // SAFETY: buffer is at least `size` bytes and 8-byte aligned.
        let code = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(buffer.as_mut_ptr().cast()),
                &mut size,
            )
        };
        match WIN32_ERROR(code) {
            c if c.is_ok() => break,
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW => {}
            other => {
                return Err(ProbeError::Other(format!(
                    "GetAdaptersAddresses: {} ({})",
                    other.0,
                    windows::core::HRESULT::from_win32(other.0).message()
                )));
            }
        }
    }

    let mut result = Vec::new();
    let mut node = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !node.is_null() {
        // SAFETY: the list lives in `buffer`, filled by the call above.
        let a = unsafe { &*node };
        node = a.Next;
        if a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        // SAFETY: every list and string below belongs to `buffer`.
        unsafe {
            result.push(Adapter {
                name: wide(a.FriendlyName),
                description: wide(a.Description),
                kind: match a.IfType {
                    IF_TYPE_ETHERNET_CSMACD => AdapterKind::Ethernet,
                    IF_TYPE_IEEE80211 => AdapterKind::Wifi,
                    _ => AdapterKind::Other,
                },
                up: a.OperStatus == IfOperStatusUp,
                addresses: collect(a.FirstUnicastAddress, |n| (n.Address, n.Next)),
                gateways: collect(a.FirstGatewayAddress, |n| (n.Address, n.Next)),
                dns_servers: collect(a.FirstDnsServerAddress, |n| (n.Address, n.Next)),
                dns_suffix: wide(a.DnsSuffix),
            });
        }
    }
    Ok(result)
}

/// Walks one of the address lists of an adapter.
///
/// # Safety
/// `first` must be null or the head of a valid list whose `next` pointers
/// are valid or null.
unsafe fn collect<T>(first: *mut T, parts: impl Fn(&T) -> (SOCKET_ADDRESS, *mut T)) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut node = first;
    while !node.is_null() {
        // SAFETY: guaranteed by the caller.
        let (address, next) = parts(unsafe { &*node });
        // SAFETY: the address belongs to the same list.
        if let Some(ip) = unsafe { socket_address(&address) } {
            out.push(ip);
        }
        node = next;
    }
    out
}

/// # Safety
/// `address.lpSockaddr` must be null or point to `iSockaddrLength` bytes.
unsafe fn socket_address(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let raw = address.lpSockaddr;
    if raw.is_null() {
        return None;
    }
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    // SAFETY: family is the first field of every sockaddr; lengths are
    // checked before reading the bigger structures.
    unsafe {
        match (*raw).sa_family {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                let v4 = &*raw.cast::<SOCKADDR_IN>();
                // S_addr is in network byte order in memory.
                Some(IpAddr::V4(Ipv4Addr::from(
                    v4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )))
            }
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                let v6 = &*raw.cast::<SOCKADDR_IN6>();
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

/// # Safety
/// `s` must be null or a valid NUL-terminated UTF-16 string.
unsafe fn wide(s: PWSTR) -> String {
    if s.is_null() {
        String::new()
    } else {
        // SAFETY: guaranteed by the caller.
        String::from_utf16_lossy(unsafe { s.as_wide() })
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::Networking::WinSock::{IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR};

    use super::*;

    fn socket(raw: *mut SOCKADDR, len: usize) -> SOCKET_ADDRESS {
        SOCKET_ADDRESS {
            lpSockaddr: raw,
            iSockaddrLength: i32::try_from(len).unwrap(),
        }
    }

    #[test]
    fn ipv4_byte_order() {
        let mut v4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes([192, 168, 1, 10]),
                },
            },
            ..Default::default()
        };
        let s = socket((&raw mut v4).cast(), size_of::<SOCKADDR_IN>());
        // SAFETY: points at a live SOCKADDR_IN.
        let ip = unsafe { socket_address(&s) };
        assert_eq!(ip, Some("192.168.1.10".parse().unwrap()));
    }

    #[test]
    fn ipv6() {
        let addr: Ipv6Addr = "fe80::1:2".parse().unwrap();
        let mut v6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: addr.octets(),
                },
            },
            ..Default::default()
        };
        let s = socket((&raw mut v6).cast(), size_of::<SOCKADDR_IN6>());
        // SAFETY: points at a live SOCKADDR_IN6.
        assert_eq!(unsafe { socket_address(&s) }, Some(IpAddr::V6(addr)));
    }

    #[test]
    fn short_or_missing_addresses_are_skipped() {
        let mut v6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            ..Default::default()
        };
        // Claims to be IPv6 but is too short.
        let s = socket((&raw mut v6).cast(), 8);
        // SAFETY: the pointer is valid for 8 bytes.
        assert_eq!(unsafe { socket_address(&s) }, None);
        // SAFETY: null is allowed.
        assert_eq!(
            unsafe { socket_address(&socket(std::ptr::null_mut(), 0)) },
            None
        );
    }
}
