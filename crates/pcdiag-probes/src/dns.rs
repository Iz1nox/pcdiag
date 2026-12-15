//! DNS queries through the Windows resolver API.
//!
//! - `server: None` goes through `DnsQuery_W`: the path every program
//!   uses, with NRPT, suffix search, the hosts file and the cache;
//! - `server: Some(ip)` goes through `DnsQueryEx` to that server only,
//!   bypassing the cache, hosts file and local names (`WIRE_ONLY`), so
//!   the answer shows what that server says right now.
//!
//! Limit: Windows applies NRPT rules to `DnsQueryEx` too. With a catch-all
//! rule (`.`), as VPN clients such as Proton VPN install, the query goes
//! to the NRPT server whatever `server` says (`Resolve-DnsName -Server`
//! behaves the same; only raw UDP tools like nslookup are not affected).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use pcdiag_core::probe::DnsRecordType;
use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::Foundation::{
    DNS_ERROR_RCODE_NAME_ERROR, DNS_INFO_NO_RECORDS, ERROR_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::Dns::{
    DNS_ADDR, DNS_ADDR_ARRAY, DNS_QUERY_REQUEST, DNS_QUERY_REQUEST_VERSION1, DNS_QUERY_RESULT,
    DNS_QUERY_RESULTS_VERSION1, DNS_QUERY_STANDARD, DNS_QUERY_WIRE_ONLY, DNS_RECORDA, DNS_RECORDW,
    DNS_TYPE, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_SRV, DnsFree, DnsFreeRecordList, DnsQuery_W,
    DnsQueryEx,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::core::{HSTRING, PCWSTR};

/// RCODE answers that mean "the server could not answer" (not "no such
/// name"): SERVFAIL, NOTIMP, REFUSED.
const DNS_ERROR_RCODE_SERVER_FAILURE: u32 = 9002;
const DNS_ERROR_RCODE_NOT_IMPLEMENTED: u32 = 9004;
const DNS_ERROR_RCODE_REFUSED: u32 = 9005;

/// Answers as text: addresses for A/AAAA, `priority weight port target`
/// for SRV. Empty when the name or the record does not exist.
pub(crate) fn query(
    name: &str,
    record: DnsRecordType,
    server: Option<IpAddr>,
) -> ProbeResult<Vec<String>> {
    let kind = match record {
        DnsRecordType::A => DNS_TYPE_A,
        DnsRecordType::Aaaa => DNS_TYPE_AAAA,
        DnsRecordType::Srv => DNS_TYPE_SRV,
    };
    let list = match server {
        None => system_query(name, kind)?,
        Some(server) => server_query(name, kind, server)?,
    };
    // SAFETY: `list` came from the resolver; it is freed by its guard.
    Ok(unsafe { answers(list.0, kind) })
}

/// A record list returned by the resolver, freed on drop.
struct RecordList(*mut DNS_RECORDW);

impl Drop for RecordList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by DnsQuery_W / DnsQueryEx, freed once.
            unsafe { DnsFree(Some(self.0.cast_const().cast()), DnsFreeRecordList) };
        }
    }
}

fn system_query(name: &str, kind: DNS_TYPE) -> ProbeResult<RecordList> {
    let mut records: *mut DNS_RECORDA = std::ptr::null_mut();
    // SAFETY: valid name, valid out pointer. The Unicode call fills the
    // list with DNS_RECORDW (the binding names the generic type).
    let code = unsafe {
        DnsQuery_W(
            &HSTRING::from(name),
            kind,
            DNS_QUERY_STANDARD,
            None,
            &mut records,
            None,
        )
    };
    status(code.0, RecordList(records.cast()))
}

fn server_query(name: &str, kind: DNS_TYPE, server: IpAddr) -> ProbeResult<RecordList> {
    let mut servers = DNS_ADDR_ARRAY {
        MaxCount: 1,
        AddrCount: 1,
        Family: match server {
            IpAddr::V4(_) => AF_INET.0,
            IpAddr::V6(_) => AF_INET6.0,
        },
        // DnsQueryEx rejects a port in the server address with
        // ERROR_INVALID_PARAMETER; port 0 means the standard port 53.
        AddrArray: [dns_addr(SocketAddr::new(server, 0))],
        ..Default::default()
    };
    let name = HSTRING::from(name);
    let request = DNS_QUERY_REQUEST {
        Version: DNS_QUERY_REQUEST_VERSION1.0,
        QueryName: PCWSTR(name.as_ptr()),
        QueryType: kind.0,
        QueryOptions: u64::from(DNS_QUERY_WIRE_ONLY.0),
        pDnsServerList: &mut servers,
        ..Default::default()
    };
    let mut result = DNS_QUERY_RESULT {
        Version: DNS_QUERY_RESULTS_VERSION1.0,
        ..Default::default()
    };
    // SAFETY: request, server list and name outlive the call; without a
    // completion callback the call is synchronous.
    let code = unsafe { DnsQueryEx(&request, &mut result, None) };
    let list = RecordList(result.pQueryRecords.cast());
    #[allow(clippy::cast_sign_loss)] // DNS status codes are positive
    status(code as u32, list)
}

/// Builds the server address the way `DNS_ADDR` stores it: a sockaddr in
/// the first 32 bytes.
fn dns_addr(server: SocketAddr) -> DNS_ADDR {
    let mut addr = DNS_ADDR::default();
    let bytes: Vec<u8> = match server {
        SocketAddr::V4(v4) => {
            let raw = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: v4.port().to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                },
                ..Default::default()
            };
            as_bytes(&raw)
        }
        SocketAddr::V6(v6) => {
            let raw = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be(),
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: v6.ip().octets(),
                    },
                },
                ..Default::default()
            };
            as_bytes(&raw)
        }
    };
    for (slot, byte) in addr.MaxSa.iter_mut().zip(bytes) {
        *slot = byte as i8;
    }
    addr
}

fn as_bytes<T: Copy>(value: &T) -> Vec<u8> {
    // SAFETY: plain-old-data sockaddr structures, read as bytes.
    unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }.to_vec()
}

/// Maps a resolver status; "no such name" and "no such record" are empty
/// answers, not errors.
fn status(code: u32, list: RecordList) -> ProbeResult<RecordList> {
    match code {
        0 => Ok(list),
        c if c == DNS_ERROR_RCODE_NAME_ERROR.0 || c == DNS_INFO_NO_RECORDS as u32 => {
            Ok(RecordList(std::ptr::null_mut()))
        }
        c if c == ERROR_TIMEOUT.0 => Err(ProbeError::Timeout),
        DNS_ERROR_RCODE_SERVER_FAILURE => Err(ProbeError::Unavailable(
            "DNS server failure (SERVFAIL)".into(),
        )),
        DNS_ERROR_RCODE_NOT_IMPLEMENTED => Err(ProbeError::Unavailable(
            "DNS server does not support the query (NOTIMP)".into(),
        )),
        DNS_ERROR_RCODE_REFUSED => Err(ProbeError::Unavailable(
            "DNS server refused the query (REFUSED)".into(),
        )),
        other => Err(ProbeError::Other(format!(
            "DNS query: {other} ({})",
            windows::core::HRESULT::from_win32(WIN32_ERROR(other).0).message()
        ))),
    }
}

/// Records of the asked type, as text. The list may also hold the CNAME
/// chain that led to them; those are skipped.
///
/// # Safety
/// `first` must be null or the head of a valid DNS_RECORDW list.
unsafe fn answers(first: *const DNS_RECORDW, kind: DNS_TYPE) -> Vec<String> {
    let mut out = Vec::new();
    let mut node = first;
    while !node.is_null() {
        // SAFETY: guaranteed by the caller.
        let record = unsafe { &*node };
        node = record.pNext;
        if record.wType != kind.0 {
            continue;
        }
        // SAFETY: the union member matches `wType`.
        let text = unsafe {
            match kind {
                DNS_TYPE_A => Ipv4Addr::from(record.Data.A.IpAddress.to_ne_bytes()).to_string(),
                DNS_TYPE_AAAA => Ipv6Addr::from(record.Data.AAAA.Ip6Address.IP6Byte).to_string(),
                DNS_TYPE_SRV => {
                    let srv = record.Data.SRV;
                    let target = if srv.pNameTarget.is_null() {
                        String::new()
                    } else {
                        String::from_utf16_lossy(srv.pNameTarget.as_wide())
                    };
                    format!("{} {} {} {}", srv.wPriority, srv.wWeight, srv.wPort, target)
                }
                _ => continue,
            }
        };
        out.push(text);
    }
    out
}

#[cfg(test)]
mod tests {
    use windows::Win32::NetworkManagement::Dns::{
        DNS_A_DATA, DNS_PTR_DATAW, DNS_RECORDW_1, DNS_SRV_DATAW, DNS_TYPE_CNAME,
    };
    use windows::core::PWSTR;

    use super::*;

    fn record(kind: DNS_TYPE, data: DNS_RECORDW_1) -> DNS_RECORDW {
        DNS_RECORDW {
            wType: kind.0,
            Data: data,
            ..Default::default()
        }
    }

    fn link(records: &mut [DNS_RECORDW]) {
        for i in 1..records.len() {
            let next: *mut DNS_RECORDW = &raw mut records[i];
            records[i - 1].pNext = next;
        }
    }

    #[test]
    fn cname_chain_is_skipped() {
        let mut target: Vec<u16> = "www.example.net\0".encode_utf16().collect();
        let mut list = [
            record(
                DNS_TYPE_CNAME,
                DNS_RECORDW_1 {
                    CNAME: DNS_PTR_DATAW {
                        pNameHost: PWSTR(target.as_mut_ptr()),
                    },
                },
            ),
            record(
                DNS_TYPE_A,
                DNS_RECORDW_1 {
                    A: DNS_A_DATA {
                        IpAddress: u32::from_ne_bytes([131, 107, 255, 255]),
                    },
                },
            ),
        ];
        link(&mut list);
        // SAFETY: a valid two-element list built above.
        let got = unsafe { answers(&list[0], DNS_TYPE_A) };
        assert_eq!(got, ["131.107.255.255"]);
    }

    #[test]
    fn srv_is_formatted() {
        let mut target: Vec<u16> = "dc01.firma.local\0".encode_utf16().collect();
        let list = [record(
            DNS_TYPE_SRV,
            DNS_RECORDW_1 {
                SRV: DNS_SRV_DATAW {
                    pNameTarget: PWSTR(target.as_mut_ptr()),
                    wPriority: 0,
                    wWeight: 100,
                    wPort: 389,
                    Pad: 0,
                },
            },
        )];
        // SAFETY: a valid one-element list.
        let got = unsafe { answers(&list[0], DNS_TYPE_SRV) };
        assert_eq!(got, ["0 100 389 dc01.firma.local"]);
    }

    #[test]
    fn server_address_layout() {
        let addr = dns_addr("192.0.2.53:0".parse().unwrap());
        let bytes: Vec<u8> = addr.MaxSa.iter().map(|&b| b as u8).collect();
        // family (AF_INET = 2, little endian), port 0, address.
        assert_eq!(&bytes[..8], &[2, 0, 0, 0, 192, 0, 2, 53]);
    }

    #[test]
    fn missing_names_are_empty_not_errors() {
        let empty = || RecordList(std::ptr::null_mut());
        assert!(status(DNS_ERROR_RCODE_NAME_ERROR.0, empty()).is_ok());
        assert!(status(9501, empty()).is_ok());
        assert_eq!(
            status(ERROR_TIMEOUT.0, empty()).err(),
            Some(ProbeError::Timeout)
        );
        assert!(matches!(
            status(9002, empty()),
            Err(ProbeError::Unavailable(_))
        ));
    }
}
