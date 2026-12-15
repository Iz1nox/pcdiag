//! One DNS query through `WindowsNet`, for comparison with
//! `Resolve-DnsName`:
//!
//! ```text
//! cargo run -p pcdiag-probes --example net_dns -- dns.msftncsi.com A
//! cargo run -p pcdiag-probes --example net_dns -- _ldap._tcp.dc._msdcs.firma.local SRV 192.168.1.10
//! ```

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::{DnsRecordType, NetProbe};
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (name, kind) = match args.as_slice() {
        [name, kind, ..] => (name, kind),
        _ => {
            eprintln!("usage: net_dns <name> A|AAAA|SRV [server]");
            std::process::exit(64);
        }
    };
    let record = match kind.to_uppercase().as_str() {
        "A" => DnsRecordType::A,
        "AAAA" => DnsRecordType::Aaaa,
        "SRV" => DnsRecordType::Srv,
        other => {
            eprintln!("unknown record type {other}");
            std::process::exit(64);
        }
    };
    let server = args
        .get(2)
        .map(|s| s.parse().expect("server is not an IP address"));
    let start = std::time::Instant::now();
    let result = pcdiag_probes::net::WindowsNet
        .dns_query(name, record, server)
        .await;
    println!("{result:?} (took {:?})", start.elapsed());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}
