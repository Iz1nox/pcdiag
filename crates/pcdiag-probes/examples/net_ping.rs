//! Pings each address once through `WindowsNet`, for comparison with
//! `ping -n 1 -w <ms>`:
//!
//! ```text
//! cargo run -p pcdiag-probes --example net_ping -- 1000 192.168.1.1 ::1
//! ```

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::NetProbe;
    use std::time::{Duration, Instant};
    let mut args = std::env::args().skip(1);
    let ms: u64 = args
        .next()
        .and_then(|a| a.parse().ok())
        .expect("usage: net_ping <ms> <addr>...");
    for addr in args {
        let start = Instant::now();
        let result = pcdiag_probes::net::WindowsNet
            .ping(
                addr.parse().expect("not an IP address"),
                Duration::from_millis(ms),
            )
            .await;
        println!("{addr:>20}: {result:?} (call took {:?})", start.elapsed());
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}
