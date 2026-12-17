//! One SNTP query per address through `WindowsNet`, for comparison with
//! `w32tm /stripchart /computer:<addr> /samples:1 /dataonly` (both print
//! server minus local: negative when the local clock is ahead):
//!
//! ```text
//! cargo run -p pcdiag-probes --example net_sntp -- 20.101.57.9
//! ```

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::NetProbe;
    use std::time::Duration;
    for addr in std::env::args().skip(1) {
        let reply = pcdiag_probes::net::WindowsNet
            .sntp(
                addr.parse().expect("not an IP address"),
                Duration::from_secs(3),
            )
            .await;
        println!("{addr:>20}: {reply:?}");
    }
}

#[cfg(not(windows))]
fn main() {}
