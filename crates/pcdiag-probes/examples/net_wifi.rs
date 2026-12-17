//! Wi-Fi adapters as `WindowsNet` sees them, for comparison with
//! `netsh wlan show interfaces`:
//!
//! ```text
//! cargo run -p pcdiag-probes --example net_wifi
//! ```

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::NetProbe;
    println!("{:#?}", pcdiag_probes::net::WindowsNet.wifi().await);
}

#[cfg(not(windows))]
fn main() {}
