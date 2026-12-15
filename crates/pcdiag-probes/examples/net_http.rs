//! One GET through `WindowsNet`, for comparison with `curl.exe -i`:
//!
//! ```text
//! cargo run -p pcdiag-probes --example net_http -- http://www.msftconnecttest.com/connecttest.txt
//! ```

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::NetProbe;
    let url = std::env::args().nth(1).expect("usage: net_http <url>");
    let start = std::time::Instant::now();
    let result = pcdiag_probes::net::WindowsNet
        .http_get(&url, std::time::Duration::from_secs(5))
        .await;
    println!("{result:?} (took {:?})", start.elapsed());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}
