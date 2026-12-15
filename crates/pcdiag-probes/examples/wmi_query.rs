//! Runs one WQL query through `WindowsWmi` and prints the rows as JSON.
//! For comparing the probe with `Get-CimInstance` by hand:
//!
//! ```text
//! cargo run -p pcdiag-probes --example wmi_query -- "SELECT * FROM Win32_LogicalDisk"
//! cargo run -p pcdiag-probes --example wmi_query -- "SELECT * FROM MSFT_PhysicalDisk" root\Microsoft\Windows\Storage
//! ```

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::WmiProbe;

    let mut args = std::env::args().skip(1);
    let wql = args.next().expect("usage: wmi_query <WQL> [namespace]");
    let namespace = args.next().unwrap_or_else(|| r"root\cimv2".to_owned());
    let wmi = pcdiag_probes::wmi::WindowsWmi::default();
    match wmi.query(&namespace, &wql).await {
        Ok(rows) => println!("{}", serde_json::to_string_pretty(&rows).unwrap()),
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}
