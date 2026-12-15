//! Reads one value through `WindowsRegistry`, for comparison with
//! `reg query`:
//!
//! ```text
//! cargo run -p pcdiag-probes --example reg_value -- HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion" ProductName
//! ```

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::{Hive, RegistryProbe};
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [hive, path, name] = args.as_slice() else {
        eprintln!("usage: reg_value HKLM|HKCU <path> <name>");
        std::process::exit(64);
    };
    let hive = match hive.to_uppercase().as_str() {
        "HKLM" => Hive::LocalMachine,
        "HKCU" => Hive::CurrentUser,
        other => {
            eprintln!("unknown hive {other}");
            std::process::exit(64);
        }
    };
    let reg = pcdiag_probes::registry::WindowsRegistry;
    println!("{:?}", reg.value(hive, path, name).await);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}
