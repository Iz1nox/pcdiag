//! Prints the adapters `WindowsNet` sees, as JSON, for comparison with
//! `Get-NetIPConfiguration -All` and `ipconfig /all`.

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::NetProbe;
    match pcdiag_probes::net::WindowsNet.adapters().await {
        Ok(list) => println!("{}", serde_json::to_string_pretty(&list).unwrap()),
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
