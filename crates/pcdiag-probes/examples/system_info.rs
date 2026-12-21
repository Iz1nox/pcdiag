//! Prints everything `WindowsSystem` reports, for comparison with
//! `whoami /groups`, `whoami /user`, `systeminfo` and `Get-CimInstance Win32_ComputerSystem`.

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::SystemProbe;
    let s = pcdiag_probes::system::WindowsSystem;
    println!("computer_name      = {:?}", s.computer_name().await);
    println!("is_elevated        = {:?}", s.is_elevated().await);
    println!("join_status        = {:?}", s.join_status().await);
    println!("domain_dns_name    = {:?}", s.domain_dns_name().await);
    println!("computer_object_dn = {:?}", s.computer_object_dn().await);
    println!("user_sid           = {:?}", s.user_sid().await);
    println!("account_name       = {:?}", s.account_name().await);
    println!("session_user       = {:?}", s.session_user().await);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}
