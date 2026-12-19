//! DC locator and secure channel through `WindowsDomain`, for comparison
//! with `nltest /dsgetdc:<domain>` and `nltest /sc_query:<domain>`:
//!
//! ```text
//! cargo run -p pcdiag-probes --example domain_info -- firma.local [dc01.firma.local]
//! ```

#[cfg(windows)]
#[tokio::main]
async fn main() {
    use pcdiag_core::probe::DomainProbe;
    let domain = std::env::args()
        .nth(1)
        .expect("usage: domain_info <domain>");
    let probe = pcdiag_probes::domain::WindowsDomain;
    println!("find_dc: {:#?}", probe.find_dc(&domain, false).await);
    println!("secure_channel: {:#?}", probe.secure_channel(&domain).await);
    println!(
        "verify_secure_channel: {:#?}",
        probe.verify_secure_channel(&domain).await
    );
    println!("logon_user: {:?}", probe.logon_user().await);
    println!("kerberos_tickets: {:#?}", probe.kerberos_tickets().await);
    if let Some(host) = std::env::args().nth(2) {
        println!("ldap: {:#?}", probe.ldap(&host, false, true).await);
        println!("ldaps: {:#?}", probe.ldap(&host, true, false).await);
    }
}

#[cfg(not(windows))]
fn main() {}
