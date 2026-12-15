//! `pcdiag-cli.exe`: command-line interface for scripts, Intune, PsExec
//! and RMM (PLAN.md section 7). Commands `run`, `list` and `fix` arrive
//! in M1 and M6.

fn main() {
    println!(
        "pcdiag-cli {}: szkielet (M0), polecenia pojawią się w M1",
        pcdiag_core::VERSION
    );
}
