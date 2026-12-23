//! Icon, version and manifest of `pcdiag-cli.exe`.

fn main() {
    pcdiag_resources::embed(&pcdiag_resources::Program {
        file: "pcdiag-cli.exe",
        description: "pcdiag: diagnostyka Windows (wiersz poleceń)",
        windows: false,
    });
}
