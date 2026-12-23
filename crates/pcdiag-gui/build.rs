//! Compiles the Slint UI (`ui/app.slint` and what it imports) into Rust,
//! and adds icon, version and manifest of `pcdiag.exe`.

fn main() {
    pcdiag_resources::embed(&pcdiag_resources::Program {
        file: "pcdiag.exe",
        description: "pcdiag: diagnostyka Windows",
        windows: true,
    });
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent-dark".into())
        .with_edition((1, 19));
    if let Err(err) = slint_build::compile_with_config("ui/app.slint", config) {
        // `cargo:warning` keeps the compiler's message readable in the build output.
        println!("cargo:warning=Slint: {err}");
        std::process::exit(1);
    }
}
