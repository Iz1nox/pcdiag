//! `pcdiag.exe`: graphical interface in Slint (PLAN.md sections 7 and 8).

// Release builds use the Windows GUI subsystem, so double-clicking the
// exe never flashes a console window. Debug builds keep the console for
// diagnostic output during development.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::process::ExitCode;

mod about;
mod areas;
#[cfg(test)]
mod component_tests;
mod computer;
mod data;
mod demo;
mod elevate;
mod elevated;
mod fixes;
mod followup;
mod headless;
#[cfg(test)]
mod motion_tests;
mod renderer;
mod reports;
mod results;
mod scan;
mod screenshot;
mod search;
mod settings;
mod start;
mod text;
mod window;

slint::include_modules!();

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `pcdiag.exe worker ...`: the scan's own worker process (PLAN.md
    // section 3.2, layer 4), so the GUI does not need pcdiag-cli.exe.
    if let Some(worker) = pcdiag_scan::WorkerArgs::parse(&args) {
        return match worker {
            Ok(worker) => ExitCode::from(serve(&worker)),
            Err(_) => ExitCode::from(64),
        };
    }
    // Hidden: one fix with the rights of an administrator, started by the
    // window through UAC.
    if let Some(code) = elevated::serve(&args) {
        return ExitCode::from(code);
    }
    // Hidden: renders a page to PNG for comparison with the mockups.
    if let Some(options) = screenshot::Options::parse(&args) {
        return match options.and_then(|o| screenshot::capture(&o)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("pcdiag --screenshot: {err}");
                ExitCode::from(1)
            }
        };
    }
    let gpu = renderer::gpu_requested(&args);
    let ready = if gpu {
        renderer::test_failure()
    } else {
        renderer::use_processor()
    };
    let shown = ready.and_then(|()| window::run());
    let Err(err) = shown else {
        return ExitCode::SUCCESS;
    };
    eprintln!("pcdiag: {err}");
    if gpu && renderer::restart_without_gpu().is_ok() {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(70)
}

/// Every check of the program.
fn registry() -> Option<pcdiag_core::Registry> {
    let mut registry = pcdiag_core::Registry::new();
    pcdiag_checks::register_all(&mut registry).ok()?;
    Some(registry)
}

fn serve(worker: &pcdiag_scan::WorkerArgs) -> u8 {
    let Some(registry) = registry() else {
        return 70;
    };
    pcdiag_scan::serve(worker, &registry, pcdiag_probes::windows_probes())
}
