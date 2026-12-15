//! `pcdiag.exe`: graphical interface in Slint (PLAN.md sections 7 and 8).
//! The window arrives in M5.

// Release builds use the Windows GUI subsystem, so double-clicking the
// exe never flashes a console window. Debug builds keep the console for
// diagnostic output during development.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

fn main() {
    // M0: no window yet. Touch the engine so the dependency is real.
    let _version = pcdiag_core::VERSION;
}
