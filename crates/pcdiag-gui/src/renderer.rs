//! How the window is drawn (PLAN.md section 3.4). `FemtoVG` on OpenGL is
//! the default. Slint itself turns to its software renderer when the
//! driver has no OpenGL 2 (Remote Desktop, virtual machines); this module
//! adds the rest: a second start when the window fails to open all the
//! same, and a switch for a driver that crashes or draws garbage.

use slint::PlatformError;

/// `pcdiag.exe --software-renderer`.
pub const SOFTWARE: &str = "--software-renderer";

pub fn software_requested(args: &[String]) -> bool {
    args.iter().any(|arg| arg == SOFTWARE)
}

/// Must come before any other Slint call.
pub fn use_software() -> Result<(), PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()
        .map_err(|err| PlatformError::Other(err.to_string()))
}

/// Starts the program again without the graphics card. A new process:
/// Slint sets its platform up once per process.
pub fn restart_in_software() -> std::io::Result<()> {
    std::process::Command::new(std::env::current_exe()?)
        .arg(SOFTWARE)
        .spawn()
        .map(drop)
}

/// Debug builds pretend that the graphics card failed.
pub fn test_failure() -> Result<(), PlatformError> {
    #[cfg(debug_assertions)]
    if std::env::var_os("PCDIAG_TEST_NO_GPU").is_some() {
        return Err(PlatformError::Other("PCDIAG_TEST_NO_GPU".into()));
    }
    Ok(())
}
