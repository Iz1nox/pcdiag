//! How the window is drawn (PLAN.md section 3.4). The processor does it
//! by default: this program runs on computers with something wrong, and a
//! broken graphics driver must not leave its window empty. `--gpu` gives
//! the work to the graphics card (`FemtoVG` on OpenGL).

use slint::PlatformError;

/// `pcdiag.exe --gpu`.
pub const GPU: &str = "--gpu";

pub fn gpu_requested(args: &[String]) -> bool {
    args.iter().any(|arg| arg == GPU)
}

/// Must come before any other Slint call. Without it Slint takes the
/// graphics card.
pub fn use_processor() -> Result<(), PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()
        .map_err(|err| PlatformError::Other(err.to_string()))
}

/// Starts the program again without the graphics card. A new process:
/// Slint sets its platform up once per process.
pub fn restart_without_gpu() -> std::io::Result<()> {
    std::process::Command::new(std::env::current_exe()?)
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
