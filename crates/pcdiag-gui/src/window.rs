//! The program's window: size and position, texts, event loop.

use pcdiag_core::Text;
use pcdiag_core::locale::Catalog;
use slint::{ComponentHandle, PhysicalPosition, PhysicalSize, PlatformError};

use crate::{AppWindow, Tr};

/// The size of the mockups, and the smallest supported one, in logical
/// pixels.
const PREFERRED: (f32, f32) = (1280.0, 800.0);
const MINIMUM: (f32, f32) = (960.0, 640.0);

/// Opens the window and returns when it is closed.
pub fn run() -> Result<(), PlatformError> {
    let app = AppWindow::new()?;
    connect(&app);
    let weak = app.as_weak();
    app.on_minimize_window(move || {
        if let Some(app) = weak.upgrade() {
            minimize(app.window());
        }
    });
    if let Some(screen) = work_area() {
        let (position, size) = placement(screen);
        app.window().set_size(size);
        app.window().set_position(position);
    }
    app.run()
}

/// Gives the UI what it needs from the Rust side.
pub fn connect(app: &AppWindow) {
    app.global::<Tr>()
        .on_t(|key| Catalog::polish().render(&Text::new(key.as_str())).into());
}

/// Minimizes the window through Windows itself. Slint follows: it reads
/// the state back from the resize that this causes.
///
/// `Window::set_minimized` is not reliable in Slint 1.19.1: while an
/// animation runs, its event loop compares the property with the real
/// window before applying it and puts it back to false.
#[cfg(windows)]
fn minimize(window: &slint::Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{SW_MINIMIZE, ShowWindow};

    let handle = window.window_handle();
    let Ok(handle) = handle.window_handle() else {
        return;
    };
    if let RawWindowHandle::Win32(handle) = handle.as_raw() {
        // SAFETY: the handle is of our own, live window, on its thread.
        // The result only tells whether the window was visible before.
        let _ = unsafe {
            ShowWindow(
                HWND(std::ptr::with_exposed_provenance_mut(
                    handle.hwnd.get().cast_unsigned(),
                )),
                SW_MINIMIZE,
            )
        };
    }
}

#[cfg(not(windows))]
fn minimize(window: &slint::Window) {
    window.set_minimized(true);
}

/// The part of the primary screen the taskbar leaves free, in physical
/// pixels, and its scale.
#[derive(Debug, Clone, Copy, PartialEq)]
struct WorkArea {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    scale: f32,
}

/// Centred, and no larger than the work area: a 1920x1080 laptop at 150%
/// has only 1280x672 logical pixels above the taskbar.
fn placement(area: WorkArea) -> (PhysicalPosition, PhysicalSize) {
    let side = |preferred: f32, minimum: f32, available: u32| {
        let available_logical = available as f32 / area.scale;
        let logical = preferred.min(available_logical).max(minimum);
        (logical * area.scale).round() as u32
    };
    let width = side(PREFERRED.0, MINIMUM.0, area.width);
    let height = side(PREFERRED.1, MINIMUM.1, area.height);
    // On a screen below the minimum size the top left corner, with the
    // title bar, stays visible.
    let centre = |start: i32, available: u32, size: u32| {
        start + i32::try_from(available.saturating_sub(size) / 2).unwrap_or(0)
    };
    (
        PhysicalPosition::new(
            centre(area.x, area.width, width),
            centre(area.y, area.height, height),
        ),
        PhysicalSize::new(width, height),
    )
}

#[cfg(windows)]
fn work_area() -> Option<WorkArea> {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::HiDpi::GetDpiForSystem;
    use windows::Win32::UI::WindowsAndMessaging::{
        SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
    };

    let mut rect = RECT::default();
    // SAFETY: SPI_GETWORKAREA writes one RECT to the given address.
    unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some((&raw mut rect).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    }
    .ok()?;
    // SAFETY: no arguments. Slint made the process DPI aware when the
    // window component was created, so this is the real scale.
    let dpi = unsafe { GetDpiForSystem() };
    Some(WorkArea {
        x: rect.left,
        y: rect.top,
        width: u32::try_from(rect.right - rect.left).ok()?,
        height: u32::try_from(rect.bottom - rect.top).ok()?,
        scale: dpi as f32 / 96.0,
    })
}

#[cfg(not(windows))]
fn work_area() -> Option<WorkArea> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Screen;
    use crate::headless::Headless;

    fn area(width: u32, height: u32, scale: f32) -> WorkArea {
        WorkArea {
            x: 0,
            y: 0,
            width,
            height,
            scale,
        }
    }

    #[test]
    fn a_large_screen_gets_the_preferred_size_in_the_middle() {
        let (position, size) = placement(area(1920, 1032, 1.0));
        assert_eq!(size, PhysicalSize::new(1280, 800));
        assert_eq!(position, PhysicalPosition::new(320, 116));
    }

    #[test]
    fn the_window_fits_above_the_taskbar_of_a_scaled_laptop() {
        let (position, size) = placement(area(1920, 1008, 1.5));
        assert_eq!(size, PhysicalSize::new(1920, 1008));
        assert_eq!(position, PhysicalPosition::new(0, 0));
    }

    #[test]
    fn a_tiny_screen_keeps_the_title_bar_visible() {
        let (position, size) = placement(area(800, 560, 1.0));
        assert_eq!(size, PhysicalSize::new(960, 640));
        assert_eq!(position, PhysicalPosition::new(0, 0));
    }

    /// Every `"gui...."` key in the .slint files has a Polish text, and
    /// every such text is used.
    #[test]
    fn ui_texts_and_catalog_match() {
        fn collect(dir: &std::path::Path, keys: &mut std::collections::BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(&path, keys);
                } else if path.extension().is_some_and(|e| e == "slint") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    for part in source.split("\"gui.").skip(1) {
                        keys.insert(format!("gui.{}", part.split('"').next().unwrap()));
                    }
                }
            }
        }
        let mut used = std::collections::BTreeSet::new();
        collect(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui"),
            &mut used,
        );
        let written: std::collections::BTreeSet<String> =
            include_str!("../../pcdiag-core/locales/pl.txt")
                .lines()
                .filter(|l| l.starts_with("gui."))
                .map(|l| l.split(" = ").next().unwrap().to_owned())
                .collect();
        assert!(used.len() > 5, "found only {used:?}");
        assert_eq!(used, written);
    }

    #[test]
    fn the_side_menu_switches_screens() {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        connect(&app);
        app.show().unwrap();
        headless.settle();
        assert_eq!(app.get_screen(), Screen::Start);
        // Items are 44 px high, 2 px apart, from y = 52.
        let all = [
            Screen::Start,
            Screen::Results,
            Screen::Reports,
            Screen::Fixes,
            Screen::Settings,
            Screen::About,
        ];
        for (n, screen) in all.into_iter().enumerate().rev() {
            headless.click(100.0, 74.0 + 46.0 * n as f32);
            assert_eq!(app.get_screen(), screen);
        }
        // Keyboard: the first Tab stop is Start, the next one Results.
        headless.tab();
        headless.tab();
        headless.type_text("\n");
        assert_eq!(app.get_screen(), Screen::Results);
    }
}
