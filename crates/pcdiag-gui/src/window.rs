//! The program's window: size and position, texts, event loop.

use pcdiag_core::Text;
use pcdiag_core::locale::Catalog;
use slint::{ComponentHandle, PhysicalPosition, PhysicalSize, PlatformError};

use crate::computer::{self, Computer};
use crate::data::DataDir;
use crate::elevate::{self, Outcome};
use crate::settings::{self, Store};
use crate::{AppWindow, Computer as ComputerPanel, Prefs, Rights, ScanMode, Start, Tr};
use crate::{about, fixes, start};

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
    let registry =
        crate::registry().ok_or_else(|| PlatformError::Other("duplicate check id".into()))?;
    let settings = Store::load(DataDir::find());
    if let Some(log) = settings.dir().map(DataDir::fixes_log) {
        crate::elevated::tidy(log.parent().unwrap_or(&log));
    }
    settings::connect(&app, &settings);
    fixes::connect(&app, settings.dir().map(DataDir::fixes_log), fixes::run);
    start::connect(&app, registry, crate::scan::run, settings);
    read_computer(&app);
    connect_elevation(&app);
    show_icon(&app, 0);
    app.run()
}

/// Gives the window the icon of the exe, for the task bar and Alt+Tab:
/// Windows does not take it by itself. The window comes to life only in
/// the event loop, so this waits for it.
#[cfg(windows)]
fn show_icon(app: &AppWindow, tries: u8) {
    let weak = app.as_weak();
    let pause = std::time::Duration::from_millis(u64::from(tries) * 20);
    slint::Timer::single_shot(pause, move || {
        let Some(app) = weak.upgrade() else { return };
        match hwnd(app.window()) {
            Some(window) => set_icon(window),
            None if tries < 50 => show_icon(&app, tries + 1),
            None => {}
        }
    });
}

#[cfg(not(windows))]
fn show_icon(_: &AppWindow, _: u8) {}

#[cfg(windows)]
fn set_icon(window: windows::Win32::Foundation::HWND) {
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
    use windows::Win32::UI::WindowsAndMessaging::{
        ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_SHARED, LoadImageW, SM_CXICON, SM_CXSMICON,
        SendMessageW, WM_SETICON,
    };
    use windows::core::PCWSTR;

    for (kind, metric) in [(ICON_SMALL, SM_CXSMICON), (ICON_BIG, SM_CXICON)] {
        // SAFETY: the window is ours and alive, on its thread; resource 1
        // is the icon that `pcdiag-resources` put into this exe, and a
        // shared one is freed by Windows.
        unsafe {
            let size = GetSystemMetricsForDpi(metric, GetDpiForWindow(window));
            let icon = GetModuleHandleW(None).and_then(|module| {
                LoadImageW(
                    Some(module.into()),
                    PCWSTR(std::ptr::without_provenance(1)),
                    IMAGE_ICON,
                    size,
                    size,
                    LR_SHARED,
                )
            });
            if let Ok(icon) = icon {
                SendMessageW(
                    window,
                    WM_SETICON,
                    Some(WPARAM(kind as usize)),
                    Some(LPARAM(icon.0.expose_provenance().cast_signed())),
                );
            }
        }
    }
}

/// Gives the UI what it needs from the Rust side.
pub fn connect(app: &AppWindow) {
    app.global::<Tr>()
        .on_t(|key| Catalog::polish().render(&Text::new(key.as_str())).into());
    about::connect(app);
    let weak = app.as_weak();
    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
        if let Some(app) = weak.upgrade() {
            app.global::<Prefs>().set_open(true);
        }
    });
}

/// "Animation effects" of Windows (Settings › Accessibility › Visual
/// effects). Read at the start and before each scan, the only time when
/// anything moves in a loop.
#[cfg(windows)]
pub fn windows_animations() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{
        SPI_GETCLIENTAREAANIMATION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
    };
    use windows::core::BOOL;

    let mut enabled = BOOL::from(true);
    // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL to the given
    // address.
    let read = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some((&raw mut enabled).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    // Unknown: what Windows does by default.
    read.is_err() || enabled.as_bool()
}

#[cfg(not(windows))]
pub fn windows_animations() -> bool {
    true
}

/// Fills the panel "Ten komputer" from a thread of its own.
fn read_computer(app: &AppWindow) {
    let app = app.as_weak();
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let probes = pcdiag_probes::windows_probes();
        runtime.block_on(computer::read(
            &probes,
            |text| Catalog::polish().render(text),
            |known| {
                let _ = app.upgrade_in_event_loop(move |app| show_computer(&app, &known));
            },
        ));
        // A probe call that hangs must not keep this thread.
        runtime.shutdown_background();
    });
}

pub fn show_computer(app: &AppWindow, computer: &Computer) {
    let panel = app.global::<ComputerPanel>();
    let text = |value: &Option<String>| value.clone().unwrap_or_default().into();
    panel.set_name(text(&computer.name));
    panel.set_system(text(&computer.system));
    panel.set_user(text(&computer.user));
    panel.set_network(text(&computer.network));
    panel.set_account_notice(
        computer
            .other_account
            .as_ref()
            .map(|accounts| {
                Catalog::polish().render(
                    &Text::new("gui.computer.other_account")
                        .arg("program", &accounts.program)
                        .arg("user", &accounts.logged_on),
                )
            })
            .unwrap_or_default()
            .into(),
    );
    panel.set_domain(if computer.in_domain {
        text(&computer.network)
    } else {
        slint::SharedString::default()
    });
    if computer.in_domain {
        app.global::<Start>().invoke_suggest_mode(ScanMode::Desk);
    }
    let (rights, key) = match computer.admin {
        None => (Rights::Unknown, None),
        Some(computer::Rights::Unknown) => (Rights::Unknown, Some("gui.computer.unknown")),
        Some(computer::Rights::Standard) => {
            (Rights::Standard, Some("gui.computer.rights.standard"))
        }
        Some(computer::Rights::Administrator) => (
            Rights::Administrator,
            Some("gui.computer.rights.administrator"),
        ),
    };
    panel.set_rights(rights);
    panel.set_rights_text(
        key.map(|key| Catalog::polish().render(&Text::new(key)))
            .unwrap_or_default()
            .into(),
    );
}

/// The administrator buttons: UAC on a thread of its own, then this copy
/// closes if the elevated one started.
fn connect_elevation(app: &AppWindow) {
    let weak = app.as_weak();
    app.global::<ComputerPanel>().on_elevate(move || {
        let Some(app) = weak.upgrade() else { return };
        let panel = app.global::<ComputerPanel>();
        panel.set_elevating(true);
        panel.set_elevate_error("".into());
        let weak = weak.clone();
        std::thread::spawn(move || {
            let outcome = elevate::restart_as_admin();
            let _ = weak.upgrade_in_event_loop(move |app| elevation_ended(&app, outcome));
        });
    });
}

fn elevation_ended(app: &AppWindow, outcome: Outcome) {
    let panel = app.global::<ComputerPanel>();
    panel.set_elevating(false);
    match outcome {
        Outcome::Started => {
            let _ = app.hide();
        }
        // The user knows: they have just said no.
        Outcome::Declined => {}
        Outcome::Failed(code) => panel.set_elevate_error(
            Catalog::polish()
                .render(&Text::new("gui.computer.elevate_failed").arg("code", code))
                .into(),
        ),
    }
}

/// Minimizes the window through Windows itself. Slint follows: it reads
/// the state back from the resize that this causes.
///
/// `Window::set_minimized` is not reliable in Slint 1.19.1: while an
/// animation runs, its event loop compares the property with the real
/// window before applying it and puts it back to false.
#[cfg(windows)]
fn minimize(window: &slint::Window) {
    use windows::Win32::UI::WindowsAndMessaging::{SW_MINIMIZE, ShowWindow};

    if let Some(window) = hwnd(window) {
        // SAFETY: the handle is of our own, live window, on its thread.
        // The result only tells whether the window was visible before.
        let _ = unsafe { ShowWindow(window, SW_MINIMIZE) };
    }
}

/// `None` until the event loop has made the window.
#[cfg(windows)]
fn hwnd(window: &slint::Window) -> Option<windows::Win32::Foundation::HWND> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows::Win32::Foundation::HWND;

    let handle = window.window_handle();
    let RawWindowHandle::Win32(handle) = handle.window_handle().ok()?.as_raw() else {
        return None;
    };
    Some(HWND(std::ptr::with_exposed_provenance_mut(
        handle.hwnd.get().cast_unsigned(),
    )))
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

    /// Every `gui....` key in the .slint and .rs files has a Polish text, and
    /// every such text is used.
    #[test]
    fn ui_texts_and_catalog_match() {
        fn collect(dir: &std::path::Path, keys: &mut std::collections::BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(&path, keys);
                } else if path.extension().is_some_and(|e| e == "slint" || e == "rs") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    for part in source.split(concat!("\"gui", ".")).skip(1) {
                        keys.insert(format!("gui{}{}", '.', part.split('"').next().unwrap()));
                    }
                }
            }
        }
        let mut used = std::collections::BTreeSet::new();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        collect(&root.join("ui"), &mut used);
        collect(&root.join("src"), &mut used);
        let written: std::collections::BTreeSet<String> =
            include_str!("../../pcdiag-core/locales/pl.txt")
                .lines()
                .filter(|l| l.starts_with(concat!("gui", ".")))
                .map(|l| l.split(" = ").next().unwrap().to_owned())
                .collect();
        assert!(used.len() > 5, "found only {used:?}");
        assert_eq!(used, written);
    }

    #[test]
    fn the_administrator_button_and_its_answers() {
        let headless = Headless::install(1280, 800).unwrap();
        let app = AppWindow::new().unwrap();
        connect(&app);
        let asked = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = asked.clone();
        app.global::<ComputerPanel>()
            .on_elevate(move || count.set(count.get() + 1));
        let mut computer = crate::demo::computer();
        show_computer(&app, &computer);
        app.show().unwrap();
        headless.settle();

        headless.click(128.0, 568.0);
        assert_eq!(asked.get(), 1, "card on the start screen");
        app.set_screen(Screen::Results);
        headless.settle();
        headless.click(212.0, 752.0);
        assert_eq!(asked.get(), 2, "shield on the other screens");
        app.global::<ComputerPanel>().set_elevating(true);
        headless.click(212.0, 752.0);
        assert_eq!(asked.get(), 2, "the UAC window is already open");

        elevation_ended(&app, Outcome::Declined);
        let panel = app.global::<ComputerPanel>();
        assert_eq!(panel.get_elevate_error(), "", "saying no is not an error");
        assert!(!panel.get_elevating());
        elevation_ended(&app, Outcome::Failed(5));
        assert!(panel.get_elevate_error().contains("(błąd 5)"));

        computer.admin = Some(computer::Rights::Administrator);
        show_computer(&app, &computer);
        headless.settle();
        headless.click(212.0, 752.0);
        assert_eq!(asked.get(), 2, "no button for an administrator");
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
        // Keyboard: the search field, Start, then Results.
        headless.tab();
        headless.tab();
        headless.tab();
        headless.type_text("\n");
        assert_eq!(app.get_screen(), Screen::Results);
        // The menu keeps the focus: the next stop is Raporty.
        headless.settle();
        headless.tab();
        headless.type_text("\n");
        assert_eq!(app.get_screen(), Screen::Reports);
    }
}
