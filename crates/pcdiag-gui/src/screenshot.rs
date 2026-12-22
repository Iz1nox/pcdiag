//! `pcdiag.exe --screenshot <file.png> [--page start] [--size 1280x800]
//! [--hover X,Y] [--tab N]`:
//! renders one page without a window, on Slint's software renderer, and
//! saves it as PNG. For comparing the UI with the mockups in
//! `docs/design/` (PLAN.md section 10, M5); not a user feature.

use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

use slint::{ComponentHandle, Rgb8Pixel};

use crate::Screen;
use crate::computer::{OtherAccount, Rights};
use crate::headless::Headless;

/// Options of the hidden `--screenshot` command.
#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    pub output: String,
    pub page: String,
    pub width: u32,
    pub height: u32,
    /// Where the mouse rests.
    pub hover: Option<(f32, f32)>,
    /// How many times Tab was pressed.
    pub tabs: u32,
}

impl Options {
    /// `None` when the arguments are not a screenshot request.
    pub fn parse(args: &[String]) -> Option<Result<Self, String>> {
        let (first, rest) = args.split_first()?;
        if first != "--screenshot" {
            return None;
        }
        let mut rest = rest.iter();
        let Some(output) = rest.next() else {
            return Some(Err("--screenshot needs a file".into()));
        };
        let mut options = Self {
            output: output.clone(),
            page: "start".into(),
            width: 1280,
            height: 800,
            hover: None,
            tabs: 0,
        };
        while let Some(arg) = rest.next() {
            match (arg.as_str(), rest.next()) {
                ("--page", Some(page)) => options.page.clone_from(page),
                ("--size", Some(size)) => {
                    let Some((w, h)) = size.split_once('x') else {
                        return Some(Err(format!("bad size {size}")));
                    };
                    match (w.parse(), h.parse()) {
                        (Ok(w), Ok(h)) if w > 0 && h > 0 => {
                            options.width = w;
                            options.height = h;
                        }
                        _ => return Some(Err(format!("bad size {size}"))),
                    }
                }
                ("--hover", Some(at)) => {
                    let point = at
                        .split_once(',')
                        .and_then(|(x, y)| Some((x.parse().ok()?, y.parse().ok()?)));
                    if point.is_none() {
                        return Some(Err(format!("bad position {at}")));
                    }
                    options.hover = point;
                }
                ("--tab", Some(count)) => match count.parse() {
                    Ok(count) => options.tabs = count,
                    Err(_) => return Some(Err(format!("bad count {count}"))),
                },
                (other, _) => return Some(Err(format!("unknown argument {other}"))),
            }
        }
        Some(Ok(options))
    }
}

/// Renders the page and writes the PNG. Must run before any other Slint
/// call: it installs its own platform.
pub fn capture(options: &Options) -> Result<(), String> {
    let headless = Headless::install(options.width, options.height).map_err(|e| e.to_string())?;
    // Kept until the picture is taken: dropping it empties the window.
    let _page: Box<dyn std::any::Any> = if options.page == "gallery" {
        let page = crate::Gallery::new().map_err(|e| e.to_string())?;
        page.show().map_err(|e| e.to_string())?;
        Box::new(page)
    } else {
        let screen = screen(&options.page)?;
        let app = crate::AppWindow::new().map_err(|e| e.to_string())?;
        crate::window::connect(&app);
        let fixes = crate::fixes::connect(&app, None, crate::fixes::pretend);
        app.set_screen(screen);
        let registry = crate::registry().ok_or("duplicate check id")?;
        let start = crate::start::connect(
            &app,
            registry,
            crate::scan::run,
            crate::settings::Store::load(None),
        );
        let mut computer = crate::demo::computer();
        if options.page == "start-account" {
            computer.user = Some("FIRMA\\adm.serwis".into());
            computer.admin = Some(Rights::Administrator);
            computer.other_account = Some(OtherAccount {
                program: "FIRMA\\adm.serwis".into(),
                logged_on: "FIRMA\\a.nowak".into(),
            });
        }
        crate::window::show_computer(&app, &computer);
        // The mockup shows the domain computer; the other mode is one
        // click away.
        if options.page == "start-home" {
            app.global::<crate::Start>()
                .invoke_choose_mode(crate::ScanMode::Home);
        }
        match options.page.as_str() {
            "start-scan" => crate::demo::play(&start, 25),
            "start-done" | "results" | "search" => crate::demo::play(&start, usize::MAX),
            "results-gpo" => {
                crate::demo::play(&start, usize::MAX);
                app.global::<crate::Start>().invoke_open_area(1);
            }
            _ => {}
        }
        let settings = crate::settings::Store::load(None);
        crate::settings::connect(&app, &settings);
        app.global::<crate::Settings>()
            .set_folder(r"C:\Users\a.nowak\AppData\Local\pcdiag".into());
        app.show().map_err(|e| e.to_string())?;
        headless.settle();
        if matches!(options.page.as_str(), "reports" | "reports-delete") {
            crate::demo::reports(&start);
        }
        if options.page == "reports-delete" {
            app.global::<crate::Reports>().set_deleting(1);
        }
        crate::demo::fixes(&fixes, &options.page);
        // No file on purpose: nothing to warn about.
        app.global::<crate::FixCard>().set_log_error("".into());
        if let Some(query) = match options.page.as_str() {
            "search" => Some("domeny"),
            "search-about" => Some("bateria"),
            "search-fix" => Some("sfc"),
            _ => None,
        } {
            let search = app.global::<crate::Search>();
            search.set_query(query.into());
            search.invoke_changed(query.into());
            if options.page == "search-about" {
                search.invoke_accept(0);
            }
        }
        Box::new(app)
    };
    headless.settle();
    if let Some((x, y)) = options.hover {
        headless.hover(x, y);
    }
    for _ in 0..options.tabs {
        headless.tab();
    }
    headless.settle();
    let pixels = headless.render();
    write_png(
        Path::new(&options.output),
        options.width,
        options.height,
        &pixels,
    )
}

fn screen(page: &str) -> Result<Screen, String> {
    Ok(match page {
        "start" | "search" | "search-about" | "search-fix" | "start-home" | "start-account"
        | "start-scan" | "start-done" => Screen::Start,
        "results" | "results-empty" | "results-gpo" => Screen::Results,
        "reports" | "reports-empty" | "reports-delete" => Screen::Reports,
        "fixes" | "fixes-empty" | "fix-confirm" | "fix-running" | "fix-done" | "fix-failed"
        | "fix-uac" | "fix-wait" | "fix-note" | "fix-long" | "fix-stopped" => Screen::Fixes,
        "settings" => Screen::Settings,
        "about" => Screen::About,
        other => return Err(format!("unknown page {other}")),
    })
}

fn write_png(path: &Path, width: u32, height: u32, pixels: &[Rgb8Pixel]) -> Result<(), String> {
    let file = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut encoder = png::Encoder::new(BufWriter::new(file), width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let bytes: Vec<u8> = pixels.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    encoder
        .write_header()
        .and_then(|mut writer| writer.write_image_data(&bytes))
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn defaults_and_options() {
        let parsed = Options::parse(&strings(&["--screenshot", "a.png"]));
        assert_eq!(
            parsed,
            Some(Ok(Options {
                output: "a.png".into(),
                page: "start".into(),
                width: 1280,
                height: 800,
                hover: None,
                tabs: 0,
            }))
        );
        let parsed = Options::parse(&strings(&["--screenshot", "b.png", "--size", "960x640"]));
        assert!(matches!(
            parsed,
            Some(Ok(Options {
                width: 960,
                height: 640,
                ..
            }))
        ));
    }

    #[test]
    fn other_arguments_are_not_screenshots() {
        assert_eq!(
            Options::parse(&strings(&["worker", "--checks", "a.b"])),
            None
        );
        assert_eq!(Options::parse(&[]), None);
    }

    #[test]
    fn bad_arguments_are_errors() {
        for bad in [
            &["--screenshot"][..],
            &["--screenshot", "a.png", "--size", "big"],
            &["--screenshot", "a.png", "--size", "0x10"],
            &["--screenshot", "a.png", "--hover", "10"],
            &["--screenshot", "a.png", "--tab", "x"],
            &["--screenshot", "a.png", "--nope", "x"],
        ] {
            assert!(
                matches!(Options::parse(&strings(bad)), Some(Err(_))),
                "{bad:?}"
            );
        }
    }
}
