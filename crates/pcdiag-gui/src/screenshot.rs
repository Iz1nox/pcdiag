//! `pcdiag.exe --screenshot <file.png> [--page gallery] [--size 1280x800]`:
//! renders one page without a window, on Slint's software renderer, and
//! saves it as PNG. For comparing the UI with the mockups in
//! `docs/design/` (PLAN.md section 10, M5); not a user feature.

use std::fs::File;
use std::io::BufWriter;
use std::path::Path;
use std::rc::Rc;

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PlatformError, WindowAdapter};
use slint::{ComponentHandle, PhysicalSize, Rgb8Pixel};

/// Options of the hidden `--screenshot` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub output: String,
    pub page: String,
    pub width: u32,
    pub height: u32,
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
            page: "gallery".into(),
            width: 1280,
            height: 800,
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
                (other, _) => return Some(Err(format!("unknown argument {other}"))),
            }
        }
        Some(Ok(options))
    }
}

/// A platform whose only window is an off-screen buffer.
struct Headless {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.window.clone())
    }
}

/// Renders the page and writes the PNG. Must run before any other Slint
/// call: it installs its own platform.
pub fn capture(options: &Options) -> Result<(), String> {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Headless {
        window: window.clone(),
    }))
    .map_err(|e| e.to_string())?;
    window.set_size(PhysicalSize::new(options.width, options.height));

    let page = match options.page.as_str() {
        "gallery" => crate::Gallery::new().map_err(|e| e.to_string())?,
        other => return Err(format!("unknown page {other}")),
    };
    page.show().map_err(|e| e.to_string())?;
    slint::platform::update_timers_and_animations();

    let (width, height) = (options.width as usize, options.height as usize);
    let mut pixels = vec![Rgb8Pixel::default(); width * height];
    window.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, width);
    });
    page.hide().map_err(|e| e.to_string())?;
    write_png(
        Path::new(&options.output),
        options.width,
        options.height,
        &pixels,
    )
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
                page: "gallery".into(),
                width: 1280,
                height: 800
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
            &["--screenshot", "a.png", "--nope", "x"],
        ] {
            assert!(
                matches!(Options::parse(&strings(bad)), Some(Err(_))),
                "{bad:?}"
            );
        }
    }
}
