//! `cargo xtask icon`: draws the icon of the programs, the logo of the
//! title bar in every size that Windows shows. The result is committed.

use std::path::Path;

use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg::{Options, Tree};

/// Task bar, desktop and lists at 100-200% scale.
const SIZES: [u8; 8] = [16, 20, 24, 32, 40, 48, 64, 0];
/// "activity" of Lucide (ISC), as in `ui/icons/activity.svg`.
const PATH: &str = "M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2";

pub fn write() -> Result<(), String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/pcdiag-resources/pcdiag.ico");
    std::fs::write(&path, ico()?).map_err(|e| format!("{}: {e}", path.display()))
}

/// The logo on a square of 22. Small ones have a larger and thicker line:
/// at 16 pixels the original is a grey shadow.
fn svg(pixels: u32) -> String {
    let (line, stroke) = match pixels {
        0..=24 => (18.0, 3.2),
        25..=48 => (16.0, 2.6),
        _ => (15.0, 2.2),
    };
    let (margin, scale) = ((22.0 - line) / 2.0, line / 24.0);
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 22 22">
<rect width="22" height="22" rx="5.5" fill="#5B8CFF"/>
<path transform="translate({margin} {margin}) scale({scale})" d="{PATH}" fill="none"
 stroke="#0B0D10" stroke-width="{stroke}" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"##
    )
}

fn image(pixels: u32) -> Result<Vec<u8>, String> {
    let tree = Tree::from_str(&svg(pixels), &Options::default()).map_err(|e| e.to_string())?;
    let mut pixmap = Pixmap::new(pixels, pixels).ok_or("no memory")?;
    let scale = pixels as f32 / tree.size().width();
    resvg::render(
        &tree,
        Transform::from_scale(scale, scale),
        &mut pixmap.as_mut(),
    );
    let data: Vec<u8> = pixmap
        .pixels()
        .iter()
        .map(|p| p.demultiply())
        .flat_map(|c| [c.red(), c.green(), c.blue(), c.alpha()])
        .collect();
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, pixels, pixels);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::High);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    writer.write_image_data(&data).map_err(|e| e.to_string())?;
    writer.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

fn ico() -> Result<Vec<u8>, String> {
    let count = u16::try_from(SIZES.len()).map_err(|e| e.to_string())?;
    let mut out: Vec<u8> = [0, 1, count]
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut offset = 6 + 16 * u32::from(count);
    let mut images = Vec::new();
    for size in SIZES {
        // 0 means 256.
        let image = image(if size == 0 { 256 } else { size.into() })?;
        let length = u32::try_from(image.len()).map_err(|e| e.to_string())?;
        // Width, height, palette, reserved; planes, bits; length, place.
        out.extend([size, size, 0, 0, 1, 0, 32, 0]);
        out.extend(length.to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += length;
        images.extend(image);
    }
    out.extend(images);
    Ok(out)
}
