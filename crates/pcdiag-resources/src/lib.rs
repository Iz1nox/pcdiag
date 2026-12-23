//! What Windows shows about an exe before it runs: icon, version and
//! manifest (PLAN.md sections 2 and 10, M7). Used by the build scripts of
//! both programs.
//!
//! The compiled resources (`.res`) are written here, without `rc.exe`:
//! the linker takes such a file as it is, and it is only a list of
//! headers and bytes.

use std::path::Path;

/// Drawn by `cargo xtask icon`.
pub const ICON: &[u8] = include_bytes!("../pcdiag.ico");

pub struct Program {
    /// `pcdiag.exe`
    pub file: &'static str,
    /// For people: Task Manager and the properties of the file show it.
    pub description: &'static str,
    /// It has windows, so it follows the scale of each screen.
    pub windows: bool,
}

/// Called by a build script: puts the resources into the programs of its
/// package.
///
/// # Panics
///
/// Outside a build script, or when the file cannot be written.
pub fn embed(program: &Program) {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let out = std::env::var_os("OUT_DIR").expect("run by cargo");
    let version = std::env::var("CARGO_PKG_VERSION").expect("run by cargo");
    let path = Path::new(&out).join("pcdiag.res");
    std::fs::write(&path, resources(program, &version, ICON)).expect("OUT_DIR is writable");
    println!("cargo:rustc-link-arg-bins={}", path.display());
}

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
const RT_MANIFEST: u16 = 24;
const POLISH: u16 = 0x0415;
const UTF_16: u16 = 1200;

fn resources(program: &Program, version: &str, icon: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // An empty entry marks a 32-bit resource file.
    entry(&mut out, 0, 0, &[]);
    let (group, images) = icon_group(icon);
    for (id, image) in (1..).zip(images) {
        entry(&mut out, RT_ICON, id, image);
    }
    entry(&mut out, RT_GROUP_ICON, 1, &group);
    entry(&mut out, RT_VERSION, 1, &version_info(program, version));
    entry(
        &mut out,
        RT_MANIFEST,
        1,
        manifest(program, version).as_bytes(),
    );
    out
}

/// `RESOURCEHEADER` and the data.
fn entry(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    let size = u32::try_from(data.len()).expect("a small resource");
    out.extend(size.to_le_bytes());
    out.extend(32u32.to_le_bytes());
    for number in [0xFFFF, kind, 0xFFFF, id] {
        out.extend(number.to_le_bytes());
    }
    out.extend(0u32.to_le_bytes());
    let language = if kind == RT_VERSION { POLISH } else { 0 };
    for number in [0, language] {
        out.extend(number.to_le_bytes());
    }
    out.extend([0; 8]);
    out.extend(data);
    pad(out);
}

fn pad(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}

/// An `.ico` file as Windows keeps it in an exe: the list of images with
/// numbers of resources in place of offsets, and the images.
fn icon_group(ico: &[u8]) -> (Vec<u8>, Vec<&[u8]>) {
    let count = u16::from_le_bytes([ico[4], ico[5]]);
    let mut group = ico[..6].to_vec();
    let mut images = Vec::new();
    let (entries, _) = ico[6..].as_chunks::<16>();
    for (id, entry) in (1..=count).zip(entries) {
        let number = |at: usize| {
            u32::from_le_bytes([entry[at], entry[at + 1], entry[at + 2], entry[at + 3]]) as usize
        };
        let (size, offset) = (number(8), number(12));
        group.extend(&entry[..12]);
        group.extend(id.to_le_bytes());
        images.push(&ico[offset..offset + size]);
    }
    (group, images)
}

fn manifest(program: &Program, version: &str) -> String {
    let name = program.file.trim_end_matches(".exe");
    let version = numbers(version).map(|n| n.to_string()).join(".");
    // The program asks for administrator rights only for a fix.
    let scale = if program.windows {
        r#"
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>"#
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="{name}" version="{version}"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 10 and 11 -->
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>{scale}
</assembly>
"#
    )
}

/// `1.2.3-beta` as Windows counts: 1, 2, 3, 0.
fn numbers(version: &str) -> [u16; 4] {
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let mut parts = core.split('.').map(|part| part.parse().unwrap_or(0));
    std::array::from_fn(|_| parts.next().unwrap_or(0))
}

/// `VS_VERSIONINFO`.
fn version_info(program: &Program, version: &str) -> Vec<u8> {
    let [major, minor, patch, build] = numbers(version).map(u32::from);
    let high = major << 16 | minor;
    let low = patch << 16 | build;
    let mut fixed = Vec::new();
    for number in [
        0xFEEF_04BD, // signature
        0x0001_0000, // of this structure
        high,
        low,
        high,
        low,
        0x3F,        // which flags are valid
        0,           // none is set
        0x0004_0004, // Windows NT, 32-bit API
        1,           // a program
        0,
        0,
        0,
    ] {
        fixed.extend(u32::to_le_bytes(number));
    }

    let strings: Vec<u8> = [
        ("FileDescription", program.description),
        ("FileVersion", version),
        ("InternalName", program.file),
        (
            "LegalCopyright",
            "© 2026 The pcdiag contributors. MIT OR Apache-2.0",
        ),
        ("OriginalFilename", program.file),
        ("ProductName", "pcdiag"),
        ("ProductVersion", version),
    ]
    .into_iter()
    .fold(Vec::new(), |mut out, (key, text)| {
        let text = utf16(text);
        let units = text.len() / 2;
        append(&mut out, &node(key, units, true, &text, &[]));
        out
    });
    let table = node(&format!("{POLISH:04X}{UTF_16:04X}"), 0, true, &[], &strings);
    let mut children = node("StringFileInfo", 0, true, &[], &table);
    let translation = [POLISH.to_le_bytes(), UTF_16.to_le_bytes()].concat();
    let translation = node("Translation", translation.len(), false, &translation, &[]);
    append(
        &mut children,
        &node("VarFileInfo", 0, true, &[], &translation),
    );
    node("VS_VERSION_INFO", fixed.len(), false, &fixed, &children)
}

fn append(out: &mut Vec<u8>, node: &[u8]) {
    pad(out);
    out.extend(node);
}

/// One level of the version tree. `size` of the value is in characters
/// for texts and in bytes for the rest.
fn node(key: &str, size: usize, text: bool, value: &[u8], children: &[u8]) -> Vec<u8> {
    let small = |n: usize| u16::try_from(n).expect("a small resource").to_le_bytes();
    let mut out = vec![0; 2];
    out.extend(small(size));
    out.extend(u16::from(text).to_le_bytes());
    out.extend(utf16(key));
    pad(&mut out);
    out.extend(value);
    if !children.is_empty() {
        append(&mut out, children);
    }
    let length = small(out.len());
    out[..2].copy_from_slice(&length);
    out
}

/// With the zero at the end.
fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: Program = Program {
        file: "pcdiag.exe",
        description: "Opis",
        windows: true,
    };

    /// (type, id, data) of every entry.
    fn read(res: &[u8]) -> Vec<(u16, u16, Vec<u8>)> {
        let mut found = Vec::new();
        let mut at = 0;
        while at < res.len() {
            let long =
                |k: usize| u32::from_le_bytes(res[at + k..at + k + 4].try_into().unwrap()) as usize;
            let short = |k: usize| u16::from_le_bytes([res[at + k], res[at + k + 1]]);
            assert_eq!(long(4), 32);
            let data = res[at + 32..at + 32 + long(0)].to_vec();
            found.push((short(10), short(14), data));
            at += (32 + long(0)).next_multiple_of(4);
        }
        found
    }

    #[test]
    fn all_resources_are_there() {
        let entries = read(&resources(&PROGRAM, "1.2.3", ICON));
        let images = entries.iter().filter(|e| e.0 == RT_ICON).count();
        assert_eq!(images, usize::from(ICON[4]));
        // The list names every image, with its size.
        let group = &entries.iter().find(|e| e.0 == RT_GROUP_ICON).unwrap().2;
        assert_eq!(group.len(), 6 + 14 * images);
        for (n, listed) in group[6..].as_chunks::<14>().0.iter().enumerate() {
            let id = u16::from_le_bytes([listed[12], listed[13]]);
            let image = entries
                .iter()
                .find(|e| e.0 == RT_ICON && e.1 == id)
                .unwrap();
            assert_eq!(usize::from(id), n + 1);
            let size = u32::from_le_bytes(listed[8..12].try_into().unwrap());
            assert_eq!(size as usize, image.2.len());
            assert!(image.2.starts_with(b"\x89PNG"));
        }
        let kinds: Vec<_> = entries.iter().map(|e| e.0).collect();
        assert!(kinds.contains(&RT_VERSION) && kinds.contains(&RT_MANIFEST));
    }

    #[test]
    fn never_asks_for_administrator_rights() {
        for windows in [true, false] {
            let manifest = manifest(&Program { windows, ..PROGRAM }, "1.2.3-beta.4");
            assert!(manifest.contains(r#"level="asInvoker""#));
            assert_eq!(manifest.contains("PerMonitorV2"), windows);
            assert!(manifest.contains("{8e0f7a12-"));
            assert!(manifest.contains(r#"name="pcdiag" version="1.2.3.0""#));
        }
    }

    #[test]
    fn version_tree() {
        let info = version_info(&PROGRAM, "1.2.3-beta");
        assert_eq!(
            usize::from(u16::from_le_bytes([info[0], info[1]])),
            info.len()
        );
        let fixed = info
            .windows(4)
            .position(|w| w == 0xFEEF_04BD_u32.to_le_bytes())
            .unwrap();
        assert_eq!(fixed % 4, 0);
        assert_eq!(info[fixed + 8..fixed + 16], [2, 0, 1, 0, 0, 0, 3, 0]);
        for text in ["pcdiag.exe", "1.2.3-beta", "041504B0", "Opis"] {
            let text = utf16(text);
            assert!(info.windows(text.len()).any(|w| w == text));
        }
    }
}
