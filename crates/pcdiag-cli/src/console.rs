//! Report text on stdout and stderr, in the encoding the reader expects.
//!
//! To a console window Rust writes UTF-16 (`WriteConsoleW`) and every
//! character shows. Redirected (`>`, a pipe, `$x = ...`), the bytes go
//! out as they are, and Windows PowerShell 5.1 decodes them with the
//! console code page: 852 on Polish Windows, where UTF-8 turned `·` into
//! `┬Ě` (lab). So redirected text uses the console output code page, as
//! `ipconfig` does; with none (no console) or UTF-8 set (`chcp 65001`,
//! PowerShell 7) it stays UTF-8. The JSON report is not text for people
//! and always stays UTF-8.

use std::borrow::Cow;
use std::io::{IsTerminal, Write};

use windows::Win32::Globalization::{CP_UTF8, WC_NO_BEST_FIT_CHARS, WideCharToMultiByte};
use windows::Win32::System::Console::GetConsoleOutputCP;
use windows::core::PCSTR;

/// Characters of the texts that legacy code pages lack, with what to
/// write instead. Windows' own best fit is worse: in 852 it turns `·` and
/// `…` into 0x07, the bell.
const SUBSTITUTES: &[(char, &str)] = &[
    ('„', "\""),
    ('”', "\""),
    ('“', "\""),
    ('‘', "'"),
    ('’', "'"),
    ('–', "-"),
    ('—', "-"),
    ('·', "|"),
    ('…', "..."),
    ('›', ">"),
    ('‹', "<"),
    ('→', "->"),
    ('\u{a0}', " "),
];

/// Writes `text` to stdout.
pub(crate) fn out(text: &str) {
    let stdout = std::io::stdout();
    let terminal = stdout.is_terminal();
    write(&mut stdout.lock(), terminal, text);
}

/// Writes `text` and a line break to stderr.
pub(crate) fn err_line(text: &str) {
    let stderr = std::io::stderr();
    let terminal = stderr.is_terminal();
    write(&mut stderr.lock(), terminal, &format!("{text}\n"));
}

/// Writes `text` to stderr as it is, for a question.
pub(crate) fn err_part(text: &str) {
    let stderr = std::io::stderr();
    let terminal = stderr.is_terminal();
    write(&mut stderr.lock(), terminal, text);
}

/// Shows `text` over the previous one, only in a console window: in a
/// file every step would stay.
pub(crate) fn err_progress(text: &str) {
    let stderr = std::io::stderr();
    if stderr.is_terminal() {
        write(&mut stderr.lock(), true, &format!("\r{text:<6}\r"));
    }
}

fn write(stream: &mut impl Write, terminal: bool, text: &str) {
    let result = if terminal {
        stream.write_all(text.as_bytes())
    } else {
        // SAFETY: no arguments; 0 when the process has no console.
        let code_page = unsafe { GetConsoleOutputCP() };
        stream.write_all(&encode(text, code_page))
    };
    // A closed pipe (`| Select-Object -First 1`) is not an error to
    // report: the reader has what it wanted.
    let _ = result.and_then(|()| stream.flush());
}

/// `text` in `code_page`; UTF-8 for 0 (no console) and 65001.
pub(crate) fn encode(text: &str, code_page: u32) -> Vec<u8> {
    if code_page == 0 || code_page == CP_UTF8 {
        return text.as_bytes().to_vec();
    }
    let wide: Vec<u16> = substitute(text).encode_utf16().collect();
    if wide.is_empty() {
        return Vec::new();
    }
    // Some code pages (e.g. 50220, 54936) refuse flags: retry without.
    for flags in [WC_NO_BEST_FIT_CHARS, 0] {
        // SAFETY: the first call only measures, the second writes into a
        // buffer of the measured size; no default character pointer is
        // passed, so Windows uses the code page's own ('?').
        let size =
            unsafe { WideCharToMultiByte(code_page, flags, &wide, None, PCSTR::null(), None) };
        let Ok(len) = usize::try_from(size) else {
            continue;
        };
        if len == 0 {
            continue;
        }
        let mut bytes = vec![0u8; len];
        let written = unsafe {
            WideCharToMultiByte(
                code_page,
                flags,
                &wide,
                Some(&mut bytes),
                PCSTR::null(),
                None,
            )
        };
        if let Ok(written) = usize::try_from(written)
            && written > 0
        {
            bytes.truncate(written);
            return bytes;
        }
    }
    // An unknown code page: UTF-8 is still better than nothing.
    text.as_bytes().to_vec()
}

fn substitute(text: &str) -> Cow<'_, str> {
    if !text
        .chars()
        .any(|c| SUBSTITUTES.iter().any(|(s, _)| *s == c))
    {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match SUBSTITUTES.iter().find(|(s, _)| *s == c) {
            Some((_, with)) => out.push_str(with),
            None => out.push(c),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polish_windows_console_code_page() {
        // 852: ż 0xBE, ą 0xA5, × 0x9E; the rest from the table.
        let bytes = encode("tryb Dom · „Każdy” ma 10 s… – ą×2", 852);
        let mut expected = b"tryb Dom | \"Ka".to_vec();
        expected.push(0xBE);
        expected.extend_from_slice(b"dy\" ma 10 s... - ");
        expected.extend_from_slice(&[0xA5, 0x9E]);
        expected.push(b'2');
        assert_eq!(bytes, expected);
    }

    #[test]
    fn missing_characters_become_question_marks_not_control_codes() {
        // 852 has no euro sign and no check mark.
        assert_eq!(encode("€ ✓", 852), b"? ?");
    }

    #[test]
    fn utf8_and_no_console_stay_utf8() {
        let text = "Każdy · „limit”";
        assert_eq!(encode(text, 65001), text.as_bytes());
        assert_eq!(encode(text, 0), text.as_bytes());
    }

    #[test]
    fn every_catalog_character_survives_852() {
        // Whatever the Polish texts use must come out as itself or as its
        // substitute, never as '?'.
        let catalog = include_str!("../../pcdiag-core/locales/pl.txt");
        for c in catalog.chars().filter(|c| !c.is_ascii()) {
            let s = c.to_string();
            let bytes = encode(&s, 852);
            assert!(
                !bytes.contains(&b'?') && bytes.iter().all(|b| *b >= 0x20),
                "{c:?} (U+{:04X}) -> {bytes:x?}",
                c as u32
            );
        }
    }
}
