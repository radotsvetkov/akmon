//! Terminal-safe display of text that Akmon did not write.
//!
//! Model output, tool arguments and file contents can hold escape sequences that erase or repaint
//! what a terminal shows, and bidirectional overrides that reorder it. Everything that reaches a
//! terminal goes through [`escape_inline`] or [`escape_text`] first. Only the display is changed:
//! journals, transcripts and reports keep the original text.

use std::borrow::Cow;
use std::fmt::Write;

/// Escapes `value` so that it stays on one line and every character in it can be seen.
///
/// C0 controls (line breaks and tabs included) and DEL become `\xNN`. C1 controls, bidirectional
/// controls and other invisible characters become `\u{NNNN}`. Backslashes are kept as they are.
#[must_use]
pub fn escape_inline(value: &str) -> Cow<'_, str> {
    escape(value, |ch| ch.is_control() || is_invisible(ch))
}

/// Escapes prose and multi-line output, keeping line breaks and tabs.
///
/// Like [`escape_inline`], but `\r\n` becomes a plain line break, and the invisible characters
/// that ordinary text needs (joiners in emoji and in several scripts, soft hyphens, Arabic number
/// signs) are kept. They cannot move or hide other text.
#[must_use]
pub fn escape_text(value: &str) -> Cow<'_, str> {
    let value = if value.contains("\r\n") {
        Cow::Owned(value.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(value)
    };
    let needs_escape = |ch: char| match ch {
        '\n' | '\t' => false,
        _ => ch.is_control() || (is_invisible(ch) && !is_needed_by_prose(ch)),
    };
    match value {
        Cow::Borrowed(s) => escape(s, needs_escape),
        Cow::Owned(s) => Cow::Owned(escape(&s, needs_escape).into_owned()),
    }
}

/// Whether `ch` must not reach a terminal cell: a control character (line breaks and tabs included)
/// or an invisible character that [`escape_text`] escapes.
#[must_use]
pub fn is_unsafe_in_terminal(ch: char) -> bool {
    ch.is_control() || (is_invisible(ch) && !is_needed_by_prose(ch))
}

fn escape(value: &str, needs_escape: impl Fn(char) -> bool) -> Cow<'_, str> {
    if !value.chars().any(&needs_escape) {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len() + 16);
    for ch in value.chars() {
        let code = u32::from(ch);
        // Writing to a `String` cannot fail.
        let _ = if !needs_escape(ch) {
            out.write_char(ch)
        } else if code < 0x80 {
            write!(out, "\\x{code:02x}")
        } else {
            write!(out, "\\u{{{code:04x}}}")
        };
    }
    Cow::Owned(out)
}

/// Format (Cf), bidi and filler characters that draw nothing or reorder their surroundings.
fn is_invisible(ch: char) -> bool {
    matches!(
        u32::from(ch),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F..=0x1160
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

fn is_needed_by_prose(ch: char) -> bool {
    matches!(
        u32::from(ch),
        0x00AD
            | 0x0600..=0x0605
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F..=0x1160
            | 0x200C..=0x200D
            | 0x3164
            | 0xFFA0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_text_is_borrowed_unchanged() {
        for s in ["git status", "grep '\\.rs' Zoë 漢字", ""] {
            assert!(matches!(escape_inline(s), Cow::Borrowed(out) if out == s));
            assert!(matches!(escape_text(s), Cow::Borrowed(out) if out == s));
        }
    }

    #[test]
    fn inline_shows_every_control_and_bidi_character() {
        assert_eq!(
            escape_inline("rm\x1b[2K\r\n\tx\u{7f}\u{9b}\u{202e}\u{200d}\u{e0041}"),
            "rm\\x1b[2K\\x0d\\x0a\\x09x\\x7f\\u{009b}\\u{202e}\\u{200d}\\u{e0041}"
        );
    }

    #[test]
    fn text_keeps_line_breaks_tabs_and_joiners() {
        assert_eq!(
            escape_text("a\r\n\tb\u{200d}\r\x1b]0;t\x07\u{2066}"),
            "a\n\tb\u{200d}\\x0d\\x1b]0;t\\x07\\u{2066}"
        );
    }
}
