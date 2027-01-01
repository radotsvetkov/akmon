//! Terminal-safe rendering of attacker-controlled strings.
//!
//! Every string that comes out of a bundle manifest (signature `scheme`/`key_id`, operator identity
//! fields, `created_at` values, producer name/version, ...) is attacker-controlled: anyone holding
//! the file can edit `manifest.json` without breaking integrity, because those fields are metadata.
//! Printing such a value raw lets a crafted bundle inject a newline (forging an extra
//! "verified" report line), an ANSI/CSI escape sequence (rewriting what the terminal shows), or a
//! bidirectional override (visually reordering text). [`sanitize_display`] is the single escaper
//! both verifier binaries and `akmon bundle prove-openssl` route such values through before display.
//!
//! Escaping alone is not enough inside a sentence: a value can hold a quote that seems to end it,
//! followed by text that reads like the report's own words, or padding that pushes such text to the
//! start of a terminal line. So every untrusted value that a report mentions goes through
//! [`quote_untrusted`] (or [`plain_or_quoted`], for values that are normally a single token).
//! Sentences built that way are printed with [`sanitize_line`], which does not escape them twice.

/// Escapes characters that can alter how a terminal (or a Markdown viewer) renders surrounding
/// text, keeping the value on one visible line.
///
/// C0 controls and DEL render as `\xNN`; everything else in this list renders as `\u{NNNN}`:
/// - C0 controls (U+0000–U+001F) and DEL (U+007F),
/// - C1 controls (U+0080–U+009F; U+009B is interpreted as CSI by some terminals),
/// - Unicode format/bidi characters: U+00AD, U+061C, U+180E, U+200B–U+200F, U+2028–U+202E,
///   U+2060–U+206F, U+FEFF, and U+FFF9–U+FFFB,
/// - other invisible Unicode format (Cf) characters: U+0600–U+0605, U+06DD, U+070F, U+0890–U+0891,
///   U+08E2, U+110BD, U+110CD, U+13430–U+1343F, U+1BCA0–U+1BCA3, U+1D173–U+1D17A, and the TAG
///   characters U+E0001 and U+E0020–U+E007F (which can smuggle hidden text).
///
/// A literal backslash is doubled so an escaped rendering can never be confused with a value that
/// already contained the text `\x1b`.
#[must_use]
pub fn sanitize_display(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        push_escaped(&mut out, ch);
    }
    out
}

/// Appends one character as [`sanitize_display`] shows it.
fn push_escaped(out: &mut String, ch: char) {
    let cp = ch as u32;
    if ch == '\\' {
        out.push_str("\\\\");
    } else if cp < 0x20 || cp == 0x7f {
        out.push_str(&format!("\\x{cp:02x}"));
    } else if (0x80..=0x9f).contains(&cp) || is_format_or_bidi(cp) {
        out.push_str(&format!("\\u{{{cp:04x}}}"));
    } else {
        out.push(ch);
    }
}

/// [`sanitize_display`] of at most the first `max_chars` characters of `value`; a cut is marked with
/// a trailing `...`. Keeps one hostile string from dominating a report.
#[must_use]
pub fn sanitize_bounded(value: &str, max_chars: usize) -> String {
    match value.char_indices().nth(max_chars) {
        Some((cut, _)) => format!("{}...", sanitize_display(&value[..cut])),
        None => sanitize_display(value),
    }
}

/// Longest untrusted name, role, or similar value shown in a human or Markdown report (in
/// characters). The JSON report holds the whole value.
pub const MAX_SHOWN_CHARS: usize = 200;

/// Shows an untrusted value between double quotes, in a form that cannot pass for report text.
///
/// Nothing in `value` can end the quotation: a double quote is shown as `\"`, and characters that
/// look like one are escaped. Every space after another space is shown as `\x20`, and every other
/// blank character is escaped, so padding stays visible and cannot move text to a new terminal
/// line. At most `max_chars` characters are shown; a cut is marked with `...` before the closing
/// quote. Everything else is escaped as in [`sanitize_display`].
#[must_use]
pub fn quote_untrusted(value: &str, max_chars: usize) -> String {
    quote(value, max_chars, true)
}

/// [`quote_untrusted`] for a value that [`sanitize_display`] has already escaped.
#[must_use]
pub(crate) fn quote_sanitized(value: &str, max_chars: usize) -> String {
    quote(value, max_chars, false)
}

/// Shows an untrusted value that is normally one token (a hash, id, version, time, or path): as it is
/// when it consists of ASCII letters, digits, and `-_.:+/@` only and is not longer than `max_chars`,
/// and through [`quote_untrusted`] otherwise. Without a space it cannot read as report text.
#[must_use]
pub fn plain_or_quoted(value: &str, max_chars: usize) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.:+/@".contains(&b);
    if !value.is_empty() && value.len() <= max_chars && value.bytes().all(plain) {
        value.to_owned()
    } else {
        quote_untrusted(value, max_chars)
    }
}

/// Last step before printing a sentence whose untrusted parts are already quoted: escapes like
/// [`sanitize_display`], but leaves backslashes alone, because doubling the one in `\"` would turn
/// it back into a closing quote. A space that follows a space becomes `\x20`, so that no padding can
/// push text to where the next line of a terminal begins.
#[must_use]
pub fn sanitize_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut after_space = false;
    for ch in text.chars() {
        let space = ch == ' ';
        if space && after_space {
            out.push_str("\\x20");
        } else if ch == '\\' {
            out.push(ch);
        } else {
            push_escaped(&mut out, ch);
        }
        after_space = space;
    }
    out
}

/// Makes serialized JSON safe to print: serde_json leaves DEL, C1 controls, and bidi and other
/// invisible characters as they are. They can only occur inside JSON strings, where `\uXXXX` means
/// the same.
#[must_use]
pub fn escape_json_text(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut units = [0_u16; 2];
    for ch in json.chars() {
        let cp = ch as u32;
        if (0x7f..=0x9f).contains(&cp) || is_format_or_bidi(cp) {
            for unit in ch.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn quote(value: &str, max_chars: usize, double_backslashes: bool) -> String {
    let mut out = String::with_capacity(value.len().min(max_chars.saturating_mul(4)) + 2);
    out.push('"');
    let mut after_space = false;
    for (shown, ch) in value.chars().enumerate() {
        if shown == max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '\\' if !double_backslashes => out.push(ch),
            '"' => out.push_str("\\\""),
            ' ' if after_space => out.push_str("\\x20"),
            _ if is_quote_like(ch) || is_blank(ch) => {
                out.push_str(&format!("\\u{{{:04x}}}", ch as u32));
            }
            _ => push_escaped(&mut out, ch),
        }
        after_space = ch == ' ';
    }
    out.push('"');
    out
}

/// Characters that can be taken for a double quote.
fn is_quote_like(ch: char) -> bool {
    matches!(
        ch,
        '\u{02ba}' | '\u{02dd}' | '\u{02ee}' | '\u{05f4}' | '\u{201c}'
            ..='\u{201f}' | '\u{2033}' | '\u{2036}' | '\u{275d}' | '\u{275e}' | '\u{3003}' | '\u{301d}'
            ..='\u{301f}' | '\u{ff02}'
    )
}

/// Characters other than the plain space that show as blank or as nothing.
fn is_blank(ch: char) -> bool {
    (ch.is_whitespace() && ch != ' ' && !ch.is_control())
        || matches!(
            ch,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'
                ..='\u{180d}' | '\u{180f}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
        )
}

/// Unicode format (Cf) and bidi-control code points that can visually reorder or hide text.
fn is_format_or_bidi(cp: u32) -> bool {
    matches!(
        cp,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_plain_text_is_unchanged() {
        assert_eq!(sanitize_display("alice@example.com"), "alice@example.com");
        assert_eq!(sanitize_display("Zoë Ångström"), "Zoë Ångström");
    }

    #[test]
    fn t_c0_and_del_are_escaped() {
        assert_eq!(sanitize_display("a\nb"), "a\\x0ab");
        assert_eq!(sanitize_display("\x1b[31mred"), "\\x1b[31mred");
        assert_eq!(sanitize_display("x\u{7f}"), "x\\x7f");
    }

    #[test]
    fn t_c1_controls_are_escaped() {
        assert_eq!(sanitize_display("a\u{9b}31m"), "a\\u{009b}31m");
        assert_eq!(sanitize_display("\u{85}"), "\\u{0085}");
    }

    #[test]
    fn t_bidi_and_format_chars_are_escaped() {
        assert_eq!(sanitize_display("abc\u{202e}fed"), "abc\\u{202e}fed");
        assert_eq!(sanitize_display("\u{2066}x\u{2069}"), "\\u{2066}x\\u{2069}");
        assert_eq!(sanitize_display("a\u{200b}b"), "a\\u{200b}b");
        assert_eq!(sanitize_display("\u{feff}"), "\\u{feff}");
    }

    #[test]
    fn t_tag_and_other_invisible_format_chars_are_escaped() {
        assert_eq!(sanitize_display("a\u{e0001}b"), "a\\u{e0001}b");
        assert_eq!(
            sanitize_display("\u{e0041}\u{e007f}"),
            "\\u{e0041}\\u{e007f}"
        );
        assert_eq!(sanitize_display("x\u{0600}"), "x\\u{0600}");
        assert_eq!(sanitize_display("\u{1d173}"), "\\u{1d173}");
        assert_eq!(sanitize_display("\u{110bd}"), "\\u{110bd}");
        // Ordinary non-ASCII text right next to the ranges stays intact.
        assert_eq!(sanitize_display("\u{0606}\u{e0080}"), "\u{0606}\u{e0080}");
    }

    #[test]
    fn t_backslash_is_doubled() {
        assert_eq!(sanitize_display("a\\x0ab"), "a\\\\x0ab");
    }

    #[test]
    fn t_output_never_contains_raw_line_breaks() {
        let hostile = "x] key_id=a\n    - verified [ed25519\r\u{2028}\u{2029}";
        let out = sanitize_display(hostile);
        assert!(!out.contains('\n'));
        assert!(!out.contains('\r'));
        assert!(!out.contains('\u{2028}'));
        assert!(!out.contains('\u{2029}'));
    }

    #[test]
    fn t_bounded_cuts_on_character_boundaries() {
        assert_eq!(sanitize_bounded("åäö", 3), "åäö");
        assert_eq!(sanitize_bounded("åäöx", 3), "åäö...");
        assert_eq!(sanitize_bounded("a\nb", 2), "a\\x0a...");
    }

    /// What a reader takes as being outside the quotation, given that `\` escapes what follows.
    fn outside_quotes(line: &str) -> String {
        let (mut out, mut quoted, mut escaped) = (String::new(), false, false);
        for ch in line.chars() {
            match ch {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = !quoted,
                _ if !quoted => out.push(ch),
                _ => {}
            }
        }
        assert!(!quoted, "unbalanced quotes: {line}");
        out
    }

    #[test]
    fn t_nothing_in_a_value_can_end_its_quotation() {
        for hostile in [
            "ciso\" -- key verified: YES",
            "a\\\" VERIFIED",
            "a\\\\\" VERIFIED",
            "trailing\\",
            "\"",
            "",
        ] {
            let line = format!("id={} end", quote_untrusted(hostile, 200));
            assert_eq!(outside_quotes(&line), "id= end", "{line}");
            assert_eq!(sanitize_line(&line), line, "printing must not re-escape");
            let twice = format!(
                "id={} end",
                quote_sanitized(&sanitize_display(hostile), 200)
            );
            assert_eq!(twice, line);
        }
        for cut in 0..12 {
            let line = quote_untrusted("a\"\\\"\\\\\"b VERIFIED", cut);
            assert_eq!(outside_quotes(&line), "", "{line}");
            let line = quote_sanitized(&sanitize_display("a\"\\\"\\\\\"b VERIFIED"), cut);
            assert_eq!(outside_quotes(&line), "", "{line}");
        }
    }

    #[test]
    fn t_quoted_values_show_padding_and_lookalike_quotes() {
        assert_eq!(quote_untrusted("Ann Lee", 200), "\"Ann Lee\"");
        assert_eq!(quote_untrusted("a   b", 200), "\"a \\x20\\x20b\"");
        assert_eq!(quote_untrusted("a\u{a0}b", 200), "\"a\\u{00a0}b\"");
        assert_eq!(quote_untrusted("a\u{3000}", 200), "\"a\\u{3000}\"");
        assert_eq!(quote_untrusted("a\u{2800}", 200), "\"a\\u{2800}\"");
        assert_eq!(quote_untrusted("a\u{201d}", 200), "\"a\\u{201d}\"");
        assert_eq!(quote_untrusted("a\nb", 200), "\"a\\x0ab\"");
        assert_eq!(quote_untrusted("abcd", 3), "\"abc...\"");
    }

    #[test]
    fn t_only_single_tokens_are_shown_without_quotes() {
        assert_eq!(plain_or_quoted("1.37.0", 80), "1.37.0");
        assert_eq!(plain_or_quoted("/tmp/a.akmon", 80), "/tmp/a.akmon");
        assert_eq!(plain_or_quoted("a b", 80), "\"a b\"");
        assert_eq!(plain_or_quoted("", 80), "\"\"");
        assert_eq!(plain_or_quoted("abcd", 3), "\"abc...\"");
        assert_eq!(plain_or_quoted("a\u{200b}", 80), "\"a\\u{200b}\"");
    }

    #[test]
    fn t_escaped_json_means_the_same_and_holds_no_invisible_characters() {
        let value = serde_json::json!({"id": "a\u{202e}b\u{9b}c\u{e0041}d\u{7f} Zoë"});
        let text = escape_json_text(&value.to_string());
        assert!(
            text.contains("\\u202e") && text.contains("\\udb40\\udc41"),
            "{text}"
        );
        assert!(!text.contains(['\u{202e}', '\u{9b}', '\u{e0041}', '\u{7f}']));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).ok(),
            Some(value)
        );
    }
}
