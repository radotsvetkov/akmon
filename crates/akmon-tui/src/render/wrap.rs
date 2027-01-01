//! Word-wrapping using display width (CJK-aware via `unicode-width`).

use std::borrow::Cow;
use std::fmt::Write;

use ratatui::style::Style;
use ratatui::text::{Span, StyledGrapheme};
use unicode_width::UnicodeWidthChar;

/// Wraps `text` into lines that fit `width` display columns.
///
/// Splits on whitespace; a single word longer than `width` is truncated with an ellipsis
/// (one display column reserved when `width > 1`).
#[must_use]
pub fn wrap_text(text: &str, width: u16) -> Vec<String> {
    let w = width.max(1) as usize;
    if w == 0 {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    let mut line = String::new();
    let mut line_width = 0usize;

    let flush = |line: &mut String, line_width: &mut usize, out: &mut Vec<String>| {
        if !line.is_empty() {
            out.push(std::mem::take(line));
            *line_width = 0;
        }
    };

    for word in text.split_whitespace() {
        let word_w = display_width_str(word);
        let gap = if line.is_empty() { 0 } else { 1 };
        if line_width + gap + word_w <= w {
            if gap == 1 {
                line.push(' ');
                line_width += 1;
            }
            line.push_str(word);
            line_width += word_w;
            continue;
        }
        if !line.is_empty() {
            flush(&mut line, &mut line_width, &mut out);
        }
        if word_w <= w {
            line.push_str(word);
            line_width = word_w;
        } else {
            line.push_str(&truncate_to_width(word, w));
            flush(&mut line, &mut line_width, &mut out);
        }
    }
    flush(&mut line, &mut line_width, &mut out);
    if out.is_empty() && !text.is_empty() {
        out.push(String::new());
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// Splits one line into rows of at most `width` columns without leaving anything out.
///
/// Spaces are kept and words may be split: this is for text that must be shown exactly.
///
/// `ratatui` lays out whole grapheme clusters and cuts a row that is too wide, so clusters are
/// what is measured here. Each counts for at least the sum of its characters, because a terminal
/// that does not join an emoji sequence draws them one by one.
#[must_use]
pub(crate) fn hard_wrap(line: &str, width: usize) -> Vec<String> {
    let mut rows = vec![String::new()];
    let mut row_width = 0usize;
    let mut push = |piece: &str, piece_width: usize| {
        if row_width > 0 && row_width + piece_width > width {
            rows.push(String::new());
            row_width = 0;
        }
        if let Some(row) = rows.last_mut() {
            row.push_str(piece);
        }
        row_width += piece_width;
    };
    for cluster in clusters(&Span::raw(line)) {
        let sum: usize = cluster.chars().map(char_columns).sum();
        let cluster_width = sum.max(columns(cluster));
        if cluster_width <= width {
            push(cluster, cluster_width);
        } else {
            // Some scripts join any number of characters. `ratatui` leaves such a cluster out.
            for ch in cluster.chars() {
                push(ch.encode_utf8(&mut [0; 4]), char_columns(ch));
            }
        }
    }
    rows
}

/// Rows of at most `width` columns that show all of `line`, for approval prompts.
///
/// `line` must already be escaped with one of the functions in [`akmon_core::terminal`].
#[must_use]
pub fn prompt_rows(line: &str, width: usize) -> Vec<String> {
    hard_wrap(&show_zero_width(&expand_tabs(line)), width)
}

/// Columns of the terminal, or 80 when they are not known.
#[must_use]
pub fn terminal_columns() -> usize {
    match crossterm::terminal::size() {
        Ok((columns, _)) if columns > 0 => usize::from(columns),
        _ => 80,
    }
}

/// Escapes the clusters that take no column, which `ratatui` would leave out.
#[must_use]
pub(crate) fn show_zero_width(text: &str) -> Cow<'_, str> {
    let span = Span::raw(text);
    if clusters(&span).all(|cluster| columns(cluster) > 0) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for cluster in clusters(&span) {
        if columns(cluster) > 0 {
            out.push_str(cluster);
            continue;
        }
        for ch in cluster.chars() {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(ch));
        }
    }
    Cow::Owned(out)
}

/// The grapheme clusters of `span`, as `ratatui` puts them into cells.
fn clusters<'a>(span: &'a Span<'a>) -> impl Iterator<Item = &'a str> {
    span.styled_graphemes(Style::default())
        .map(|StyledGrapheme { symbol, .. }| symbol)
}

/// Columns that `ratatui` gives to `text`. It uses another version of `unicode-width` than this
/// crate, with other results for some sequences.
#[must_use]
pub(crate) fn columns(text: &str) -> usize {
    Span::raw(text).width()
}

/// Most columns that `ch` adds to a row: a variation selector can widen the character before it.
fn char_columns(ch: char) -> usize {
    match ch {
        '\u{fe0f}' => 1,
        _ => columns(ch.encode_utf8(&mut [0; 4])),
    }
}

/// Replaces tabs, which a terminal cell cannot hold.
#[must_use]
pub(crate) fn expand_tabs(text: &str) -> String {
    text.replace('\t', "    ")
}

#[must_use]
fn display_width_str(s: &str) -> usize {
    s.chars().map(|c| c.width().unwrap_or(0)).sum()
}

#[must_use]
fn truncate_to_width(s: &str, max_w: usize) -> String {
    if max_w <= 1 {
        return "…".to_string();
    }
    let mut acc = 0usize;
    let mut out = String::new();
    for ch in s.chars() {
        let cw = ch.width().unwrap_or(0);
        if acc + cw > max_w.saturating_sub(1) {
            out.push('…');
            break;
        }
        out.push(ch);
        acc += cw;
    }
    if out.is_empty() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_words() {
        let lines = wrap_text("hello world foo", 10);
        assert!(lines.iter().any(|l| l.contains("hello")));
    }

    #[test]
    fn hard_wrap_loses_nothing() {
        let line = "rm  -rf 漢字漢字   src/abcdefghijkl ";
        let rows = hard_wrap(line, 7);
        assert_eq!(rows.concat(), line);
        assert!(rows.iter().all(|r| display_width_str(r) <= 7), "{rows:?}");
        assert_eq!(hard_wrap("", 7), [""]);
    }

    /// Sequences whose width differs from the sum of their characters, or that form one cluster of
    /// any length.
    #[test]
    fn no_row_is_wider_than_ratatui_allows() {
        for unit in [
            "\u{2764}\u{fe0f}",
            "#\u{fe0f}\u{20e3}",
            "\u{1f1e9}\u{1f1ea}",
            "\u{1f469}\u{200d}\u{1f4bb}",
            "\u{1f44d}\u{1f3fd}",
            "\u{2764}\u{fe0f}\u{200d}",
            "\u{1100}",
            "\u{0915}\u{094d}",
            "e\u{301}",
            "\u{6f22}",
        ] {
            for prefix in ["", "x"] {
                let line = format!("{prefix}{}END", unit.repeat(60));
                for width in [7, 20, 54] {
                    let rows = hard_wrap(&line, width);
                    assert_eq!(rows.concat(), line);
                    for row in &rows {
                        let drawn: usize = clusters(&Span::raw(row.as_str())).map(columns).sum();
                        assert!(drawn <= width, "{unit:?} at {width}: {row:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn clusters_without_a_column_are_escaped() {
        assert!(matches!(show_zero_width("e\u{301} x"), Cow::Borrowed(_)));
        assert_eq!(show_zero_width("a\u{1161}b"), "a\\u{1161}b");
    }

    #[test]
    fn long_word_truncated() {
        let lines = wrap_text("abcdefghijklmnop", 6);
        assert!(lines[0].contains('…'));
    }
}
