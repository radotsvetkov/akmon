//! Flatten [`TuiMessage`] rows into wrapped [`ratatui::text::Line`]s for the viewport.

use akmon_core::{ConfirmationRequest, escape_inline, escape_text};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use serde_json::Value as JsonValue;

use super::code::{code_block_bg, highlight_line};
use super::wrap::{columns, expand_tabs, hard_wrap, wrap_text};
use crate::message::TuiMessage;

const AMBER: ratatui::style::Color = ratatui::style::Color::Rgb(245, 158, 11);
const BORDER: ratatui::style::Color = ratatui::style::Color::Rgb(42, 42, 46);
const FG: ratatui::style::Color = ratatui::style::Color::Rgb(226, 224, 216);
const DIM: ratatui::style::Color = ratatui::style::Color::Rgb(100, 108, 118);
const GREEN: ratatui::style::Color = ratatui::style::Color::Rgb(78, 201, 176);
const RED: ratatui::style::Color = ratatui::style::Color::Rgb(239, 68, 68);
const DIFF_HEADER: ratatui::style::Color = ratatui::style::Color::Rgb(100, 100, 120);
const ERR: ratatui::style::Color = ratatui::style::Color::Rgb(248, 113, 113);

/// Transcript text as the viewport shows it. The transcript itself keeps the original.
fn safe(text: &str) -> String {
    expand_tabs(&escape_text(text))
}

/// Like [`safe`], for a message that gets a single row: line breaks become spaces.
fn safe_row(text: &str) -> String {
    safe(text).replace('\n', " ")
}

/// Total lines one message occupies at `width` (must match [`flatten_transcript`] for the same blink phase).
#[must_use]
pub fn message_line_count(
    msg: &TuiMessage,
    width: u16,
    stream_cursor_visible: bool,
    light_body_text: bool,
) -> usize {
    flatten_message(msg, width, stream_cursor_visible, light_body_text).len()
}

/// Back-compat: synonym for [`flatten_message`] with streaming cursor support.
#[must_use]
pub fn message_to_lines(
    msg: &TuiMessage,
    width: u16,
    stream_cursor_visible: bool,
    light_body_text: bool,
) -> Vec<Line<'static>> {
    flatten_message(msg, width, stream_cursor_visible, light_body_text)
}

#[must_use]
pub fn flatten_transcript(
    messages: &[TuiMessage],
    width: u16,
    stream_cursor_visible: bool,
    light_body_text: bool,
) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    for m in messages {
        out.extend(flatten_message(
            m,
            width,
            stream_cursor_visible,
            light_body_text,
        ));
    }
    out
}

#[must_use]
fn flatten_message(
    msg: &TuiMessage,
    width: u16,
    stream_cursor_visible: bool,
    light_body_text: bool,
) -> Vec<Line<'static>> {
    let w = width.saturating_sub(4).max(8);
    let body_paint = if light_body_text {
        ratatui::style::Color::Reset
    } else {
        FG
    };
    match msg {
        TuiMessage::User { content } => user_block(content, w, body_paint),
        TuiMessage::Assistant { content, complete } => {
            assistant_with_code(content, w, *complete, stream_cursor_visible, body_paint)
        }
        TuiMessage::SystemInfo { content } => system_line(content, w),
        TuiMessage::Error { content } => vec![Line::from(Span::styled(
            format!("⚠ {}", safe_row(content)),
            Style::default().fg(ERR),
        ))],
        TuiMessage::ToolCall {
            name,
            args,
            result,
            success,
            expanded,
            ..
        } => tool_card(
            name,
            args,
            result.as_deref(),
            *success,
            *expanded,
            w,
            body_paint,
        ),
        TuiMessage::Confirmation {
            request,
            answered,
            answer,
            ..
        } => {
            // Pending prompts use the centered modal only; avoid duplicate lines above the input.
            if !*answered {
                Vec::new()
            } else {
                confirmation_short(request, *answered, *answer, w, body_paint)
            }
        }
    }
}

fn user_block(content: &str, w: u16, body_paint: ratatui::style::Color) -> Vec<Line<'static>> {
    let mut v = vec![Line::from(vec![
        Span::styled("┌─ ", Style::default().fg(BORDER)),
        Span::styled(
            "You ",
            Style::default().fg(DIM).add_modifier(Modifier::ITALIC),
        ),
        Span::styled(
            "─".repeat(w.saturating_sub(8) as usize),
            Style::default().fg(BORDER),
        ),
    ])];
    for line in wrap_text(&safe(content), w) {
        v.push(Line::from(vec![
            Span::styled("│ ", Style::default().fg(BORDER)),
            Span::styled(line, Style::default().fg(body_paint)),
        ]));
    }
    v.push(Line::from(Span::styled(
        format!("└{}", "─".repeat(w.saturating_sub(1) as usize)),
        Style::default().fg(BORDER),
    )));
    v
}

fn assistant_with_code(
    content: &str,
    w: u16,
    complete: bool,
    stream_blink: bool,
    body_paint: ratatui::style::Color,
) -> Vec<Line<'static>> {
    let mut out: Vec<Line<'static>> = Vec::new();
    for seg in split_fences(&safe(content)) {
        match seg {
            Segment::Plain(text) => {
                if text.trim().is_empty() {
                    continue;
                }
                for line in wrap_text(&text, w) {
                    let label = if out.is_empty() {
                        vec![
                            Span::styled(
                                "Akmon ",
                                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(line, Style::default().fg(body_paint)),
                        ]
                    } else {
                        vec![
                            Span::styled("     ", Style::default()),
                            Span::styled(line, Style::default().fg(body_paint)),
                        ]
                    };
                    out.push(Line::from(label));
                }
            }
            Segment::Code { lang, body } => {
                out.push(Line::from(vec![
                    Span::styled("┌─ ", Style::default().fg(BORDER)),
                    Span::styled(
                        format!("{lang} "),
                        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        "─".repeat((w as usize).saturating_sub(4 + lang.len().min(w as usize))),
                        Style::default().fg(BORDER),
                    ),
                ]));
                for raw in body.lines() {
                    let hl = highlight_line(raw, &lang);
                    let mut spans = vec![
                        Span::styled("│ ", Style::default().fg(BORDER)),
                        Span::styled("", Style::default().bg(code_block_bg())),
                    ];
                    for mut s in hl {
                        s.style = s.style.bg(code_block_bg());
                        spans.push(s);
                    }
                    out.push(Line::from(spans));
                }
                out.push(Line::from(Span::styled(
                    format!("└{}", "─".repeat(w.saturating_sub(1) as usize)),
                    Style::default().fg(BORDER),
                )));
            }
        }
    }
    if out.is_empty() {
        out.push(Line::from(Span::styled(
            "Akmon ",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )));
    }
    if !complete {
        let cur = if stream_blink { "▍" } else { " " };
        out.push(Line::from(vec![
            Span::styled("     ", Style::default()),
            Span::styled(cur, Style::default().fg(AMBER)),
        ]));
    }
    out
}

enum Segment {
    Plain(String),
    Code { lang: String, body: String },
}

fn split_fences(content: &str) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut rest = content;
    loop {
        if let Some(i) = rest.find("```") {
            if i > 0 {
                out.push(Segment::Plain(rest[..i].to_string()));
            }
            let after = &rest[i + 3..];
            let (lang, body_start) = match after.find('\n') {
                Some(nl) => (after[..nl].trim().to_string(), nl + 1),
                None => (String::new(), 0),
            };
            let inner = after.get(body_start..).unwrap_or("");
            if let Some(j) = inner.find("```") {
                out.push(Segment::Code {
                    lang,
                    body: inner[..j].to_string(),
                });
                rest = inner.get(j + 3..).unwrap_or_default();
            } else {
                out.push(Segment::Code {
                    lang,
                    body: inner.to_string(),
                });
                break;
            }
        } else {
            if !rest.is_empty() {
                out.push(Segment::Plain(rest.to_string()));
            }
            break;
        }
    }
    if out.is_empty() {
        out.push(Segment::Plain(content.to_string()));
    }
    out
}

/// A notice on as many rows as it needs: a cut-off one could hide what a policy does.
fn system_line(content: &str, w: u16) -> Vec<Line<'static>> {
    let style = Style::default().fg(DIM).add_modifier(Modifier::ITALIC);
    let rows: Vec<String> = safe(content)
        .split('\n')
        .flat_map(|line| {
            let width = w.saturating_sub(3);
            // `wrap_text` cuts long words, which may be the path that matters.
            if line
                .split_whitespace()
                .any(|word| columns(word) > width as usize)
            {
                hard_wrap(line, width as usize)
            } else {
                wrap_text(line, width)
            }
        })
        .collect();
    let single = rows.len() == 1;
    rows.into_iter()
        .enumerate()
        .map(|(i, row)| {
            let mut text = format!("{} {row} ", if i == 0 { "─" } else { " " });
            if single {
                let pad = (w as usize).saturating_sub(text.chars().count());
                text.push_str(&"─".repeat(pad));
            }
            Line::from(Span::styled(text, style))
        })
        .collect()
}

fn tool_card(
    name: &str,
    args: &serde_json::Value,
    result: Option<&str>,
    success: Option<bool>,
    expanded: bool,
    w: u16,
    body_paint: ratatui::style::Color,
) -> Vec<Line<'static>> {
    let name = &*escape_inline(name);
    let summary = args_summary(name, args);
    let inline_diff = result.and_then(extract_file_edit_diff);
    let status = match (success, result.as_ref()) {
        (Some(true), _) => ("✓", GREEN),
        (Some(false), _) => ("✗", RED),
        (None, _) if result.is_none() => ("⠿", AMBER),
        _ => ("○", DIM),
    };
    let mut v = vec![Line::from(vec![
        Span::styled("→ ", Style::default().fg(AMBER)),
        Span::styled(format!("{name}  "), Style::default().fg(body_paint)),
        Span::styled(
            status.0,
            Style::default().fg(status.1).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("  {summary}  "), Style::default().fg(DIM)),
        Span::styled("[Tab full]", Style::default().fg(DIM)),
    ])];
    if !expanded && let Some(diff) = inline_diff.as_deref() {
        append_inline_diff_preview(&mut v, &safe(diff), w);
    }
    if expanded {
        v.push(Line::from(vec![
            Span::styled("┌─ ", Style::default().fg(BORDER)),
            Span::styled(name.to_string(), Style::default().fg(AMBER)),
            Span::styled(
                format!(
                    " {}─",
                    "─".repeat((w as usize).saturating_sub(name.len() + 6))
                ),
                Style::default().fg(BORDER),
            ),
        ]));
        let st = match success {
            Some(true) => ("✓ success", GREEN),
            Some(false) => ("✗ failed", RED),
            None => ("… running", AMBER),
        };
        v.push(Line::from(vec![
            Span::styled("│ Status:   ", Style::default().fg(DIM)),
            Span::styled(st.0, Style::default().fg(st.1)),
        ]));
        v.push(Line::from(vec![
            Span::styled("│ Input:    ", Style::default().fg(DIM)),
            Span::styled(
                escape_inline(&serde_json::to_string(args).unwrap_or_default()).into_owned(),
                Style::default().fg(body_paint),
            ),
        ]));
        if let Some(r) = result {
            if let Some(diff) = extract_file_edit_diff(r) {
                append_colored_unified_diff_lines(&mut v, &safe(&diff), w, body_paint);
            } else {
                append_wrapped_output_lines(&mut v, r, w, body_paint);
            }
        }
        v.push(Line::from(Span::styled(
            format!("└{}", "─".repeat(w.saturating_sub(1) as usize)),
            Style::default().fg(BORDER),
        )));
    }
    v
}

fn append_wrapped_output_lines(
    v: &mut Vec<Line<'static>>,
    text: &str,
    w: u16,
    body_paint: ratatui::style::Color,
) {
    for line in wrap_text(&safe(text), w.saturating_sub(4)) {
        v.push(Line::from(vec![
            Span::styled("│ Output:   ", Style::default().fg(DIM)),
            Span::styled(line, Style::default().fg(body_paint)),
        ]));
    }
}

fn append_colored_unified_diff_lines(
    v: &mut Vec<Line<'static>>,
    diff: &str,
    w: u16,
    body_paint: ratatui::style::Color,
) {
    let col_w = w.saturating_sub(4);
    for raw in diff.lines() {
        let style = if raw.starts_with('+') && !raw.starts_with("+++") {
            Style::default().fg(GREEN)
        } else if raw.starts_with('-') && !raw.starts_with("---") {
            Style::default().fg(RED)
        } else if raw.starts_with('@') {
            Style::default().fg(DIFF_HEADER)
        } else {
            Style::default().fg(body_paint)
        };
        for line in wrap_text(raw, col_w) {
            v.push(Line::from(vec![
                Span::styled("│ Output:   ", Style::default().fg(DIM)),
                Span::styled(line, style),
            ]));
        }
    }
}

fn append_inline_diff_preview(v: &mut Vec<Line<'static>>, diff: &str, w: u16) {
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut shown = 0usize;
    let max_lines = 12usize;
    let col_w = w.saturating_sub(6).max(12);

    v.push(Line::from(vec![
        Span::styled("│ ", Style::default().fg(BORDER)),
        Span::styled(
            "Changed code preview",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ),
    ]));

    for raw in diff.lines() {
        if raw.starts_with("+++") || raw.starts_with("---") {
            continue;
        }
        if raw.starts_with('+') && !raw.starts_with("+++") {
            added = added.saturating_add(1);
        } else if raw.starts_with('-') && !raw.starts_with("---") {
            removed = removed.saturating_add(1);
        }
        if shown >= max_lines {
            continue;
        }
        if raw.starts_with("@@")
            || raw.starts_with('+')
            || raw.starts_with('-')
            || raw.starts_with(' ')
        {
            let style = if raw.starts_with('+') {
                Style::default().fg(GREEN)
            } else if raw.starts_with('-') {
                Style::default().fg(RED)
            } else if raw.starts_with("@@") {
                Style::default().fg(DIFF_HEADER)
            } else {
                Style::default().fg(FG)
            };
            for line in wrap_text(raw, col_w) {
                v.push(Line::from(vec![
                    Span::styled("│ ", Style::default().fg(BORDER)),
                    Span::styled(line, style),
                ]));
            }
            shown = shown.saturating_add(1);
        }
    }

    let mut trailer = format!("+{added}  -{removed}");
    if shown >= max_lines {
        trailer.push_str("  (Tab for full diff)");
    }
    v.push(Line::from(vec![
        Span::styled("│ ", Style::default().fg(BORDER)),
        Span::styled(trailer, Style::default().fg(DIM)),
    ]));
}

fn extract_file_edit_diff(result: &str) -> Option<String> {
    let val = serde_json::from_str::<JsonValue>(result).ok()?;
    if val.get("type").and_then(|x| x.as_str()) == Some("file_edit_diff") {
        return val
            .get("diff")
            .and_then(|x| x.as_str())
            .map(std::string::ToString::to_string);
    }
    if let Some(diff) = val
        .get("changes")
        .and_then(|v| v.as_array())
        .and_then(|changes| changes.first())
        .and_then(|f| f.get("diff"))
        .and_then(|d| d.as_str())
    {
        return Some(diff.to_string());
    }
    if let Some(diff) = val
        .get("files")
        .and_then(|v| v.as_array())
        .and_then(|files| files.first())
        .and_then(|f| f.get("diff"))
        .and_then(|d| d.as_str())
    {
        return Some(diff.to_string());
    }
    None
}

fn args_summary(name: &str, args: &serde_json::Value) -> String {
    let argument = |key: &str| {
        let value = args.get(key).and_then(|v| v.as_str()).unwrap_or("");
        escape_inline(value).into_owned()
    };
    match name {
        "read_file" | "write_file" | "edit" => argument("path"),
        "apply_patch" => argument("file_path"),
        "shell" => shorten(&argument("command"), 40),
        _ => String::new(),
    }
}

/// At most `max` characters of `text`, ending in `…` when some are left out.
fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let kept: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{kept}…")
}

fn confirmation_short(
    request: &ConfirmationRequest,
    answered: bool,
    answer: Option<bool>,
    w: u16,
    body_paint: ratatui::style::Color,
) -> Vec<Line<'static>> {
    let (label, subject) = match request {
        ConfirmationRequest::Shell { command, .. } => ("Shell command: ", command),
        ConfirmationRequest::Git { command, .. } => ("Git command: ", command),
        ConfirmationRequest::NetworkFetch { url } => ("Network fetch: ", url),
        ConfirmationRequest::FileChange { path } => ("File change: ", path),
        ConfirmationRequest::Other { description } => ("", description),
    };
    let line = shorten(&format!("{label}{}", escape_inline(subject)), w as usize);
    if answered {
        let (sym, ok) = match answer {
            Some(true) => ("✓", GREEN),
            Some(false) => ("✗", RED),
            None => ("?", DIM),
        };
        vec![Line::from(vec![
            Span::styled(format!("{sym} "), Style::default().fg(ok)),
            Span::styled(line, Style::default().fg(DIM)),
        ])]
    } else {
        vec![Line::from(vec![
            Span::styled("⚠ ", Style::default().fg(AMBER)),
            Span::styled(line, Style::default().fg(body_paint)),
        ])]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every kind of row, with text that would repaint or reorder the screen.
    #[test]
    fn no_transcript_row_holds_a_control_or_bidi_character() {
        let bad = "a\u{1b}[2K\r\t\u{9b}1A\u{202e}b";
        let fenced = format!("{bad}\n```{bad}\n{bad}\n```\n{bad}");
        let diff =
            serde_json::json!({"changes": [{"diff": format!("@@ -1 +1 @@\n-{bad}\n+{bad}\n")}]});
        let tool = |result: String, expanded| TuiMessage::ToolCall {
            id: "1".into(),
            name: bad.into(),
            args: serde_json::json!({"command": bad, "path": bad}),
            result: Some(result),
            success: Some(true),
            expanded,
        };
        let messages = [
            TuiMessage::Assistant {
                content: fenced,
                complete: true,
            },
            TuiMessage::User {
                content: bad.into(),
            },
            TuiMessage::SystemInfo {
                content: bad.into(),
            },
            TuiMessage::Error {
                content: bad.into(),
            },
            tool(bad.into(), true),
            tool(diff.to_string(), true),
            tool(diff.to_string(), false),
            TuiMessage::Confirmation {
                request: ConfirmationRequest::Shell {
                    command: bad.into(),
                    cwd: String::new(),
                },
                diff_preview: None,
                answered: true,
                answer: Some(true),
            },
        ];
        for message in &messages {
            let mut text = String::new();
            for line in flatten_message(message, 100, true, false) {
                for span in &line.spans {
                    text.push_str(&span.content);
                }
            }
            assert!(
                !text.chars().any(akmon_core::is_unsafe_in_terminal),
                "{text:?}"
            );
            assert!(text.contains("\\x1b[2K"), "{text:?}");
        }
    }

    #[test]
    fn fence_emits_code_block() {
        let m = TuiMessage::Assistant {
            content: "Hi\n```rust\nfn a(){}\n```\nDone".into(),
            complete: true,
        };
        let lines = flatten_message(&m, 60, true, false);
        let s: String = lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|sp| sp.content.to_string()))
            .collect();
        assert!(s.contains("fn"));
    }

    #[test]
    fn a_long_notice_is_wrapped_and_not_cut() {
        let path = format!("{}end.txt", "directory/".repeat(12));
        let content = format!("{}last words\n{path}", "policy ".repeat(40));
        let message = TuiMessage::SystemInfo { content };
        let lines = flatten_message(&message, 60, true, false);
        let text: String = lines.iter().map(|l| l.to_string()).collect();
        let text = text.replace(' ', "");
        assert!(text.contains("lastwords") && text.contains(&path), "{text}");
        assert!(lines.iter().all(|l| l.width() <= 56));
    }

    #[test]
    fn wrap_text_line_count() {
        let m = TuiMessage::User {
            content: "a b c d e f g h i j".into(),
        };
        assert!(message_line_count(&m, 12, true, false) >= 2);
    }

    #[test]
    fn rust_keyword_in_flatten() {
        let m = TuiMessage::Assistant {
            content: "```rust\nlet x = 1;\n```".into(),
            complete: true,
        };
        let lines = flatten_message(&m, 50, true, false);
        let flat: String = lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|s| s.content.to_string()))
            .collect();
        assert!(flat.contains('l'));
    }

    #[test]
    fn extracts_dry_run_file_change_set_diff() {
        let payload = serde_json::json!({
            "type": "file_change_set",
            "mode": "dry_run",
            "changes": [{
                "path": "src/main.rs",
                "diff": "--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1 +1 @@\n-old\n+new\n",
                "lines_added": 1,
                "lines_removed": 1,
                "lines_changed": 1
            }],
            "summary": {
                "files_changed": 1,
                "lines_added": 1,
                "lines_removed": 1,
                "lines_changed": 1
            },
            "risk": "low"
        });
        let s = serde_json::to_string(&payload).expect("json");
        let diff = extract_file_edit_diff(&s).expect("diff");
        assert!(diff.contains("+new"));
    }

    #[test]
    fn legacy_file_edit_diff_still_supported() {
        let payload = serde_json::json!({
            "type": "file_edit_diff",
            "path": "src/main.rs",
            "diff": "--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1 +1 @@\n-old\n+new\n"
        });
        let s = serde_json::to_string(&payload).expect("json");
        let diff = extract_file_edit_diff(&s).expect("diff");
        assert!(diff.contains("-old"));
    }
}
