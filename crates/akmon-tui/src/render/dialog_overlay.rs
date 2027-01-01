//! Centered permission dialog (Tab / Enter / Esc).

use std::cell::RefCell;
use std::sync::Arc;

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use akmon_core::{ConfirmationRequest, escape_inline, escape_preview, escape_text};

use super::wrap::{columns, expand_tabs, hard_wrap, prompt_rows, show_zero_width};
use crate::layout::centered_rect;
use crate::state::{ConfirmChoice, ConfirmationDialog, OperationType};

const GREEN: ratatui::style::Color = ratatui::style::Color::Rgb(78, 201, 176);
const RED: ratatui::style::Color = ratatui::style::Color::Rgb(244, 71, 71);
const GREY: ratatui::style::Color = ratatui::style::Color::Rgb(204, 204, 204);
const AMBER: ratatui::style::Color = ratatui::style::Color::Rgb(245, 158, 11);

/// Widest prefix that the prefix choice can show in full.
const MAX_PREFIX_COLUMNS: usize = 30;

/// First word of `command`, for the choice to allow every command that starts with it
/// (`npm run dev` → `npm`).
///
/// [`None`] when there is no such word, or it cannot be shown exactly as it is: the user must be
/// able to read what the choice allows.
#[must_use]
pub fn shell_prefix_hint(command: &str) -> Option<String> {
    command
        .split_whitespace()
        .next()
        .filter(|word| columns(word) <= MAX_PREFIX_COLUMNS && visible(word) == **word)
        .map(str::to_owned)
}

/// `value` on one line with every character visible, also those that the terminal UI would drop.
fn visible(value: &str) -> String {
    show_zero_width(&escape_inline(value)).into_owned()
}

/// Centered modal for `ask_followup`: question text + optional suggestions + live draft preview.
pub fn render_question_overlay(
    f: &mut ratatui::Frame<'_>,
    viewport: Rect,
    question: &str,
    suggestions: &[String],
    draft: &str,
) {
    let modal_w = viewport.width.saturating_sub(4).max(44);
    let modal_h = viewport.height.saturating_sub(4).max(10);
    let r = centered_rect(viewport, modal_w, modal_h);
    f.render_widget(Clear, r);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(AMBER))
        .title(Span::styled(
            " Question ",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(r);
    f.render_widget(block, r);
    let mut lines: Vec<Line<'static>> = vec![
        Line::from(Span::styled(
            "The assistant asks:",
            Style::default().fg(GREY),
        )),
        Line::from(""),
    ];
    for line in escape_text(question).lines() {
        lines.push(Line::from(Span::styled(
            expand_tabs(line),
            Style::default().fg(GREY),
        )));
    }
    if !suggestions.is_empty() {
        lines.push(Line::from(""));
        for (i, s) in suggestions.iter().take(6).enumerate() {
            lines.push(Line::from(Span::styled(
                format!("  {}. {}", i + 1, escape_inline(s)),
                Style::default().fg(GREY),
            )));
        }
    }
    lines.push(Line::from(""));
    let draft_line = if draft.is_empty() {
        "(type your answer in the bar below — Enter to send, Esc to send empty)"
    } else {
        draft
    };
    lines.push(Line::from(Span::styled(
        format!("Your reply: {draft_line}"),
        Style::default().fg(AMBER),
    )));
    lines.push(Line::from(Span::styled(
        "  Enter — submit · Esc — empty reply · typing goes to the compose bar",
        Style::default().fg(ratatui::style::Color::DarkGray),
    )));
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

/// Rows of a permission window: what is to be approved scrolls, the choices stay in place.
struct DialogRows {
    body: Arc<Vec<Line<'static>>>,
    footer: Vec<Line<'static>>,
    /// Body rows that fit at once.
    body_height: usize,
}

impl DialogRows {
    /// Body rows to keep when there is not room for everything.
    const MIN_BODY: usize = 2;

    fn new(inner: Rect, dlg: &ConfirmationDialog) -> Self {
        let width = usize::from(inner.width.max(1));
        let body = cached_body(dlg, width);
        // One row between body and footer tells how much of the body is out of view.
        let free = usize::from(inner.height).saturating_sub(1);
        let room = free.saturating_sub(Self::MIN_BODY.min(body.len()));
        let mut footer = choice_lines(dlg, width);
        if footer.len() <= room {
            footer.extend(hint_lines(dlg));
            footer.truncate(room);
        } else {
            footer = vec![compact_choices(dlg, width)];
        }
        let body_height = free.saturating_sub(footer.len());
        Self {
            body,
            footer,
            body_height,
        }
    }

    fn max_scroll(&self) -> usize {
        self.body.len().saturating_sub(self.body_height)
    }
}

fn dialog_rect(viewport: Rect) -> Rect {
    // Small terminals have no rows to spare for a margin.
    let margin = if viewport.height >= 24 { 4 } else { 0 };
    let width = viewport.width.saturating_sub(4).max(44);
    centered_rect(viewport, width, viewport.height.saturating_sub(margin))
}

/// Largest useful [`ConfirmationDialog::scroll_offset`] for a dialog drawn in `viewport`, and the
/// rows that one page moves.
#[must_use]
pub fn confirmation_scroll_limits(viewport: Rect, dlg: &ConfirmationDialog) -> (u16, u16) {
    let inner = Block::default()
        .borders(Borders::ALL)
        .inner(dialog_rect(viewport));
    let rows = DialogRows::new(inner, dlg);
    let clamp = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
    (clamp(rows.max_scroll()), clamp(rows.body_height.max(1)))
}

/// Draws the centered permission window inside `viewport` bounds (choices + Enter to confirm).
///
/// The command, path or URL is always shown in full: long text wraps, and when it does not fit, a
/// notice says how many rows are out of view.
pub fn render_confirmation_overlay(
    f: &mut ratatui::Frame<'_>,
    viewport: Rect,
    dlg: &ConfirmationDialog,
) {
    let r = dialog_rect(viewport);
    f.render_widget(Clear, r);
    let title = dlg.title.as_str();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(AMBER))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(r);
    f.render_widget(block, r);

    let rows = DialogRows::new(inner, dlg);
    let top = usize::from(dlg.scroll_offset).min(rows.max_scroll());
    let end = (top + rows.body_height).min(rows.body.len());
    let mut lines = rows.body[top..end].to_vec();
    lines.push(if rows.max_scroll() == 0 {
        Line::from("")
    } else {
        let hidden = rows.body.len() - (end - top);
        Line::from(Span::styled(
            format!(
                "-- {hidden} more rows, showing {}-{end} of {}: PgUp / PgDn --",
                top + 1,
                rows.body.len()
            ),
            Style::default().fg(RED).add_modifier(Modifier::BOLD),
        ))
    });
    lines.extend(rows.footer);
    f.render_widget(Paragraph::new(lines), inner);
}

/// One choice per line. Choices that are wider than `width` columns continue on the next row.
fn choice_lines(dlg: &ConfirmationDialog, width: usize) -> Vec<Line<'static>> {
    let (remember, broad) = match &dlg.operation {
        OperationType::WriteFile { .. } | OperationType::EditFile { .. } => (
            " [s] Remember for session (auto-approve same file path) ",
            " [p] Allow all file writes this session ".to_owned(),
        ),
        OperationType::RunShell { command, .. } => (
            " [s] Remember for session (this exact shell command only) ",
            format!(
                " [r] Allow commands starting with `{}` this session ",
                shell_prefix_hint(command).unwrap_or_default()
            ),
        ),
        OperationType::RunGit { .. } => (
            " [s] Remember for session (this exact git command only) ",
            dlg.broad_choice_label.clone(),
        ),
        _ => (
            " [s] Remember for session (same request shape as this) ",
            dlg.broad_choice_label.clone(),
        ),
    };
    let mut choices = vec![
        (" [y] Allow once ", ConfirmChoice::Allow),
        (remember, ConfirmChoice::AllowAlways),
    ];
    if dlg.broad_choice_enabled {
        choices.push((broad.as_str(), ConfirmChoice::AllowBroad));
    }
    choices.push((" [n] Deny ", ConfirmChoice::Deny));
    choices
        .into_iter()
        .flat_map(|(label, choice)| choice_rows(label, choice, dlg.selected_option, width))
        .collect()
}

/// [`body_lines`] of `dlg`, laid out once per width.
fn cached_body(dlg: &ConfirmationDialog, width: usize) -> Arc<Vec<Line<'static>>> {
    let mut cache = dlg.body_rows.borrow_mut();
    if let Some((cached_width, rows)) = &*cache
        && *cached_width == width
    {
        return Arc::clone(rows);
    }
    let rows = Arc::new(body_lines(dlg, width));
    *cache = Some((width, Arc::clone(&rows)));
    rows
}

/// The keys that answer `dlg`, for the lines outside the window.
#[must_use]
pub fn answer_keys_hint(dlg: &ConfirmationDialog) -> String {
    format!("y once · {}, then Enter · n/Esc deny", selecting_keys(dlg))
}

/// The keys that select a choice for the session and do not answer yet.
fn selecting_keys(dlg: &ConfirmationDialog) -> &'static str {
    match &dlg.operation {
        _ if !dlg.broad_choice_enabled => "s",
        OperationType::RunShell { .. } => "s or r",
        _ => "s or p",
    }
}

/// The choices on one row, for windows too small to list them. A choice for the session is not
/// final, so once it is selected the row says what Enter will do.
fn compact_choices(dlg: &ConfirmationDialog, width: usize) -> Line<'static> {
    let pending = match (dlg.selected_option, &dlg.operation) {
        (ConfirmChoice::AllowAlways, _) => Some("Enter allows this all session".to_owned()),
        (ConfirmChoice::AllowBroad, OperationType::RunShell { command, .. }) => Some(format!(
            "Enter allows all `{}`",
            shell_prefix_hint(command).unwrap_or_default()
        )),
        (ConfirmChoice::AllowBroad, _) => Some("Enter allows all file writes".to_owned()),
        _ => None,
    };
    if let Some(mut text) = pending {
        for extra in [" · Esc denies", " · Esc"] {
            if columns(&text) + columns(extra) <= width {
                text.push_str(extra);
                break;
            }
        }
        let style = Style::default().fg(AMBER).add_modifier(Modifier::BOLD);
        return Line::from(Span::styled(text, style));
    }
    let broad = match &dlg.operation {
        OperationType::RunShell { .. } => "[r] Prefix",
        _ => "[p] All writes",
    };
    let choices = [
        ("[y] Once", ConfirmChoice::Allow),
        ("[s] Session", ConfirmChoice::AllowAlways),
        (broad, ConfirmChoice::AllowBroad),
        ("[n] Deny", ConfirmChoice::Deny),
    ];
    let mut spans = Vec::new();
    for (label, choice) in choices {
        if choice == ConfirmChoice::AllowBroad && !dlg.broad_choice_enabled {
            continue;
        }
        let style = if choice == dlg.selected_option {
            Style::default().fg(AMBER).add_modifier(Modifier::REVERSED)
        } else {
            Style::default().fg(GREY)
        };
        spans.push(Span::styled(label, style));
        spans.push(Span::raw("  "));
    }
    Line::from(spans)
}

/// Each row fits the narrowest window.
fn hint_lines(dlg: &ConfirmationDialog) -> Vec<Line<'static>> {
    [
        format!("  Keys: {}", answer_keys_hint(dlg)),
        "  Tab ← → select · PgUp PgDn ↑ ↓ scroll".to_owned(),
        "  Typing is ignored until the keyboard rests briefly.".to_owned(),
    ]
    .into_iter()
    .map(|hint| {
        Line::from(Span::styled(
            hint,
            Style::default().fg(ratatui::style::Color::DarkGray),
        ))
    })
    .collect()
}

/// What is to be approved, and its diff, in rows of at most `width` columns.
fn body_lines(dlg: &ConfirmationDialog, width: usize) -> Vec<Line<'static>> {
    let grey = Style::default().fg(GREY);
    let amber = Style::default().fg(AMBER).add_modifier(Modifier::BOLD);
    let red = Style::default().fg(RED).add_modifier(Modifier::BOLD);
    let mut lines = Vec::new();
    let mut push = |text: &str, style: Style| {
        for row in prompt_rows(text, width) {
            lines.push(Line::from(Span::styled(row, style)));
        }
    };

    // The label shares a row with the text, so that the first row already shows the request.
    let mut field = |label: &str, value: &str, style: Style| {
        let shown = visible(value);
        push(&format!("{label}: {shown}"), style);
        if shown != value {
            push(ConfirmationRequest::HIDDEN_CHARACTERS_WARNING, red);
        }
    };
    match &dlg.operation {
        OperationType::WriteFile { path, .. } | OperationType::EditFile { path, .. } => {
            if path.trim().is_empty() {
                field("File change", "(the tool call names no readable path)", red);
            } else {
                field("File change", path, grey);
            }
        }
        OperationType::RunShell { command, cwd } => {
            if command.trim().is_empty() {
                field("Shell command", "(unknown: the request names none)", red);
            } else {
                field("Shell command", command, amber);
            }
            field("Working directory", cwd, grey);
        }
        OperationType::RunGit { command, cwd } => {
            field("Git command", command, amber);
            field("Working directory", cwd, grey);
        }
        OperationType::WebFetch { url } => field("Network fetch", url, grey),
        OperationType::Generic { description } => {
            for line in escape_text(description).lines() {
                push(line, grey);
            }
        }
    }
    if let Some(diff) = &dlg.diff_or_preview {
        let (diff, hidden) = escape_preview(diff);
        if hidden > 0 {
            push(&ConfirmationRequest::hidden_in_preview(hidden), red);
        }
        push("", grey);
        for line in diff.lines() {
            let color = if line.starts_with('+') && !line.starts_with("+++") {
                GREEN
            } else if line.starts_with('-') && !line.starts_with("---") {
                RED
            } else if line.starts_with("@@") {
                ratatui::style::Color::DarkGray
            } else {
                GREY
            };
            push(line, Style::default().fg(color));
        }
    }
    lines
}

fn choice_rows(
    label: &str,
    me: ConfirmChoice,
    selected: ConfirmChoice,
    width: usize,
) -> Vec<Line<'static>> {
    const INDENT: usize = 4;
    let (symbol, style) = if selected == me {
        let style = Style::default().fg(AMBER).add_modifier(Modifier::BOLD);
        ("●", style)
    } else {
        ("○", Style::default().fg(GREY))
    };
    hard_wrap(label.trim_end(), width.saturating_sub(INDENT).max(1))
        .into_iter()
        .enumerate()
        .map(|(i, row)| {
            let start = if i == 0 {
                format!("  {symbol} ")
            } else {
                " ".repeat(INDENT)
            };
            Line::from(vec![Span::styled(start, style), Span::styled(row, style)])
        })
        .collect()
}

/// Builds the dialog for a [`crate::message::TuiMessage::Confirmation`].
pub fn dialog_from_confirmation(
    request: &ConfirmationRequest,
    diff: Option<&str>,
) -> ConfirmationDialog {
    let diff_owned = diff.map(ToString::to_string);
    let op = match request {
        ConfirmationRequest::Shell { command, cwd } => OperationType::RunShell {
            command: command.clone(),
            cwd: cwd.clone(),
        },
        ConfirmationRequest::Git { command, cwd } => OperationType::RunGit {
            command: command.clone(),
            cwd: cwd.clone(),
        },
        ConfirmationRequest::NetworkFetch { url } => OperationType::WebFetch { url: url.clone() },
        ConfirmationRequest::FileChange { path } => OperationType::WriteFile {
            path: path.clone(),
            diff: diff_owned.clone().unwrap_or_default(),
        },
        ConfirmationRequest::Other { description } => OperationType::Generic {
            description: description.clone(),
        },
    };
    let (broad_choice_enabled, broad_choice_label) = match &op {
        OperationType::WriteFile { .. } | OperationType::EditFile { .. } => {
            (true, " Allow all writes this session ".to_string())
        }
        OperationType::RunShell { command, .. } => match shell_prefix_hint(command) {
            Some(p) => (true, format!(" Allow shell prefix `{p}` this session ")),
            None => (false, String::new()),
        },
        _ => (false, String::new()),
    };
    ConfirmationDialog {
        title: "Approve this action?".into(),
        operation: op,
        diff_or_preview: diff_owned,
        selected_option: ConfirmChoice::Deny,
        scroll_offset: 0,
        broad_choice_enabled,
        broad_choice_label,
        quiet_since: None,
        body_rows: RefCell::new(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn shell(command: &str) -> ConfirmationDialog {
        let request = ConfirmationRequest::Shell {
            command: command.into(),
            cwd: "/work".into(),
        };
        dialog_from_confirmation(&request, None)
    }

    /// The rows inside the window border, as the terminal shows them.
    fn screen(dlg: &ConfirmationDialog, width: u16, height: u16) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|f| render_confirmation_overlay(f, f.size(), dlg))
            .unwrap();
        let buffer = terminal.backend().buffer();
        (0..height)
            .map(|y| {
                let row: String = (0..width).map(|x| buffer.get(x, y).symbol()).collect();
                row.trim_matches([' ', '│']).to_owned()
            })
            .collect()
    }

    #[test]
    fn the_command_is_shown_before_it_is_approved() {
        // The smallest viewport that the layout gives a usable terminal.
        for height in [5, 8, 30] {
            let rows = screen(&shell("rm -rf src"), 60, height);
            assert!(
                rows.iter().any(|r| r == "Shell command: rm -rf src"),
                "{rows:?}"
            );
            assert!(rows.iter().any(|r| r.contains("[n] Deny")), "{rows:?}");
        }
        let rows = screen(&shell("rm -rf src"), 80, 30).join("\n");
        assert!(rows.contains("Working directory: /work"), "{rows}");
        assert!(rows.contains("commands starting with `rm`"), "{rows}");
    }

    #[test]
    fn a_long_command_can_be_read_to_its_end() {
        let words: Vec<String> = (0..300).map(|n| format!("w{n:03}")).collect();
        let mut dlg = shell(&format!("{}{}END", words.join(" "), "x".repeat(500)));
        let (width, height) = (60, 9);
        let viewport = Rect::new(0, 0, width, height);
        let (max, _) = confirmation_scroll_limits(viewport, &dlg);
        let mut seen = String::new();
        for offset in 0..=max {
            dlg.scroll_offset = offset;
            let rows = screen(&dlg, width, height);
            assert!(rows.iter().any(|r| r.contains("more rows, showing")));
            seen.push_str(&rows[1]);
            seen.push('\n');
        }
        seen.push_str(&screen(&dlg, width, height).join("\n"));
        let seen = seen.replace([' ', '\n'], "");
        for word in &words {
            assert!(seen.contains(word.as_str()), "{word}");
        }
        assert!(seen.contains("xEND"));
    }

    /// Characters that `ratatui` measures together, drops, or draws wider than their sum.
    #[test]
    fn no_sequence_hides_part_of_a_command() {
        for unit in [
            "\u{2764}\u{fe0f}",
            "#\u{fe0f}\u{20e3}",
            "\u{1f1e9}\u{1f1ea}",
            "\u{1f469}\u{200d}\u{1f4bb}",
            "\u{1f44d}\u{1f3fd}",
            "\u{1100}",
            "\u{0915}\u{094d}",
            "a\u{1161}",
            "\u{fff0}",
            "\u{6f22}",
        ] {
            let command = format!("git add {} ../secret.pem end.txt", unit.repeat(50));
            for (width, height) in [(60, 9), (80, 30), (100, 30), (120, 40)] {
                let mut dlg = shell(&command);
                let viewport = Rect::new(0, 0, width, height);
                let (max, _) = confirmation_scroll_limits(viewport, &dlg);
                let mut seen = String::new();
                for offset in 0..=max {
                    dlg.scroll_offset = offset;
                    let rows = screen(&dlg, width, height);
                    // Every window starts with a new row; the last one shows the rest.
                    let inside = rows.iter().skip_while(|r| !r.contains("Approve")).skip(1);
                    let take = if offset == max { rows.len() } else { 1 };
                    seen.extend(inside.take(take).map(String::as_str));
                }
                let seen = seen.replace(' ', "");
                let expected = visible(&command).replace(' ', "");
                assert!(
                    seen.contains(&expected),
                    "{unit:?} at {width}x{height}\nexpected {expected}\nseen {seen}"
                );
            }
        }
    }

    #[test]
    fn a_git_command_is_shown_and_offers_no_broad_choice() {
        let request = ConfirmationRequest::Git {
            command: "git restore .".into(),
            cwd: "/work".into(),
        };
        let dlg = dialog_from_confirmation(&request, None);
        assert!(!dlg.broad_choice_enabled);
        let rows = screen(&dlg, 100, 30).join("\n");
        assert!(rows.contains("Git command: git restore ."), "{rows}");
        assert!(rows.contains("this exact git command only"), "{rows}");
        assert!(!rows.contains("file writes"), "{rows}");
    }

    #[test]
    fn hidden_characters_are_shown_and_announced() {
        let dlg = shell("rm -rf src \u{1b}[2K\r git status\u{202e}\n");
        let rows = screen(&dlg, 100, 30).join("\n");
        assert!(
            rows.contains("rm -rf src \\x1b[2K\\x0d git status\\u{202e}\\x0a"),
            "{rows}"
        );
        assert!(rows.contains("Warning: contains control"), "{rows}");
        // The dialog keeps the exact command.
        let OperationType::RunShell { command, .. } = &dlg.operation else {
            panic!("expected RunShell");
        };
        assert!(command.contains('\u{1b}'));
    }

    #[test]
    fn no_prefix_choice_without_a_readable_prefix() {
        for command in ["", "  ", "\u{1b}[2Kgit status", &"x".repeat(31)] {
            let mut dlg = shell(command);
            assert!(!dlg.broad_choice_enabled, "{command:?}");
            let rows = screen(&dlg, 100, 30).join("\n");
            assert!(!rows.contains("starting with"), "{rows}");
            for _ in 0..5 {
                dlg.cycle_choice();
                assert_ne!(dlg.selected_option, ConfirmChoice::AllowBroad);
            }
        }
        assert!(
            screen(&shell(""), 100, 30)
                .join("\n")
                .contains("unknown: the request names none")
        );
    }

    #[test]
    fn paths_urls_and_diffs_are_escaped() {
        let request = ConfirmationRequest::FileChange {
            path: "src/\u{202e}a.rs".into(),
        };
        let dlg = dialog_from_confirmation(&request, Some("+\tx\u{1b}[8m\n"));
        let rows = screen(&dlg, 100, 30).join("\n");
        assert!(rows.contains("File change: src/\\u{202e}a.rs"), "{rows}");
        assert!(rows.contains("+    x\\x1b[8m"), "{rows}");

        let request = ConfirmationRequest::NetworkFetch {
            url: "https://example.com/\u{9b}A".into(),
        };
        let rows = screen(&dialog_from_confirmation(&request, None), 100, 30).join("\n");
        assert!(
            rows.contains("Network fetch: https://example.com/\\u{009b}A"),
            "{rows}"
        );
    }

    #[test]
    fn the_prefix_choice_is_readable_at_every_width() {
        let word = "./scripts/build-ok/evil-really";
        for width in 60..120 {
            let rows = screen(&shell(&format!("{word} hi")), width, 30);
            let start = rows
                .iter()
                .position(|row| row.contains("[r]"))
                .expect("prefix choice");
            let label = rows[start..start + 2].concat().replace(' ', "");
            assert!(label.contains(&format!("`{word}`")), "{width}: {rows:?}");
        }
    }

    #[test]
    fn hidden_characters_in_a_preview_are_shown_and_announced() {
        let request = ConfirmationRequest::FileChange {
            path: "c.js".into(),
        };
        let dlg = dialog_from_confirmation(&request, Some("+d(\"x\u{e0101}\u{e0102}\")"));
        let rows = screen(&dlg, 100, 30).join("\n");
        assert!(rows.contains("+d(\"x\\u{e0101}\\u{e0102}\")"), "{rows}");
        assert!(rows.contains("contains 2 control or invisible"), "{rows}");
    }

    #[test]
    fn hints_are_complete_and_true_at_the_smallest_width() {
        let request = ConfirmationRequest::FileChange { path: "x1".into() };
        let write = dialog_from_confirmation(&request, Some("+a"));
        for (dlg, keys) in [(write, "s or p"), (shell("touch one"), "s or r")] {
            for row in hint_lines(&dlg) {
                assert!(row.width() <= 54, "{row:?}");
            }
            let rows = screen(&dlg, 60, 30).join("\n");
            let hint = format!("y once · {keys}, then Enter · n/Esc deny");
            assert!(rows.contains(&hint), "{rows}");
        }
    }

    #[test]
    fn a_small_window_says_what_enter_will_allow() {
        let word = "./scripts/build-ok/evil-really";
        let mut dlg = shell(&format!("{word} hi"));
        dlg.selected_option = ConfirmChoice::AllowBroad;
        let rows = screen(&dlg, 60, 5).join("\n");
        assert!(
            rows.contains(&format!("Enter allows all `{word}`")),
            "{rows}"
        );
        dlg.selected_option = ConfirmChoice::AllowAlways;
        let rows = screen(&dlg, 60, 5).join("\n");
        assert!(rows.contains("Enter allows this all session"), "{rows}");
    }
}
