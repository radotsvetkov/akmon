//! Approval prompts of headless text mode.
//!
//! The terminal scrolls, so the last rows must be the ones that Akmon wrote: each row of a preview
//! starts with a marker, and the request is printed again after it. Input typed before the
//! question is discarded.

use std::io::Write;
use std::time::{Duration, Instant};

use akmon_core::{ConfirmationRequest, InteractivePolicyReply, PolicyVerdict, escape_preview};
use akmon_tools::diff_line_color;
use akmon_tui::{prompt_rows, terminal_columns};

/// Starts every row of a preview. Text from the model cannot start a row without it.
const PREVIEW_MARKER: &str = "  | ";
/// Starts the second and later rows of a request line that is wider than the terminal.
const CONTINUATION: &str = "    ";
/// The question is asked once nothing was typed for this long.
const QUIET: Duration = Duration::from_millis(500);

/// Prints the request and its preview to stderr.
pub(crate) fn show(request: &ConfirmationRequest, preview: Option<&str>) {
    eprint!("{}", render(request, preview, terminal_columns()));
}

/// Prints a request that nobody can answer: once, and in whole lines, for logs.
pub(crate) fn show_denied(request: &ConfirmationRequest, preview: Option<&str>) {
    let mut out = format!("{}\n", request.terminal_text());
    if let Some(preview) = preview {
        for line in escape_preview(preview).0.lines() {
            out.push_str(&format!("{PREVIEW_MARKER}{line}\n"));
        }
    }
    eprint!("{out}");
}

/// Asks for an answer on the terminal. Blocks until a line is entered.
pub(crate) fn ask() -> InteractivePolicyReply {
    wait_for_quiet_keyboard();
    eprint!("Allow? [y=once / Y=remember session / n=N]: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    parse_answer(&line)
}

fn parse_answer(line: &str) -> InteractivePolicyReply {
    match line.trim() {
        "Y" => InteractivePolicyReply {
            verdict: PolicyVerdict::Allow,
            remember_for_session: true,
            allow_all_writes_session: false,
            shell_allow_prefix: None,
            denial_reason: None,
        },
        "y" => InteractivePolicyReply::allow_once(),
        _ => InteractivePolicyReply::deny(),
    }
}

/// Discards input until nothing was typed for [`QUIET`].
///
/// Discarding once is not enough: it could cut `easy` down to `y`.
#[cfg(unix)]
fn wait_for_quiet_keyboard() {
    use rustix::process::{Signal, getpgrp, kill_current_process_group};

    let terminal = std::io::stdin();
    // A stopped process starts again here. The limit is for a process that cannot be stopped.
    for _ in 0..100 {
        // In the background the modes belong to the shell. Stop, as reading an answer would.
        let is_background = rustix::termios::tcgetpgrp(&terminal).is_ok_and(|g| g != getpgrp());
        let signal = if is_background {
            Some(Signal::TTIN)
        } else {
            discard_until_quiet(&terminal)
        };
        let Some(signal) = signal else {
            return;
        };
        let _ = kill_current_process_group(signal);
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(not(unix))]
fn wait_for_quiet_keyboard() {
    std::thread::sleep(QUIET);
}

/// Drops input until there was none for [`QUIET`], unfinished lines included.
///
/// An unfinished line can be seen only while line editing is off. Signal keys are off as well, so
/// that they cannot end the process before the modes are restored: the signal is returned instead.
#[cfg(unix)]
fn discard_until_quiet(terminal: impl std::os::fd::AsFd) -> Option<rustix::process::Signal> {
    use rustix::process::Signal;
    use rustix::termios::{LocalModes, OptionalActions, QueueSelector, SpecialCodeIndex};
    use rustix::termios::{tcflush, tcgetattr, tcsetattr};

    // Without a terminal there is no question, so errors need no handling.
    let modes = tcgetattr(&terminal).ok()?;
    let mut waiting = modes.clone();
    waiting
        .local_modes
        .remove(LocalModes::ICANON | LocalModes::ISIG);
    // A read returns as soon as there is input, or after a tenth of a second.
    waiting.special_codes[SpecialCodeIndex::VMIN] = 0;
    waiting.special_codes[SpecialCodeIndex::VTIME] = 1;
    tcsetattr(&terminal, OptionalActions::Now, &waiting).ok()?;

    let signal_keys = [
        (SpecialCodeIndex::VINTR, Signal::INT),
        (SpecialCodeIndex::VQUIT, Signal::QUIT),
        (SpecialCodeIndex::VSUSP, Signal::TSTP),
    ]
    .map(|(index, signal)| (modes.special_codes[index], signal));
    let has_signal_keys = modes.local_modes.contains(LocalModes::ISIG);
    let mut signal = None;
    let mut quiet_since = Instant::now();
    let mut typed = [0u8; 256];
    while signal.is_none() && quiet_since.elapsed() < QUIET {
        match rustix::io::read(&terminal, &mut typed) {
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            Ok(count) => {
                quiet_since = Instant::now();
                signal = typed[..count].iter().find_map(|byte| {
                    let (_, signal) = signal_keys
                        .iter()
                        .find(|(key, _)| key == byte && *key != 0)?;
                    has_signal_keys.then_some(*signal)
                });
            }
            Err(_) => break,
        }
    }
    let _ = tcsetattr(&terminal, OptionalActions::Now, &modes);
    let _ = tcflush(&terminal, QueueSelector::IFlush);
    signal
}

/// The request and its preview in rows of at most `columns` columns.
fn render(request: &ConfirmationRequest, preview: Option<&str>, columns: usize) -> String {
    let width = columns
        .saturating_sub(PREVIEW_MARKER.len().max(CONTINUATION.len()))
        .max(1);
    let request = request_rows(&request.terminal_text(), width);
    let Some(preview) = preview else {
        return request;
    };
    let (preview, hidden) = escape_preview(preview);
    let mut out = request.clone();
    let mut count = 0usize;
    for line in preview.lines() {
        let color = diff_line_color(line);
        for row in prompt_rows(line, width) {
            count += 1;
            out.push_str(PREVIEW_MARKER);
            match color {
                Some(color) => out.push_str(&format!("{color}{row}\x1b[0m\n")),
                None => out.push_str(&format!("{row}\n")),
            }
        }
    }
    out.push_str(&format!(
        "End of the preview ({count} rows marked with |). This is the request to answer:\n{request}"
    ));
    if hidden > 0 {
        out.push_str(&request_rows(
            &format!("  {}", ConfirmationRequest::hidden_in_preview(hidden)),
            width,
        ));
    }
    out
}

fn request_rows(text: &str, width: usize) -> String {
    let mut out = String::new();
    for line in text.lines() {
        for (i, row) in prompt_rows(line, width).iter().enumerate() {
            if i > 0 {
                out.push_str(CONTINUATION);
            }
            out.push_str(row);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &str) -> ConfirmationRequest {
        ConfirmationRequest::FileChange { path: path.into() }
    }

    /// The last rows of the screen, as a terminal of `columns` columns shows them.
    fn last_rows(text: &str, columns: usize, rows: usize) -> Vec<String> {
        let all: Vec<String> = text
            .lines()
            .flat_map(|line| {
                let chars: Vec<char> = line.chars().collect();
                let chunks: Vec<String> = chars
                    .chunks(columns)
                    .map(|chunk| chunk.iter().collect())
                    .collect();
                if chunks.is_empty() {
                    vec![String::new()]
                } else {
                    chunks
                }
            })
            .collect();
        all[all.len().saturating_sub(rows)..].to_vec()
    }

    #[test]
    fn the_last_rows_name_the_real_request() {
        let fake = "Shell command requires confirmation.\n  Proposed command:\n    git status\n  Working directory: /work";
        for preview in [
            format!("note{}{fake}", "\n".repeat(40)),
            format!("note{}{fake}", "\r\n".repeat(40)),
            // Spaces that push the fake text to the start of a row when the terminal wraps it.
            format!("{}{fake}", " ".repeat(76)),
            format!("{}{fake}", " ".repeat(80)),
        ] {
            let text = render(&write("a.txt"), Some(&preview), 80);
            let rows = last_rows(&text, 80, 24);
            let start = rows
                .iter()
                .rposition(|row| row.starts_with("End of the preview"))
                .expect("end of the preview");
            assert_eq!(
                rows[start + 1..],
                ["File change requires confirmation.", "  Path: a.txt"],
                "{text}"
            );
            for row in &rows[..start] {
                assert!(
                    row.starts_with(PREVIEW_MARKER)
                        || row.contains("a.txt")
                        || row.starts_with("File change"),
                    "{row:?}"
                );
            }
        }
    }

    #[test]
    fn a_wrapped_request_cannot_start_a_row_of_its_own() {
        for columns in [20, 60, 80] {
            for pad in 0..columns {
                let request = ConfirmationRequest::Shell {
                    command: format!("x{}Allow? git status", " ".repeat(pad)),
                    cwd: "/work".into(),
                };
                let text = render(&request, None, columns);
                for line in text.lines() {
                    assert!(line.chars().count() <= columns, "{line:?}");
                    assert!(!line.starts_with("Allow?"), "{text}");
                }
            }
        }
    }

    #[test]
    fn hidden_characters_in_a_preview_are_shown_and_announced_last() {
        let text = render(&write("c.js"), Some("+d(\"x\u{e0101}\u{e0102}\")"), 80);
        assert!(text.contains("x\\u{e0101}\\u{e0102}"), "{text}");
        let end = text.split("End of the preview").nth(1).expect("end");
        assert!(end.contains("2 control or invisible characters"), "{text}");
        assert!(!render(&write("c.js"), Some("+ok"), 80).contains("Warning"));
    }

    /// On a real terminal device: finished and unfinished lines typed early are gone.
    #[cfg(unix)]
    #[test]
    fn input_typed_before_the_question_is_discarded() {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        use std::fs::File;
        use std::io::{BufRead, BufReader};

        let keyboard = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
        grantpt(&keyboard).expect("grantpt");
        unlockpt(&keyboard).expect("unlockpt");
        let name = ptsname(&keyboard, Vec::new()).expect("ptsname");
        let flags = rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY;
        let terminal =
            rustix::fs::open(&name, flags, rustix::fs::Mode::empty()).expect("open terminal");
        let keyboard = File::from(keyboard);
        let modes = || {
            let modes = rustix::termios::tcgetattr(&terminal).expect("modes");
            // PENDIN only says that the terminal will print unread input again.
            let local = modes.local_modes - rustix::termios::LocalModes::PENDIN;
            (local, format!("{:?}", modes.special_codes))
        };
        let before = modes();
        let type_slowly = |keys: &'static [u8]| {
            let mut typist = keyboard.try_clone().expect("clone");
            std::thread::spawn(move || {
                for key in keys.chunks(1) {
                    std::thread::sleep(Duration::from_millis(150));
                    typist.write_all(key).expect("type");
                }
            })
        };
        (&keyboard).write_all(b"y\ny\ny").expect("type early");
        // A word that is still being typed when the prompt appears.
        let start = Instant::now();
        let typing = type_slowly(b"easy\n");
        assert_eq!(discard_until_quiet(&terminal), None);
        typing.join().expect("typing");
        assert!(start.elapsed() >= Duration::from_millis(5 * 150) + QUIET);
        assert_eq!(modes(), before);
        // Ctrl-C is handed on, with the modes restored.
        let typing = type_slowly(b"a\x03");
        let signal = discard_until_quiet(&terminal);
        assert_eq!(signal, Some(rustix::process::Signal::INT));
        typing.join().expect("typing");
        assert_eq!(modes(), before);
        (&keyboard).write_all(b"n\n").expect("answer");
        let mut line = String::new();
        BufReader::new(File::from(terminal))
            .read_line(&mut line)
            .expect("read");
        assert_eq!(line, "n\n");
    }

    #[test]
    fn only_y_allows() {
        assert_eq!(parse_answer("y\n").verdict, PolicyVerdict::Allow);
        assert!(!parse_answer("y\n").remember_for_session);
        assert!(parse_answer("Y\n").remember_for_session);
        for line in ["", "\n", "n\n", "yes\n", "yy\n", "please\n"] {
            assert_ne!(parse_answer(line).verdict, PolicyVerdict::Allow, "{line:?}");
        }
    }
}
