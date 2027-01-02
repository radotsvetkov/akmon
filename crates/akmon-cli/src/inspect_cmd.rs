//! `akmon inspect`: shows a session's events and contents.

use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use akmon_journal::SessionGraph;
use akmon_query::{default_journal_dir, open_journal_read_only};
use clap::ValueEnum;
use serde::Serialize;

use crate::cli_args::{BinaryMode, InspectFormat};
use crate::inspect_format::format_event;
use crate::inspect_report::{InspectError, InspectReportV1, inspect_report_v1};
use crate::journal_errors;

/// Applies [`akmon_bundle::escape_json_text`] to JSON while it is written.
struct EscapedJson<W>(W);

impl<W: Write> Write for EscapedJson<W> {
    fn write(&mut self, json: &[u8]) -> std::io::Result<usize> {
        // serde_json writes whole characters.
        let text = std::str::from_utf8(json).map_err(std::io::Error::other)?;
        self.0
            .write_all(akmon_bundle::escape_json_text(text).as_bytes())?;
        Ok(json.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn print_inspect_json_report(report: &InspectReportV1<impl Serialize>) -> std::io::Result<()> {
    let mut out = EscapedJson(BufWriter::new(std::io::stdout().lock()));
    serde_json::to_writer_pretty(&mut out, report)?;
    out.write_all(b"\n")?;
    out.flush()
}

fn print_inspect_json_error(category: &'static str, error: String) -> std::io::Result<()> {
    let body = InspectError {
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        category: category.to_owned(),
        error,
    };
    let json =
        serde_json::to_string_pretty(&body).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{}", akmon_bundle::escape_json_text(&json));
    Ok(())
}

fn inspect_error_category(error: &str) -> &'static str {
    let lower = error.to_ascii_lowercase();
    if lower.contains("session not found") {
        "session_not_found"
    } else if let Some(category) = journal_errors::journal_open_category(error) {
        category
    } else if lower.contains("history") {
        "history_read_error"
    } else {
        "inspect_infrastructure_error"
    }
}

/// The `--binary` value exactly as the user types it (`hex`, `base64`, `meta`).
fn binary_mode_flag_value(binary: BinaryMode) -> String {
    binary
        .to_possible_value()
        .map(|v| v.get_name().to_owned())
        .unwrap_or_else(|| format!("{binary:?}").to_ascii_lowercase())
}

pub(crate) fn run_inspect(
    session_id: uuid::Uuid,
    journal: Option<PathBuf>,
    format: InspectFormat,
    verbose: bool,
    resolve: bool,
    binary: BinaryMode,
) -> ExitCode {
    if matches!(binary, BinaryMode::Hex | BinaryMode::Base64) && !resolve {
        let msg = format!(
            "--binary {} requires --resolve",
            binary_mode_flag_value(binary)
        );
        if matches!(format, InspectFormat::Json) {
            let _ = print_inspect_json_error("usage", msg);
        } else {
            eprintln!("error: {}", akmon_bundle::sanitize_line(&msg));
        }
        return ExitCode::from(2);
    }
    let journal_dir = match journal {
        Some(path) => path,
        None => match default_journal_dir() {
            Ok(path) => path,
            Err(err) => {
                let msg = format!("cannot resolve default journal directory: {err}");
                if matches!(format, InspectFormat::Json) {
                    let _ = print_inspect_json_error(inspect_error_category(&msg), msg);
                } else {
                    eprintln!("akmon: inspect: {}", akmon_bundle::sanitize_line(&msg));
                }
                return ExitCode::from(3);
            }
        },
    };
    let handle = match open_journal_read_only(journal_dir.as_path(), session_id) {
        Ok(h) => h,
        Err(err) => {
            let cause = err.to_string();
            let msg = journal_errors::describe_open_failure(&journal_dir, session_id, &cause);
            if matches!(format, InspectFormat::Json) {
                let _ = print_inspect_json_error(inspect_error_category(&cause), msg);
            } else {
                eprintln!("akmon: inspect: {}", akmon_bundle::sanitize_line(&msg));
            }
            return ExitCode::from(3);
        }
    };
    let graph = handle
        .graph
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let history = match graph.history() {
        Ok(h) => h,
        Err(err) => {
            let msg = format!("failed to read session history: {err}");
            if matches!(format, InspectFormat::Json) {
                let _ = print_inspect_json_error("history_read_error", msg);
            } else {
                eprintln!("akmon: inspect: {}", akmon_bundle::sanitize_line(&msg));
            }
            return ExitCode::from(3);
        }
    };
    if matches!(format, InspectFormat::Json) {
        let body = inspect_report_v1(
            session_id,
            journal_dir.as_path(),
            handle.store.as_ref(),
            resolve,
            &history,
        );
        if let Err(err) = print_inspect_json_report(&body) {
            eprintln!("akmon: inspect: failed to render JSON output: {err}");
            return ExitCode::from(3);
        }
        return ExitCode::SUCCESS;
    }
    let journal_display =
        dunce::canonicalize(journal_dir.as_path()).unwrap_or_else(|_| journal_dir.clone());
    println!("session: {session_id}");
    println!("events: {}", history.len());
    println!("journal: {}", journal_display.display());
    for (idx, (hash, event)) in history.iter().enumerate() {
        println!();
        println!(
            "{}",
            format_event(
                idx,
                hash,
                event,
                handle.store.as_ref(),
                resolve,
                verbose,
                binary
            )
        );
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_mode_flag_value_matches_cli_spelling() {
        assert_eq!(binary_mode_flag_value(BinaryMode::Hex), "hex");
        assert_eq!(binary_mode_flag_value(BinaryMode::Base64), "base64");
        assert_eq!(binary_mode_flag_value(BinaryMode::Meta), "meta");
    }
}
