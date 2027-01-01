//! `akmon otel` — import OpenTelemetry GenAI traces into AGEF sessions (Item 9.1).
//!
//! `akmon otel import` ingests an OTLP/JSON OpenTelemetry GenAI trace (structured
//! semconv v1.37 to GenAI v0.1.0 form, or the legacy <= v1.36 message events) into a
//! fresh AGEF session in the local journal, so the producer-agnostic result
//! composes with `akmon bundle export` / `sign` / `verify` and the standalone
//! `agef-verify` tool.
//!
//! The trace is read under a size cap and fully validated *before* the journal
//! is opened, so a refused trace never creates a journal or an orphan session.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use crate::bundle_cmd::shown;
use akmon_bundle::{escape_json_text, sanitize_line};
use akmon_journal::{
    HashAlgorithm, JournalDirOwner, RedbSessionGraph, open_or_create_journal_store,
};
use akmon_otel::{
    CaptureLevel, DEFAULT_MAX_TRACE_BYTES, ImportOptions, ImportReport, OtelImportError,
    SkippedOperation, plan_otel_import, read_trace_file,
};
use akmon_query::{default_journal_dir, journal_db_path};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

/// Output format for `akmon otel import` status messages.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum OtelImportFormat {
    /// Human-readable status messages.
    #[default]
    Human,
    /// Machine-readable JSON status messages.
    Json,
}

/// Arguments for `akmon otel`.
#[derive(Args, Debug, Clone)]
pub struct OtelArgs {
    /// OTel command to execute.
    #[command(subcommand)]
    pub(crate) command: OtelCommands,
}

/// Nested `akmon otel` subcommands.
#[derive(Subcommand, Debug, Clone)]
pub enum OtelCommands {
    /// Import an OTLP/JSON OpenTelemetry GenAI trace into a new AGEF session.
    #[command(
        long_about = "Import an OTLP/JSON OpenTelemetry GenAI trace into a new AGEF session.\n\n\
Parses OTLP/JSON carrying GenAI spans: one `ExportTraceServiceRequest` document, or JSON Lines \
with one document per line as the Collector file exporter writes them. Documents may also hold \
`resourceLogs`; GenAI log records are joined to their span by trace id and span id. Supported are \
the structured semconv form (core v1.37 through the standalone GenAI conventions v0.1.0: \
`gen_ai.input.messages` / `gen_ai.output.messages` / `gen_ai.system_instructions` as span \
attributes or on a `gen_ai.client.inference.operation.details` event) and the legacy (<= v1.36) \
message events (`gen_ai.system.message` / `gen_ai.user.message` / `gen_ai.assistant.message` / \
`gen_ai.tool.message` / `gen_ai.choice`, reduced to the same structured content). MCP tools/call \
spans are tool calls; nested spans of one tool call become one call that lists every span id, \
unless they differ in call id, arguments, result or outcome. Content that differs between two \
places of the trace is kept in the session config (`content_variants`). \
Retrieval, memory and plan spans, and other current gen_ai.* events (e.g. \
`gen_ai.evaluation.result`), are recorded as structural metadata. Spans are mapped onto AGEF \
events in a deterministic order and appended to a fresh session in the local journal. The trace \
is fully validated before anything is written, so a refused trace leaves no session behind.\n\n\
The produced session is a valid AGEF merkle chain:\n\
  akmon otel import trace.json --journal ./j\n\
  akmon bundle export <session-id> --journal ./j --output session.akmon\n\
  akmon bundle sign session.akmon --key signer.pk8\n\
  akmon bundle verify session.akmon --verify-key signer.pub.hex   # or: agef-verify\n\n\
Capture-level honesty: GenAI message/tool content is opt-in in the OpenTelemetry conventions. \
The capture level counts the content slots actually emitted (request and response of every \
provider call, input and output of every tool call): capture_level=full when every slot holds \
real captured content, partial when only some do, structural when none do (metadata only). \
Truncated message JSON and content that is only referenced by URI never count as captured, and \
full is lowered to partial when the trace itself shows that content is missing. The level is \
baked into the signed session head. Everything skipped or incomplete (skipped operations, parent \
spans missing from the input, dropped data, unmatched log records) is printed and recorded in \
the signed session config.\n\n\
Input rules: one trace per import (use --trace-id when the file holds several); byte-identical \
duplicate spans are dropped, differing duplicates are refused; GenAI spans must carry valid \
start/end timestamps; a trace with no model call (chat, text_completion, generate_content, \
realtime_inference, fetch_response, embeddings) and no tool call is refused; span status ERROR, \
error.type or an exception event records the call as failed. Tool JSON that an SDK length limit \
cut off does not count as captured; a tool argument or result given as \
plain text that an SDK length limit cut off cannot be told apart from a complete one.\n\n\
Output: in human mode the new session id is printed alone on stdout (details on stderr), so \
`sid=$(akmon otel import trace.json)` works.\n\n\
Examples:\n\
  akmon otel import trace.json\n\
  akmon otel import trace.json --journal ~/audit/journal\n\
  akmon otel import collector-output.jsonl --trace-id 4bf92f3577b34da6a3ce929d0e0e4736\n\
  akmon otel import trace.json --format json\n\n\
Exit codes:\n\
  0 — trace imported successfully\n\
  2 — input refused (unparseable, too large, unrecognized legacy gen_ai message event, multiple \
traces/sessions, duplicate span ids, no GenAI spans, invalid timestamps, empty trace)\n\
  3 — I/O or environment error (trace file unreadable, journal store/graph failure)"
    )]
    Import(OtelImportArgs),
}

/// Arguments for `akmon otel import`.
#[derive(Args, Debug, Clone)]
pub struct OtelImportArgs {
    /// Path to the OTLP/JSON (or JSON Lines) OpenTelemetry GenAI trace file to import.
    pub(crate) trace: PathBuf,
    /// Path to the journal directory.
    ///
    /// Defaults to per-user journal location (`$XDG_STATE_HOME/akmon/journal`).
    #[arg(long)]
    pub(crate) journal: Option<PathBuf>,
    /// Import only the spans of this trace id (required when the file holds
    /// spans from more than one trace).
    #[arg(long, value_name = "HEX")]
    pub(crate) trace_id: Option<String>,
    /// Refuse trace files larger than this many bytes (default 256 MiB).
    #[arg(long, value_name = "BYTES", default_value_t = DEFAULT_MAX_TRACE_BYTES)]
    pub(crate) max_bytes: u64,
    /// Output format for status messages: human (default) or json.
    #[arg(long, default_value = "human")]
    pub(crate) format: OtelImportFormat,
}

/// Stable JSON shape for `akmon otel import --format json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct OtelImportReportV1 {
    /// CLI crate version that produced this report.
    akmon_version: String,
    /// Hyphenated session UUID assigned to the imported session.
    session_id: String,
    /// Capture level: `full`, `partial`, or `structural`.
    capture_level: String,
    /// Content slots filled with real captured content.
    content_slots_real: u64,
    /// Total content slots.
    content_slots_total: u64,
    /// Number of provider-call events emitted.
    provider_calls: u64,
    /// Number of tool-call events emitted.
    tool_calls: u64,
    /// Number of provider/tool calls recorded as failed.
    failed_calls: u64,
    /// Number of user/assistant turn events emitted (with real content).
    turns_emitted: u64,
    /// Number of provider calls with no assistant turn (no real output content).
    turns_suppressed_no_content: u64,
    /// User messages in an input history never emitted as a user turn.
    user_messages_omitted: u64,
    /// Non-text assistant parts kept only in the provider response object.
    non_text_parts_omitted: u64,
    /// Identical duplicate spans dropped.
    duplicate_spans_dropped: u64,
    /// Spans that produced no event.
    spans_skipped: u64,
    /// Skipped GenAI spans by operation, and how many of them carried content.
    #[serde(default)]
    skipped_operations: Vec<SkippedOperation>,
    /// Tool spans folded into the tool call of an enclosing span.
    #[serde(default)]
    tool_spans_merged: u64,
    /// Spans whose parent span is not in the input.
    #[serde(default)]
    unresolved_parent_spans: u64,
    /// Attributes the producer reported as dropped.
    #[serde(default)]
    dropped_attributes: u64,
    /// Events the producer reported as dropped.
    #[serde(default)]
    dropped_events: u64,
    /// GenAI log records joined to a span.
    #[serde(default)]
    log_records_joined: u64,
    /// GenAI log records that matched no span of the trace.
    #[serde(default)]
    unjoined_log_records: u64,
    /// Identical duplicate log records dropped.
    #[serde(default)]
    duplicate_log_records_dropped: u64,
    /// Content that was present but unparseable or truncated.
    #[serde(default)]
    unparseable_content_slots: u64,
    /// Content slots for which the trace holds only a URI.
    #[serde(default)]
    referenced_content_slots: u64,
    /// Content values kept in the session config because they differ from the one
    /// sealed for their call, or have no place in its objects.
    #[serde(default)]
    content_variants_recorded: u64,
    /// Such content values over the recording limit.
    #[serde(default)]
    content_variants_omitted: u64,
    /// Metadata values over the size limit, recorded as their size only.
    #[serde(default)]
    oversized_values_omitted: u64,
    /// Attributes and events of imported calls that the importer does not record.
    #[serde(default)]
    unrecorded_items: u64,
    /// GenAI log records of a trace whose spans are not in the input.
    #[serde(default)]
    other_trace_log_records: u64,
    /// True when the level was lowered from full to partial.
    #[serde(default)]
    capture_lowered: bool,
    /// Retrieval, memory and plan spans recorded with their attributes.
    #[serde(default)]
    structural_spans_recorded: u64,
    /// Metadata entries over the recording limits.
    #[serde(default)]
    config_entries_omitted: u64,
    /// The same account as sentences, as printed on stderr.
    #[serde(default)]
    notices: Vec<String>,
    /// Non-legacy gen_ai.* events recorded as structural metadata.
    structural_events_recorded: u64,
    /// The semconv version this importer supports.
    semconv_version: String,
    /// The producer-declared semconv version(s), or `undeclared`.
    source_semconv: String,
    /// Content forms found, or `none`.
    source_form: String,
    /// The imported trace id, when present.
    trace_id: Option<String>,
    /// Resolved journal directory the session was written into.
    journal_path: String,
    /// The exact command that exports this session as a bundle.
    next_command: String,
}

/// JSON shape emitted when `akmon otel import` cannot complete.
#[derive(Debug, Serialize, Deserialize)]
pub struct OtelImportInfraError {
    /// CLI crate version that produced this error object.
    akmon_version: String,
    /// Human-readable error description.
    error: String,
    /// Stable error category for automation.
    category: String,
}

/// Why an import into the journal failed, with its CLI category and exit code.
#[derive(Debug)]
pub(crate) struct OtelImportFailure {
    /// Stable error category for automation.
    pub(crate) category: &'static str,
    /// Human-readable description.
    pub(crate) message: String,
    /// Process exit code (2 = input refused, 3 = I/O / environment).
    pub(crate) exit_code: u8,
}

impl OtelImportFailure {
    fn env(category: &'static str, message: String) -> Self {
        Self {
            category,
            message,
            exit_code: 3,
        }
    }
}

impl From<OtelImportError> for OtelImportFailure {
    fn from(err: OtelImportError) -> Self {
        Self {
            category: err.category(),
            message: err.to_string(),
            exit_code: if err.is_input_error() { 2 } else { 3 },
        }
    }
}

/// A successful import: the report and the resolved journal directory.
#[derive(Debug)]
pub(crate) struct OtelImportOutcome {
    /// The importer's report (session id, capture level, counters).
    pub(crate) report: ImportReport,
    /// The journal directory the session was written into.
    pub(crate) journal_dir: PathBuf,
}

/// Imports a trace file into a new session of the journal at `journal`
/// (default: the per-user journal).
///
/// Shared by `akmon otel import` and other commands (e.g. `akmon seal`). The
/// trace is read under `options.max_bytes` and validated before the journal
/// directory, store or session are created, so a refused trace writes nothing.
/// Everything that makes the session less complete than the trace suggests is
/// printed on stderr, so no caller can seal a cut-off trace without a warning.
pub(crate) fn import_trace_into_journal(
    trace: &Path,
    journal: Option<PathBuf>,
    options: &ImportOptions,
) -> Result<OtelImportOutcome, OtelImportFailure> {
    let bytes = read_trace_file(trace, options.max_bytes)?;
    let plan = plan_otel_import(&bytes, options)?;
    drop(bytes);

    let (journal_dir, owner) = match journal {
        Some(path) => (path, JournalDirOwner::User),
        None => {
            let dir = default_journal_dir().map_err(|err| {
                OtelImportFailure::env(
                    "journal_not_found",
                    format!("cannot resolve default journal directory: {err}"),
                )
            })?;
            (dir, JournalDirOwner::Akmon)
        }
    };
    // The journal holds the imported messages verbatim: owner-only, whatever the umask.
    let store = open_or_create_journal_store(&journal_dir, HashAlgorithm::Sha256, owner).map_err(
        |err| {
            let db = journal_db_path(&journal_dir);
            let msg = format!("cannot open journal store {}: {err}", db.display());
            OtelImportFailure::env(
                crate::journal_errors::journal_access_category(&msg),
                crate::journal_errors::with_journal_lock_hint(msg),
            )
        },
    )?;
    let store = Arc::new(store);

    let session_id = uuid::Uuid::new_v4();
    let mut graph = RedbSessionGraph::open_new(Arc::clone(&store), session_id).map_err(|err| {
        OtelImportFailure::env(
            "session_open_failed",
            format!("cannot open new session {session_id}: {err}"),
        )
    })?;
    let report = plan.emit(store.as_ref(), &mut graph)?;
    for notice in report.notices() {
        eprintln!("akmon: warning: {}", sanitize_line(&notice));
    }
    Ok(OtelImportOutcome {
        report,
        journal_dir,
    })
}

/// Renders an absolute path for display, falling back to the raw path.
fn otel_path_display(path: &Path) -> String {
    dunce::canonicalize(path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.display().to_string())
}

/// Quotes a string for a POSIX shell when it contains special characters.
pub(crate) fn shell_quote(raw: &str) -> String {
    let safe = !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:@%+=,".contains(c));
    if safe {
        raw.to_owned()
    } else {
        format!("'{}'", raw.replace('\'', r"'\''"))
    }
}

/// The exact command that exports the imported session as a bundle.
fn next_command(session_id: &str, journal_path: &str) -> String {
    format!(
        "akmon bundle export {session_id} --journal {} --output {}",
        shell_quote(journal_path),
        shell_quote(&format!("{session_id}.akmon"))
    )
}

/// Prints `value` as pretty JSON on stdout.
fn print_json<T: Serialize>(value: &T) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(value).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{}", escape_json_text(&json));
    Ok(())
}

/// Imports one OTLP/JSON GenAI trace into a fresh session in the local journal.
fn run_otel_import(args: &OtelImportArgs) -> ExitCode {
    let json = matches!(args.format, OtelImportFormat::Json);
    let fail = |failure: OtelImportFailure| -> ExitCode {
        if json {
            let _ = print_json(&OtelImportInfraError {
                akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
                error: failure.message,
                category: failure.category.to_owned(),
            });
        } else {
            eprintln!("akmon: otel import: {}", sanitize_line(&failure.message));
        }
        ExitCode::from(failure.exit_code)
    };

    let options = ImportOptions {
        trace_id: args.trace_id.clone(),
        max_bytes: args.max_bytes,
    };
    let outcome = match import_trace_into_journal(&args.trace, args.journal.clone(), &options) {
        Ok(outcome) => outcome,
        Err(failure) => return fail(failure),
    };
    let report = outcome.report;
    let journal_path = otel_path_display(outcome.journal_dir.as_path());
    let sid = report.session_id.as_hyphenated().to_string();
    let next = next_command(&sid, &journal_path);

    if json {
        let notices = report.notices();
        let body = OtelImportReportV1 {
            akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
            session_id: sid,
            capture_level: report.capture_level.as_str().to_owned(),
            content_slots_real: report.content_slots_real,
            content_slots_total: report.content_slots_total,
            provider_calls: report.provider_calls,
            tool_calls: report.tool_calls,
            failed_calls: report.failed_calls,
            turns_emitted: report.turns_emitted,
            turns_suppressed_no_content: report.turns_suppressed_no_content,
            user_messages_omitted: report.user_messages_omitted,
            non_text_parts_omitted: report.non_text_parts_omitted,
            duplicate_spans_dropped: report.duplicate_spans_dropped,
            spans_skipped: report.spans_skipped,
            skipped_operations: report.skipped_operations,
            tool_spans_merged: report.tool_spans_merged,
            unresolved_parent_spans: report.unresolved_parent_spans,
            dropped_attributes: report.dropped_attributes,
            dropped_events: report.dropped_events,
            log_records_joined: report.log_records_joined,
            unjoined_log_records: report.unjoined_log_records,
            duplicate_log_records_dropped: report.duplicate_log_records_dropped,
            unparseable_content_slots: report.unparseable_content_slots,
            referenced_content_slots: report.referenced_content_slots,
            content_variants_recorded: report.content_variants_recorded,
            content_variants_omitted: report.content_variants_omitted,
            oversized_values_omitted: report.oversized_values_omitted,
            unrecorded_items: report.unrecorded_items,
            other_trace_log_records: report.other_trace_log_records,
            capture_lowered: report.capture_lowered,
            structural_spans_recorded: report.structural_spans_recorded,
            config_entries_omitted: report.config_entries_omitted,
            notices,
            structural_events_recorded: report.structural_events_recorded,
            semconv_version: report.semconv_version,
            source_semconv: report.source_semconv,
            source_form: report.source_form,
            trace_id: report.trace_id,
            journal_path,
            next_command: next,
        };
        if let Err(err) = print_json(&body) {
            return fail(OtelImportFailure::env(
                "io_error",
                format!("failed to render JSON output: {err}"),
            ));
        }
        return ExitCode::SUCCESS;
    }

    eprintln!("imported OTel GenAI trace into a new AGEF session");
    eprintln!(
        "  capture level: {} ({}/{} content slots captured)",
        report.capture_level.as_str(),
        report.content_slots_real,
        report.content_slots_total
    );
    match report.capture_level {
        CaptureLevel::Structural => {
            eprintln!("    note: metadata only; no message content was imported");
        }
        CaptureLevel::Partial => {
            eprintln!("    note: some of the content is missing; content was partially imported");
        }
        CaptureLevel::Full => {}
    }
    eprintln!(
        "  provider calls: {} | tool calls: {} | failed: {}",
        report.provider_calls, report.tool_calls, report.failed_calls
    );
    eprintln!(
        "  turns emitted: {} | suppressed (no content): {}",
        report.turns_emitted, report.turns_suppressed_no_content
    );
    if report.duplicate_spans_dropped > 0 {
        eprintln!(
            "  duplicate spans dropped: {}",
            report.duplicate_spans_dropped
        );
    }
    if report.tool_spans_merged > 0 {
        eprintln!(
            "  tool spans merged into an enclosing call: {}",
            report.tool_spans_merged
        );
    }
    if report.unrecorded_items > 0 {
        eprintln!(
            "  attributes and events outside the GenAI conventions, not recorded: {}",
            report.unrecorded_items
        );
    }
    if report.log_records_joined > 0 {
        eprintln!("  log records joined: {}", report.log_records_joined);
    }
    if report.structural_spans_recorded > 0 {
        eprintln!(
            "  retrieval/memory/plan spans recorded as metadata: {}",
            report.structural_spans_recorded
        );
    }
    if report.structural_events_recorded > 0 {
        eprintln!(
            "  gen_ai events recorded as metadata: {}",
            report.structural_events_recorded
        );
    }
    eprintln!(
        "  semconv: source {} ({}), importer supports {}",
        shown(&report.source_semconv),
        report.source_form,
        report.semconv_version
    );
    eprintln!("  journal: {journal_path}");
    eprintln!("  session id: {sid}");
    eprintln!("next: {next}");
    println!("{sid}");
    ExitCode::SUCCESS
}

/// Runs one `akmon otel` subcommand.
pub fn run_otel(args: &OtelArgs) -> ExitCode {
    match &args.command {
        OtelCommands::Import(import_args) => run_otel_import(import_args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_leaves_safe_paths_and_quotes_others() {
        assert_eq!(shell_quote("/tmp/j-1"), "/tmp/j-1");
        assert_eq!(shell_quote("/tmp/my journal"), "'/tmp/my journal'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
    }

    #[test]
    fn next_command_is_exact() {
        assert_eq!(
            next_command("abc", "/j"),
            "akmon bundle export abc --journal /j --output abc.akmon"
        );
    }
}
