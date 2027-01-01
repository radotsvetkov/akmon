//! Import OpenTelemetry GenAI traces into AGEF sessions (Akmon Item 9.1).
//!
//! Supported input forms (see [`SEMCONV_VERSION`]):
//!
//! - the structured GenAI form (core v1.37 through the standalone
//!   `semantic-conventions-genai` v0.1.0): `gen_ai.input.messages` /
//!   `gen_ai.output.messages` / `gen_ai.system_instructions` as span attributes
//!   (JSON strings or structured `arrayValue`/`kvlistValue`), or carried on a
//!   `gen_ai.client.inference.operation.details` event, which may be a span event
//!   or an OTLP log record with the span's trace and span id;
//! - the legacy (<= v1.36) message-event form (`gen_ai.system.message` /
//!   `gen_ai.user.message` / `gen_ai.assistant.message` / `gen_ai.tool.message` /
//!   `gen_ai.choice`), reduced to the *same* canonical role+parts JSON, so the
//!   forms produce identical content-object hashes for identical content;
//! - MCP `tools/call` spans, with or without a `gen_ai.operation.name`.
//!
//! The input is one OTLP/JSON document or several (JSON Lines), each holding
//! `resourceSpans`, `resourceLogs` or both.
//!
//! Other current `gen_ai.*` events (for example `gen_ai.evaluation.result`) are
//! recorded as structural metadata in the signed config object, and so are
//! retrieval, memory and plan spans; only legacy-shaped message events that cannot
//! be reduced are refused. A call has one value per content slot; when the trace holds
//! a different one as well, or content that belongs in no slot of its call, that
//! content is recorded in the config object as `content_variants`. Whatever the importer leaves out or finds incomplete is
//! counted in the config object and in the [`ImportReport`].
//!
//! An import has two phases. [`plan_otel_import`] parses and fully validates the
//! trace and pre-computes every event and object, with no side effects;
//! [`ImportPlan::emit`] then writes them to an [`ObjectStore`] and an empty
//! [`SessionGraph`]. Opening the session only after planning means a refused
//! trace never leaves an orphan session in the journal. The produced session is
//! a valid AGEF merkle chain that passes `graph.verify()?.is_clean()`.
//!
//! The capture level ([`CaptureLevel`]) is computed from the content slots that
//! were actually emitted and is baked into the session config object, and
//! therefore into the signed head.

#![warn(missing_docs)]

mod builder;
mod calls;
mod canonical;
mod content;
mod coverage;
mod error;
mod json_text;
mod legacy;
mod logs;
mod messages;
mod objects;
mod otlp;
mod plan;
mod report;
mod semconv;
mod spans;
mod structural;
mod tools;
mod value;

pub use error::OtelImportError;
pub use plan::{DEFAULT_MAX_TRACE_BYTES, ImportOptions, ImportPlan};
pub use report::ImportReport;
pub use semconv::{CaptureLevel, SEMCONV_VERSION};
pub use structural::SkippedOperation;

use akmon_journal::{
    AttemptRecord, EventKind, ObjectStore, RedbObjectStore, RedbSessionGraph, SessionGraph,
};
use builder::PlannedEvent;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Parses and fully validates an OTLP/JSON GenAI trace without side effects.
///
/// # Errors
///
/// Any [`OtelImportError`] except `Io` and `Journal`: size cap, parse error,
/// unreducible legacy event, duplicate span ids, multiple traces without a
/// selector, unknown selected trace, multiple conversations, no recognised GenAI
/// spans, invalid timestamps, or an empty trace.
pub fn plan_otel_import(
    trace_json: &[u8],
    options: &ImportOptions,
) -> Result<ImportPlan, OtelImportError> {
    plan::build_plan(trace_json, options)
}

impl ImportPlan {
    /// Writes the planned objects and events into `store` and the fresh, empty
    /// `graph`, returning the import report.
    ///
    /// # Errors
    ///
    /// Returns [`OtelImportError::Journal`] when an object-store or graph
    /// operation fails.
    pub fn emit<S: ObjectStore, G: SessionGraph>(
        self,
        store: &S,
        graph: &mut G,
    ) -> Result<ImportReport, OtelImportError> {
        for event in self.events {
            let kind = match event {
                PlannedEvent::SessionStart { cwd, config } => EventKind::SessionStart {
                    cwd_hash: store.put(&cwd)?,
                    config_hash: store.put(&config)?,
                },
                PlannedEvent::UserTurn { prompt } => EventKind::UserTurn {
                    prompt_hash: store.put(&prompt)?,
                },
                PlannedEvent::ProviderCall {
                    provider_id,
                    started_at,
                    ended_at,
                    status,
                    error_message,
                    request,
                    response,
                } => EventKind::ProviderCall {
                    provider_id,
                    attempts: vec![AttemptRecord {
                        attempt_number: 1,
                        started_at,
                        ended_at,
                        status,
                        request_hash: store.put(&request)?,
                        response_hash: Some(store.put(&response)?),
                        stream_hash: None,
                        error_message,
                    }],
                    stream_hash: None,
                },
                PlannedEvent::AssistantTurn {
                    message,
                    tool_calls,
                } => EventKind::AssistantTurn {
                    message_hash: store.put(&message)?,
                    tool_calls_hash: match tool_calls {
                        Some(tc) => Some(store.put(&tc)?),
                        None => None,
                    },
                },
                PlannedEvent::ToolCall {
                    tool_id,
                    input,
                    output,
                } => EventKind::ToolCall {
                    tool_id,
                    input_hash: store.put(&input)?,
                    output_hash: store.put(&output)?,
                    side_effects_hash: None,
                },
                PlannedEvent::SessionEnd => EventKind::SessionEnd { summary_hash: None },
            };
            graph.append(kind)?;
        }
        let s = self.stats;
        let gaps = self.gaps;
        Ok(ImportReport {
            session_id: graph.session_id(),
            capture_level: self.capture_level,
            provider_calls: s.provider_calls,
            tool_calls: s.tool_calls,
            failed_calls: s.failed_calls,
            turns_emitted: s.turns_emitted,
            turns_suppressed_no_content: s.turns_suppressed_no_content,
            user_messages_omitted: s.user_messages_omitted,
            non_text_parts_omitted: s.non_text_parts_omitted,
            duplicate_spans_dropped: gaps.duplicate_spans_dropped,
            spans_skipped: gaps.spans_skipped,
            skipped_operations: gaps.skipped_operations,
            tool_spans_merged: s.tool_spans_merged,
            unresolved_parent_spans: gaps.unresolved_parent_spans,
            dropped_attributes: gaps.dropped_attributes,
            dropped_events: gaps.dropped_events,
            log_records_joined: gaps.log_records_joined,
            unjoined_log_records: gaps.unjoined_log_records,
            duplicate_log_records_dropped: gaps.duplicate_log_records_dropped,
            structural_events_recorded: gaps.structural_events_recorded,
            structural_spans_recorded: gaps.structural_spans_recorded,
            config_entries_omitted: gaps.config_entries_omitted,
            unparseable_content_slots: s.content_slots_unparseable,
            referenced_content_slots: s.content_slots_referenced,
            content_variants_recorded: gaps.content_variants_recorded,
            content_variants_omitted: gaps.content_variants_omitted,
            oversized_values_omitted: gaps.oversized_values_omitted,
            unrecorded_items: s.unrecorded_items,
            other_trace_log_records: gaps.other_trace_log_records,
            capture_lowered: gaps.capture_lowered,
            content_slots_real: s.content_slots_real,
            content_slots_total: s.content_slots_total,
            semconv_version: SEMCONV_VERSION.to_owned(),
            source_semconv: self.source_semconv,
            source_form: self.source_form,
            trace_id: self.trace_id,
        })
    }
}

/// Imports an OTLP/JSON GenAI trace into a fresh, empty AGEF session with
/// default [`ImportOptions`].
///
/// Equivalent to [`plan_otel_import`] followed by [`ImportPlan::emit`]; nothing
/// is written unless planning succeeds.
///
/// # Errors
///
/// See [`plan_otel_import`] and [`ImportPlan::emit`].
pub fn import_otel_genai<S: ObjectStore, G: SessionGraph>(
    trace_json: &[u8],
    store: &S,
    graph: &mut G,
) -> Result<ImportReport, OtelImportError> {
    plan_otel_import(trace_json, &ImportOptions::default())?.emit(store, graph)
}

/// Reads a trace file, refusing inputs larger than `max_bytes` (OTEL-9).
///
/// The size is checked from file metadata before reading, and the read itself
/// is bounded, so a file that grows while being read cannot exceed the cap.
///
/// # Errors
///
/// [`OtelImportError::Io`] when the file cannot be read, or
/// [`OtelImportError::TooLarge`] when it exceeds `max_bytes`.
pub fn read_trace_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, OtelImportError> {
    let io = |err: std::io::Error| OtelImportError::Io(format!("{}: {err}", path.display()));
    let file = std::fs::File::open(path).map_err(io)?;
    let size = file.metadata().map_err(io)?.len();
    if size > max_bytes {
        return Err(OtelImportError::TooLarge {
            size,
            max: max_bytes,
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io)?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read > max_bytes {
        return Err(OtelImportError::TooLarge {
            size: read,
            max: max_bytes,
        });
    }
    Ok(bytes)
}

/// Imports a trace file into a new session of an open journal object store.
///
/// This is the one-call entry point for CLI commands (`akmon otel import`,
/// `akmon seal`): it reads the file under the `options.max_bytes` cap, plans and
/// validates the import, and only then opens a fresh session (new random UUID)
/// and writes it. The returned report carries the session id and capture level.
///
/// # Errors
///
/// Any [`OtelImportError`]. Input errors are detected before the session is
/// created, so they never leave an orphan session behind.
pub fn import_trace_file_into_store(
    trace_path: &Path,
    store: Arc<RedbObjectStore>,
    options: &ImportOptions,
) -> Result<ImportReport, OtelImportError> {
    let bytes = read_trace_file(trace_path, options.max_bytes)?;
    let plan = plan_otel_import(&bytes, options)?;
    drop(bytes);
    let mut graph = RedbSessionGraph::open_new(Arc::clone(&store), Uuid::new_v4())?;
    plan.emit(store.as_ref(), &mut graph)
}

#[cfg(test)]
mod tests;
