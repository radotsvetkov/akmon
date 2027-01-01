//! The outcome of an import, and what to tell a person about it.

use crate::semconv::CaptureLevel;
use crate::structural::SkippedOperation;
use uuid::Uuid;

/// Outcome of importing one OTLP/JSON GenAI trace into an AGEF session.
#[derive(Debug, Clone)]
pub struct ImportReport {
    /// Identifier of the session the events were appended to.
    pub session_id: Uuid,
    /// Capture level recorded in the session (see [`CaptureLevel`]).
    pub capture_level: CaptureLevel,
    /// Number of provider-call events emitted.
    pub provider_calls: u64,
    /// Number of tool-call events emitted.
    pub tool_calls: u64,
    /// Number of provider/tool calls recorded as failed (span status ERROR,
    /// `error.type`, or an exception event).
    pub failed_calls: u64,
    /// Number of user/assistant turn events emitted (with real content).
    pub turns_emitted: u64,
    /// Number of provider calls for which no assistant turn was emitted because
    /// only metadata (no real output content) was available.
    pub turns_suppressed_no_content: u64,
    /// User messages present in an input history that were never emitted as a
    /// `UserTurn` (history that does not extend the previous call's history).
    pub user_messages_omitted: u64,
    /// Non-text assistant parts (reasoning, uri, blob, file, ...) kept only in
    /// the provider-call response object, not in the `AssistantTurn`.
    pub non_text_parts_omitted: u64,
    /// Identical duplicate spans dropped (OTLP retry re-exports).
    pub duplicate_spans_dropped: u64,
    /// Spans that produced no event (non-GenAI spans, agent/workflow spans, and
    /// the structural entries counted in `structural_spans_recorded`).
    pub spans_skipped: u64,
    /// The skipped GenAI spans by operation. Spans recorded as structural entries
    /// and spans that are not GenAI spans at all are not listed.
    pub skipped_operations: Vec<SkippedOperation>,
    /// Tool spans folded into the tool call of an enclosing span (for example the
    /// MCP client and server spans of one call).
    pub tool_spans_merged: u64,
    /// Spans whose parent span is not in the input.
    pub unresolved_parent_spans: u64,
    /// Attributes the producer reported as dropped on GenAI spans and events.
    pub dropped_attributes: u64,
    /// Events the producer reported as dropped on GenAI spans.
    pub dropped_events: u64,
    /// GenAI log records joined to a span.
    pub log_records_joined: u64,
    /// GenAI log records that matched no span of the trace, so were not imported.
    pub unjoined_log_records: u64,
    /// Identical duplicate log records dropped.
    pub duplicate_log_records_dropped: u64,
    /// Non-legacy `gen_ai.*` events recorded as structural metadata.
    pub structural_events_recorded: u64,
    /// Retrieval, memory and plan spans recorded with their attributes.
    pub structural_spans_recorded: u64,
    /// Calls, structural events and structural spans over the recording limits of
    /// the session config object.
    pub config_entries_omitted: u64,
    /// Content slots filled with real captured content.
    pub content_slots_real: u64,
    /// Total content slots (request+response per provider call, input+output
    /// per tool call).
    pub content_slots_total: u64,
    /// Content that was present but not readable, such as cut-off message JSON.
    pub unparseable_content_slots: u64,
    /// Content slots for which the trace holds only a `gen_ai.*_ref` URI.
    pub referenced_content_slots: u64,
    /// Content values that differ from the one sealed for their call, or that have no
    /// place in its objects. They are in the session config (`content_variants`).
    pub content_variants_recorded: u64,
    /// Such content values that did not fit into the session config.
    pub content_variants_omitted: u64,
    /// Metadata values over the size limit, replaced by a marker that gives the size.
    pub oversized_values_omitted: u64,
    /// Attributes and events of the imported calls that are neither GenAI content nor
    /// metadata the importer records (for example `http.*`), or are malformed.
    pub unrecorded_items: u64,
    /// GenAI log records of another trace, when no trace id was asked for.
    pub other_trace_log_records: u64,
    /// True when every slot is real but the level was lowered to `partial` because
    /// the trace shows that other content is missing.
    pub capture_lowered: bool,
    /// The semconv version this importer supports
    /// ([`SEMCONV_VERSION`](crate::SEMCONV_VERSION)).
    pub semconv_version: String,
    /// The semconv version(s) the producer declared through `schemaUrl` for the
    /// imported calls, or `"undeclared"`.
    pub source_semconv: String,
    /// Content forms found (`structured_attributes`, `inference_details_event`,
    /// `legacy_events`, `log_records`, `+`-joined), or `"none"`.
    pub source_form: String,
    /// The imported trace id, when the spans carried one.
    pub trace_id: Option<String>,
}

impl ImportReport {
    /// One sentence for every way in which the session may hold less than what
    /// happened, for people to read. Empty when there is nothing to report.
    ///
    /// Operation names come from the trace: escape the text for the output medium.
    #[must_use]
    pub fn notices(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut note = |n: u64, text: String| {
            if n > 0 {
                out.push(text);
            }
        };
        note(
            self.unresolved_parent_spans,
            format!(
                "{} span(s) name a parent span that is not in the input; the trace may be cut off (if it was exported as several JSON lines or files, import them together)",
                self.unresolved_parent_spans
            ),
        );
        note(
            count(self.skipped_operations.len()),
            format!(
                "GenAI spans skipped (no event recorded): {}",
                self.skipped_operations
                    .iter()
                    .map(describe_skipped)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        note(
            self.unparseable_content_slots,
            format!(
                "{} content value(s) are unparseable or truncated and do not count as captured (check the SDK's attribute length limit)",
                self.unparseable_content_slots
            ),
        );
        note(
            self.referenced_content_slots,
            format!(
                "{} content value(s) are only referenced by URI (gen_ai.*_ref); the referenced content is not in the session",
                self.referenced_content_slots
            ),
        );
        note(
            self.dropped_attributes.saturating_add(self.dropped_events),
            format!(
                "the producer reports dropped data on GenAI spans: {} attribute(s), {} event(s)",
                self.dropped_attributes, self.dropped_events
            ),
        );
        note(
            self.unjoined_log_records,
            format!(
                "{} GenAI log record(s) match no span of this trace and were not imported",
                self.unjoined_log_records
            ),
        );
        note(
            self.other_trace_log_records,
            format!(
                "{} GenAI log record(s) belong to a trace whose spans are not in the input and were not imported",
                self.other_trace_log_records
            ),
        );
        note(
            self.content_variants_recorded,
            format!(
                "{} content value(s) say something else than the content of their call, or do not belong to it; they are kept in the session config (content_variants)",
                self.content_variants_recorded
            ),
        );
        note(
            self.content_variants_omitted,
            format!(
                "{} content value(s) that differ from the content of their call are over the recording limit and were omitted",
                self.content_variants_omitted
            ),
        );
        note(
            self.oversized_values_omitted,
            format!(
                "{} metadata value(s) are over the size limit; only their size was recorded",
                self.oversized_values_omitted
            ),
        );
        note(
            self.user_messages_omitted,
            format!(
                "{} user message(s) from rewritten histories have no user turn of their own (they remain in the request objects)",
                self.user_messages_omitted
            ),
        );
        note(
            self.config_entries_omitted,
            format!(
                "{} metadata entries are over the recording limit and were omitted",
                self.config_entries_omitted
            ),
        );
        note(
            u64::from(self.capture_lowered),
            "capture level lowered from full to partial: every recorded call has content, but the trace shows that other content is missing".to_owned(),
        );
        out
    }
}

fn describe_skipped(skipped: &SkippedOperation) -> String {
    let SkippedOperation {
        operation,
        spans,
        with_content,
    } = skipped;
    // The importer's own name for spans without an operation name.
    let operation = if operation == "(none)" {
        operation.clone()
    } else {
        crate::error::shown(operation)
    };
    if *with_content > 0 {
        format!("{operation} x{spans} ({with_content} with content that was not imported)")
    } else {
        format!("{operation} x{spans}")
    }
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}
