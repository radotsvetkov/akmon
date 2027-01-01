//! Pure planning step: parse, validate, order and build every event and content
//! object of the import *before* anything touches the journal (OTEL-8).
//!
//! [`build_plan`] performs all validation (size cap, parse, legacy refusal,
//! duplicate spans, trace selection, conversation uniqueness, recognised GenAI
//! spans, timestamps) and pre-computes every object's bytes. The emit step in
//! `lib.rs` then only stores bytes and appends events, so the only failures that
//! can happen after a session is opened are journal I/O failures.

use crate::builder::{Builder, PlanStats, PlannedEvent};
use crate::calls::{attr_str, insert_str};
use crate::content::ContentSources;
use crate::error::OtelImportError;
use crate::logs::join_logs;
use crate::objects::{ConfigFacts, config_object_bytes, not_captured_bytes};
use crate::otlp::{NormalizedSpan, parse_and_normalize};
use crate::semconv::{self, CaptureLevel};
use crate::spans::{
    SpanRole, dedupe_spans, depths, refuse_unknown_legacy, select_trace, span_role, span_times,
    unresolved_parents,
};
use crate::structural::{
    Entries, SkippedOperation, insert_time, skipped_operations, structural_events, structural_spans,
};
use crate::tools::{Emitting, group_calls};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};

/// Default cap on the size of a trace input: 256 MiB (OTEL-9).
pub const DEFAULT_MAX_TRACE_BYTES: u64 = 256 * 1024 * 1024;

/// Options controlling an import.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Import only the spans of this trace id. Required when the input holds
    /// spans from more than one trace (OTEL-6). Compared case-insensitively.
    pub trace_id: Option<String>,
    /// Maximum accepted input size in bytes (default [`DEFAULT_MAX_TRACE_BYTES`]).
    pub max_bytes: u64,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            trace_id: None,
            max_bytes: DEFAULT_MAX_TRACE_BYTES,
        }
    }
}

/// What the importer left out, could not read or could not match.
#[derive(Debug, Clone, Default)]
pub(crate) struct Gaps {
    pub(crate) duplicate_spans_dropped: u64,
    pub(crate) spans_skipped: u64,
    pub(crate) skipped_operations: Vec<SkippedOperation>,
    pub(crate) unresolved_parent_spans: u64,
    pub(crate) dropped_attributes: u64,
    pub(crate) dropped_events: u64,
    pub(crate) log_records_joined: u64,
    pub(crate) unjoined_log_records: u64,
    pub(crate) duplicate_log_records_dropped: u64,
    pub(crate) other_trace_log_records: u64,
    pub(crate) content_variants_recorded: u64,
    pub(crate) content_variants_omitted: u64,
    pub(crate) oversized_values_omitted: u64,
    pub(crate) structural_events_recorded: u64,
    pub(crate) structural_spans_recorded: u64,
    pub(crate) config_entries_omitted: u64,
    pub(crate) capture_lowered: bool,
}

/// A fully validated import, ready to be written to a journal.
#[derive(Debug)]
pub struct ImportPlan {
    pub(crate) events: Vec<PlannedEvent>,
    pub(crate) capture_level: CaptureLevel,
    pub(crate) stats: PlanStats,
    pub(crate) gaps: Gaps,
    pub(crate) source_semconv: String,
    pub(crate) source_form: String,
    pub(crate) trace_id: Option<String>,
}

impl ImportPlan {
    /// The capture level the session will record.
    #[must_use]
    pub fn capture_level(&self) -> CaptureLevel {
        self.capture_level
    }

    /// Number of provider-call events the session will contain.
    #[must_use]
    pub fn provider_calls(&self) -> u64 {
        self.stats.provider_calls
    }

    /// Number of tool-call events the session will contain.
    #[must_use]
    pub fn tool_calls(&self) -> u64 {
        self.stats.tool_calls
    }
}

/// Builds a validated [`ImportPlan`] from OTLP/JSON bytes without side effects.
pub(crate) fn build_plan(
    trace_json: &[u8],
    options: &ImportOptions,
) -> Result<ImportPlan, OtelImportError> {
    let size = u64::try_from(trace_json.len()).unwrap_or(u64::MAX);
    if size > options.max_bytes {
        return Err(OtelImportError::TooLarge {
            size,
            max: options.max_bytes,
        });
    }
    let parsed = parse_and_normalize(trace_json)?;
    if parsed.spans.is_empty() {
        return Err(OtelImportError::EmptyTrace);
    }
    // Select the trace FIRST, so content in a trace the user did not ask for (an
    // unknown legacy event, a conflicting duplicate span) cannot refuse the import.
    let (spans, trace_id) = select_trace(parsed.spans, options.trace_id.as_deref())?;
    let (mut spans, duplicate_spans_dropped) = dedupe_spans(spans)?;
    let joined = join_logs(&mut spans, parsed.logs, trace_id.as_deref());
    refuse_unknown_legacy(&spans)?;
    let conversation_id = resolve_conversation(&spans)?;

    let classified: Vec<(&NormalizedSpan, SpanRole)> =
        spans.iter().map(|s| (s, span_role(s))).collect();
    let emitting = ordered_calls(&spans, &classified)?;
    if emitting.is_empty() {
        return Err(OtelImportError::NoGenAiSpans { spans: spans.len() });
    }
    let source_semconv = source_semconv(emitting.iter().map(|e| e.span));
    let emitting_count = emitting.len();

    let mut builder = Builder::default();
    let roles: HashMap<&str, (&NormalizedSpan, SpanRole)> = classified
        .iter()
        .filter(|(s, _)| !s.span_id.is_empty())
        .map(|(s, role)| (s.span_id.as_str(), (*s, role.clone())))
        .collect();
    for call in group_calls(emitting, &roles) {
        builder.call(&call);
    }
    drop(roles);

    let skipped = skipped_operations(&classified);
    let events_recorded = structural_events(&spans, &mut builder.budget);
    let spans_recorded = structural_spans(&classified, &mut builder.budget);
    let (dropped_attributes, dropped_events) = dropped_totals(&classified);

    let from_slots = CaptureLevel::from_slots(
        builder.stats.content_slots_real,
        builder.stats.content_slots_total,
    );
    let capture_lowered =
        from_slots == CaptureLevel::Full && (builder.incomplete || skipped.unrecognised_content);
    let capture_level = if capture_lowered {
        CaptureLevel::Partial
    } else {
        from_slots
    };
    let gaps = Gaps {
        duplicate_spans_dropped,
        spans_skipped: count(spans.len().saturating_sub(emitting_count)),
        skipped_operations: skipped.operations,
        unresolved_parent_spans: unresolved_parents(&spans),
        dropped_attributes,
        dropped_events,
        log_records_joined: joined.joined,
        unjoined_log_records: joined.unjoined,
        duplicate_log_records_dropped: joined.duplicates,
        // Whoever asked for one trace knows that the others are left out.
        other_trace_log_records: if options.trace_id.is_none() {
            joined.other_trace
        } else {
            0
        },
        content_variants_recorded: count(builder.variants.items.len()),
        content_variants_omitted: builder.variants.omitted,
        oversized_values_omitted: builder.budget.omitted,
        structural_events_recorded: count(events_recorded.items.len()),
        structural_spans_recorded: count(spans_recorded.items.len()),
        config_entries_omitted: events_recorded.omitted
            + spans_recorded.omitted
            + builder.calls.omitted,
        capture_lowered,
    };
    let facts = ConfigFacts {
        provider: first_attr(&spans, semconv::PROVIDER_NAME)
            .or_else(|| first_attr(&spans, semconv::SYSTEM_DEPRECATED))
            .or_else(|| Some("unknown".to_owned())),
        model: first_attr(&spans, semconv::REQUEST_MODEL)
            .or_else(|| first_attr(&spans, semconv::RESPONSE_MODEL)),
        conversation_id,
        agent: classified
            .iter()
            .find(|(s, role)| {
                s.parent_span_id.is_empty()
                    && matches!(role, SpanRole::Known(op) if op.is_session_root())
            })
            .map(|(s, _)| s.span_id.clone()),
        agent_identity: agent_identity(&spans),
        trace_id: trace_id.clone(),
        source_semconv,
        source_form: source_form(builder.sources),
        optional: optional_fields(&gaps, &mut builder, events_recorded, spans_recorded),
    };
    let mut events = Vec::with_capacity(builder.events.len() + 2);
    events.push(PlannedEvent::SessionStart {
        cwd: not_captured_bytes("cwd", "otel traces carry no working directory"),
        config: config_object_bytes(capture_level, &facts),
    });
    events.append(&mut builder.events);
    events.push(PlannedEvent::SessionEnd);

    Ok(ImportPlan {
        events,
        capture_level,
        stats: builder.stats,
        gaps,
        source_semconv: facts.source_semconv,
        source_form: facts.source_form,
        trace_id,
    })
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The spans that produce events, with valid timestamps, in a total deterministic
/// order: start ascending, then tree depth (a parent before a child starting in
/// the same nanosecond), then span id.
fn ordered_calls<'a>(
    spans: &'a [NormalizedSpan],
    classified: &[(&'a NormalizedSpan, SpanRole)],
) -> Result<Vec<Emitting<'a>>, OtelImportError> {
    let mut emitting = Vec::new();
    for (span, role) in classified {
        if let Some(op) = role.emitting() {
            emitting.push(Emitting {
                span,
                op,
                times: span_times(span)?,
            });
        }
    }
    let depths = depths(spans);
    emitting.sort_by_cached_key(|e| {
        (
            e.times.start.unix_timestamp_nanos(),
            depths.get(e.span.span_id.as_str()).copied().unwrap_or(0),
            e.span.span_id.clone(),
        )
    });
    Ok(emitting)
}

/// Sums what the producer reported as dropped on GenAI spans and their events.
fn dropped_totals(classified: &[(&NormalizedSpan, SpanRole)]) -> (u64, u64) {
    let mut attributes = 0_u64;
    let mut events = 0_u64;
    for (span, role) in classified {
        if *role == SpanRole::NotGenAi {
            continue;
        }
        attributes = attributes.saturating_add(span.dropped_attributes);
        events = events.saturating_add(span.dropped_events);
        for event in &span.events {
            attributes = attributes.saturating_add(event.dropped_attributes);
        }
    }
    (attributes, events)
}

/// The optional fields of the config object, each present only when non-empty.
fn optional_fields(
    gaps: &Gaps,
    builder: &mut Builder,
    events: Entries,
    spans: Entries,
) -> Map<String, Value> {
    let mut out = Map::new();
    let stats = &builder.stats;
    for (key, n) in [
        ("unresolved_parent_spans", gaps.unresolved_parent_spans),
        ("unjoined_log_records", gaps.unjoined_log_records),
        ("unparseable_content_slots", stats.content_slots_unparseable),
        ("referenced_content_slots", stats.content_slots_referenced),
        ("other_trace_log_records", gaps.other_trace_log_records),
        ("unrecorded_items", stats.unrecorded_items),
        ("oversized_values_omitted", gaps.oversized_values_omitted),
        ("content_variants_omitted", builder.variants.omitted),
        ("structural_events_omitted", events.omitted),
        ("structural_spans_omitted", spans.omitted),
        ("calls_omitted", builder.calls.omitted),
    ] {
        if n > 0 {
            out.insert(key.to_owned(), Value::from(n));
        }
    }
    if gaps.dropped_attributes > 0 || gaps.dropped_events > 0 {
        out.insert(
            "dropped".to_owned(),
            json!({"attributes": gaps.dropped_attributes, "events": gaps.dropped_events}),
        );
    }
    let skipped = gaps.skipped_operations.iter();
    let skipped = skipped.map(
        |s| json!({"operation": s.operation, "spans": s.spans, "with_content": s.with_content}),
    );
    for (key, items) in [
        ("skipped_operations", skipped.collect()),
        ("calls", std::mem::take(&mut builder.calls.items)),
        (
            "tool_definitions",
            std::mem::take(&mut builder.tool_definitions),
        ),
        (
            "content_variants",
            std::mem::take(&mut builder.variants.items),
        ),
        ("structural_events", events.items),
        ("structural_spans", spans.items),
    ] {
        if !items.is_empty() {
            out.insert(key.to_owned(), Value::Array(items));
        }
    }
    if let Some(window) = builder.window {
        let mut range = Map::new();
        insert_time(&mut range, "start", window.start);
        insert_time(&mut range, "end", window.end);
        out.insert("activity_window".to_owned(), Value::Object(range));
    }
    out
}

/// Rejects traces with more than one `gen_ai.conversation.id` (F6).
fn resolve_conversation(spans: &[NormalizedSpan]) -> Result<Option<String>, OtelImportError> {
    let ids: BTreeSet<&str> = spans
        .iter()
        .filter_map(|s| attr_str(s, semconv::CONVERSATION_ID))
        .collect();
    if ids.len() > 1 {
        return Err(OtelImportError::MultipleSessions(
            ids.into_iter().collect::<Vec<_>>().join(", "),
        ));
    }
    Ok(ids.into_iter().next().map(str::to_owned))
}

/// First string value of `key` across spans.
fn first_attr(spans: &[NormalizedSpan], key: &str) -> Option<String> {
    spans
        .iter()
        .find_map(|s| attr_str(s, key))
        .map(str::to_owned)
}

/// Agent name/id/version from the first span carrying them.
fn agent_identity(spans: &[NormalizedSpan]) -> Map<String, Value> {
    let mut identity = Map::new();
    for (key, name) in [
        (semconv::AGENT_NAME, "name"),
        (semconv::AGENT_ID, "id"),
        (semconv::AGENT_VERSION, "version"),
    ] {
        insert_str(
            &mut identity,
            name,
            spans.iter().find_map(|s| attr_str(s, key)),
        );
    }
    identity
}

/// The semconv version(s) declared by the `schemaUrl`s of the imported calls, or
/// `"undeclared"`. This is the last path segment (`1.42.0`), except that the
/// standalone GenAI conventions keep their family name
/// (`semconv-genai-dev/0.1.0-dev`), because their version line restarted at 0.1.
fn source_semconv<'a>(spans: impl Iterator<Item = &'a NormalizedSpan>) -> String {
    let versions: BTreeSet<&str> = spans
        .flat_map(|s| s.schema_urls.iter())
        .map(|url| {
            let url = url.trim_end_matches('/');
            match url.split_once("/schemas/") {
                Some((_, version)) if version.starts_with("semconv-genai") => version,
                _ => url.rsplit('/').next().unwrap_or(url),
            }
        })
        .filter(|v| !v.is_empty())
        .collect();
    if versions.is_empty() {
        "undeclared".to_owned()
    } else {
        versions.into_iter().collect::<Vec<_>>().join(",")
    }
}

/// Which content forms supplied content (`+`-joined), or `"none"`.
fn source_form(sources: ContentSources) -> String {
    let forms: Vec<&str> = [
        (sources.attributes, "structured_attributes"),
        (sources.details_event, "inference_details_event"),
        (sources.legacy_events, "legacy_events"),
        (sources.log_records, "log_records"),
    ]
    .into_iter()
    .filter_map(|(present, name)| present.then_some(name))
    .collect();
    if forms.is_empty() {
        "none".to_owned()
    } else {
        forms.join("+")
    }
}
