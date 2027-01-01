//! Span-level rules: trace selection, duplicates, timestamps, tree depth and what
//! each span means to the importer.

use crate::error::OtelImportError;
use crate::otlp::NormalizedSpan;
use crate::semconv::{self, GenAiEventClass, Operation, classify_event};
use crate::value::IntLike;
use std::collections::{BTreeSet, HashMap, HashSet};
use time::OffsetDateTime;

/// Longest operation label recorded for an unrecognised operation, in characters.
const MAX_LABEL_CHARS: usize = 128;

/// What a span means to the importer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SpanRole {
    /// A GenAI operation the importer knows.
    Known(Operation),
    /// A GenAI or MCP span with an operation the importer does not know, by label.
    Unrecognised(String),
    /// Not a GenAI span (HTTP, database, ...).
    NotGenAi,
}

impl SpanRole {
    /// The operation, when it produces an AGEF event.
    pub(crate) fn emitting(&self) -> Option<Operation> {
        match self {
            Self::Known(op) if op.emits_event() => Some(*op),
            _ => None,
        }
    }

    /// True when the span is recorded as a structural entry of the config object.
    pub(crate) fn is_structural_entry(&self) -> bool {
        matches!(self, Self::Known(op) if op.is_structural_entry())
    }
}

/// Classifies a span. An MCP `tools/call` span is a tool execution even without a
/// `gen_ai.operation.name`, which is only recommended there.
pub(crate) fn span_role(span: &NormalizedSpan) -> SpanRole {
    let name = span
        .attr_str(semconv::OPERATION_NAME)
        .filter(|n| !n.trim().is_empty());
    if let Some(op) = name.and_then(Operation::from_name) {
        return SpanRole::Known(op);
    }
    let method = span
        .attr_str(semconv::MCP_METHOD_NAME)
        .filter(|m| !m.trim().is_empty());
    if method == Some(semconv::MCP_TOOLS_CALL) {
        return SpanRole::Known(Operation::ExecuteTool);
    }
    let bounded = |label: &str| label.chars().take(MAX_LABEL_CHARS).collect::<String>();
    if let Some(name) = name {
        return SpanRole::Unrecognised(bounded(name));
    }
    if let Some(method) = method {
        return SpanRole::Unrecognised(bounded(&format!("mcp:{method}")));
    }
    let looks_genai = [
        semconv::PROVIDER_NAME,
        semconv::SYSTEM_DEPRECATED,
        semconv::REQUEST_MODEL,
        semconv::SYSTEM_INSTRUCTIONS,
        semconv::INPUT_MESSAGES,
        semconv::OUTPUT_MESSAGES,
        semconv::TOOL_CALL_ARGUMENTS,
        semconv::TOOL_CALL_RESULT,
    ]
    .iter()
    .any(|key| span.attributes.contains_key(*key))
        || span.events.iter().any(|e| {
            matches!(
                classify_event(&e.name),
                GenAiEventClass::SupportedLegacy | GenAiEventClass::InferenceDetails
            )
        });
    if looks_genai {
        SpanRole::Unrecognised("(none)".to_owned())
    } else {
        SpanRole::NotGenAi
    }
}

/// Refuses legacy-shaped message events we cannot reduce (OTEL-2 / F8).
pub(crate) fn refuse_unknown_legacy(spans: &[NormalizedSpan]) -> Result<(), OtelImportError> {
    let unknown = spans
        .iter()
        .flat_map(|s| s.events.iter())
        .find(|e| classify_event(&e.name) == GenAiEventClass::UnknownLegacy);
    match unknown {
        Some(event) => Err(OtelImportError::LegacySemconvUnsupported(
            event.name.clone(),
        )),
        None => Ok(()),
    }
}

/// Drops duplicate spans (OTLP retries re-export batches) and rejects differing
/// spans sharing a `(trace_id, span_id)` (OTEL-6).
///
/// "Duplicate" means *normalized-equal*, not byte-identical: ids, parent, times,
/// status, attributes and events are equal. Fields the importer does not parse,
/// the declared schema URLs and the dropped counts are ignored; the larger dropped
/// count is kept. Because attribute values compare with `f64` equality, a retried
/// span carrying a `doubleValue` of NaN never equals itself and is rejected as
/// [`OtelImportError::DuplicateSpanId`] rather than dropped.
pub(crate) fn dedupe_spans(
    spans: Vec<NormalizedSpan>,
) -> Result<(Vec<NormalizedSpan>, u64), OtelImportError> {
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut out: Vec<NormalizedSpan> = Vec::with_capacity(spans.len());
    let mut dropped = 0_u64;
    for span in spans {
        if span.span_id.is_empty() {
            out.push(span);
            continue;
        }
        let key = (
            span.trace_id.to_ascii_lowercase(),
            span.span_id.to_ascii_lowercase(),
        );
        if let Some(first) = seen.get(&key).and_then(|&i| out.get_mut(i)) {
            if !first.same_evidence(&span) {
                return Err(OtelImportError::DuplicateSpanId {
                    trace_id: span.trace_id,
                    span_id: span.span_id,
                });
            }
            first.dropped_attributes = first.dropped_attributes.max(span.dropped_attributes);
            first.dropped_events = first.dropped_events.max(span.dropped_events);
            for (kept, retried) in first.events.iter_mut().zip(&span.events) {
                kept.dropped_attributes = kept.dropped_attributes.max(retried.dropped_attributes);
            }
            dropped += 1;
            continue;
        }
        seen.insert(key, out.len());
        out.push(span);
    }
    Ok((out, dropped))
}

/// Restricts the spans to a single trace (OTEL-6).
pub(crate) fn select_trace(
    spans: Vec<NormalizedSpan>,
    requested: Option<&str>,
) -> Result<(Vec<NormalizedSpan>, Option<String>), OtelImportError> {
    let ids: BTreeSet<String> = spans
        .iter()
        .filter(|s| !s.trace_id.is_empty())
        .map(|s| s.trace_id.to_ascii_lowercase())
        .collect();
    let joined = || ids.iter().cloned().collect::<Vec<_>>().join(", ");
    match requested {
        Some(wanted) => {
            let wanted = wanted.trim().to_ascii_lowercase();
            if !ids.contains(&wanted) {
                return Err(OtelImportError::TraceIdNotFound {
                    requested: wanted,
                    available: joined(),
                });
            }
            let selected = spans
                .into_iter()
                .filter(|s| s.trace_id.to_ascii_lowercase() == wanted)
                .collect();
            Ok((selected, Some(wanted)))
        }
        None if ids.len() > 1 => Err(OtelImportError::MultipleTraces {
            count: ids.len(),
            ids: joined(),
        }),
        None => {
            let id = ids.into_iter().next();
            Ok((spans, id))
        }
    }
}

/// Number of spans whose non-empty parent id is not in the (selected) trace. Such
/// a parent may be a legitimate span of another service, or a sign that the trace
/// was cut; the importer cannot tell, so it reports the count.
pub(crate) fn unresolved_parents(spans: &[NormalizedSpan]) -> u64 {
    let ids: HashSet<&str> = spans.iter().map(|s| s.span_id.as_str()).collect();
    let unresolved = spans
        .iter()
        .filter(|s| !s.parent_span_id.is_empty() && !ids.contains(s.parent_span_id.as_str()))
        .count();
    u64::try_from(unresolved).unwrap_or(u64::MAX)
}

/// A span's validated timestamps.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SpanTimes {
    pub(crate) start: OffsetDateTime,
    pub(crate) end: OffsetDateTime,
}

/// Validates a span's timestamps (OTEL-10). Never fabricates an instant.
pub(crate) fn span_times(span: &NormalizedSpan) -> Result<SpanTimes, OtelImportError> {
    let bad = |reason: String| OtelImportError::InvalidTimestamp {
        span_id: span.span_id.clone(),
        reason,
    };
    let check = |field: &str, value: IntLike| -> Result<(i128, OffsetDateTime), OtelImportError> {
        let nanos = match value {
            IntLike::Missing => return Err(bad(format!("{field} is missing"))),
            IntLike::Invalid => return Err(bad(format!("{field} is not an integer"))),
            IntLike::Valid(0) => return Err(bad(format!("{field} is 0 (unset)"))),
            IntLike::Valid(n) if n < 0 => return Err(bad(format!("{field} is negative ({n})"))),
            IntLike::Valid(n) => n,
        };
        let time = OffsetDateTime::from_unix_timestamp_nanos(nanos)
            .map_err(|_| bad(format!("{field} is out of range ({nanos})")))?;
        Ok((nanos, time))
    };
    let (start_nanos, start) = check("startTimeUnixNano", span.start)?;
    let (end_nanos, end) = check("endTimeUnixNano", span.end)?;
    if end_nanos < start_nanos {
        return Err(bad(format!(
            "endTimeUnixNano ({end_nanos}) is before startTimeUnixNano ({start_nanos})"
        )));
    }
    Ok(SpanTimes { start, end })
}

/// Number of ancestors of every span within the trace, by span id. Linear in the
/// number of spans; the members of a parent cycle all get depth 0.
pub(crate) fn depths(spans: &[NormalizedSpan]) -> HashMap<&str, usize> {
    let parents: HashMap<&str, &str> = spans
        .iter()
        .map(|s| (s.span_id.as_str(), s.parent_span_id.as_str()))
        .collect();
    let mut depths: HashMap<&str, usize> = HashMap::with_capacity(spans.len());
    for span in spans {
        let mut path: Vec<&str> = Vec::new();
        let mut on_path: HashSet<&str> = HashSet::new();
        let mut current = span.span_id.as_str();
        let mut next = loop {
            if let Some(&known) = depths.get(current) {
                break known + 1;
            }
            if !on_path.insert(current) {
                // A cycle: every span on it gets the same, order-independent depth.
                while let Some(member) = path.pop() {
                    depths.insert(member, 0);
                    if member == current {
                        break;
                    }
                }
                break 1;
            }
            path.push(current);
            match parents.get(current) {
                // An unresolved parent still counts as one ancestor.
                None => {
                    path.pop();
                    break 1;
                }
                Some(&"") => break 0,
                Some(&parent) => current = parent,
            }
        };
        while let Some(id) = path.pop() {
            depths.insert(id, next);
            next += 1;
        }
    }
    depths
}
