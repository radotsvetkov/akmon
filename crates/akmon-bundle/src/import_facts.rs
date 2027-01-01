//! Facts an OTEL importer records about what it imported and what it knowingly left out.
//!
//! `akmon otel import` writes these into the signed `SessionStart` config object. They are covered
//! by the session head, but they are still the *producer's* statements: a verifier treats every one
//! as optional, untrusted input. Each field is type-checked on its own, bounded, and sanitized; an
//! absent field means nothing was reported, and a field of the wrong type is ignored and listed in
//! [`ImportFacts::ignored_fields`] so that it can be surfaced as a warning.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{DeserializeOwned, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::sanitize::sanitize_bounded;

/// Most skipped operation names kept from one config object.
pub const MAX_SKIPPED_OPERATIONS: usize = 100;

/// Most per-call records kept from one config object.
pub const MAX_RECORDED_CALLS: usize = 1000;

/// Longest producer-supplied string kept (in characters, before escaping).
const MAX_TEXT_CHARS: usize = 200;

/// One GenAI operation the importer saw but does not import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedOperation {
    /// Operation name as reported by the source telemetry (bounded and escaped).
    pub operation: String,
    /// Spans with this operation that were not imported.
    pub spans: u64,
    /// How many of those spans carried message content.
    pub with_content: u64,
}

/// Counts the source SDK or exporter reported as dropped before export.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedCounts {
    /// Dropped span attributes.
    #[serde(default)]
    pub attributes: u64,
    /// Dropped span events.
    #[serde(default)]
    pub events: u64,
}

impl DroppedCounts {
    /// True when nothing was reported as dropped.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attributes == 0 && self.events == 0
    }
}

/// Source timing of one imported call, as reported by the source telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordedCall {
    /// Event sequence the record refers to.
    pub sequence: u64,
    /// `provider_call` or `tool_call`.
    pub kind: String,
    /// Source span id (bounded and escaped).
    pub span_id: String,
    /// Source span start, RFC 3339.
    pub started_at: String,
    /// Source span end, RFC 3339.
    pub ended_at: String,
}

/// Everything beyond the capture level that the importer recorded in the config object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ImportFacts {
    /// Operations that were present in the trace but not imported (at most
    /// [`MAX_SKIPPED_OPERATIONS`]; see [`Self::skipped_operations_total`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_operations: Vec<SkippedOperation>,
    /// Number of skipped operations the config object lists, including any not kept here.
    #[serde(skip_serializing_if = "is_zero")]
    pub skipped_operations_total: u64,
    /// Spans naming a parent span that is not in the trace.
    #[serde(skip_serializing_if = "is_zero")]
    pub unresolved_parent_spans: u64,
    /// Attributes and events the source reported as dropped.
    #[serde(skip_serializing_if = "DroppedCounts::is_empty")]
    pub dropped: DroppedCounts,
    /// Content slots present in the source but not parseable.
    #[serde(skip_serializing_if = "is_zero")]
    pub unparseable_content_slots: u64,
    /// Content slots that only reference content stored elsewhere (`gen_ai.*_ref` URIs).
    #[serde(skip_serializing_if = "is_zero")]
    pub referenced_content_slots: u64,
    /// Log records that could not be joined to a span.
    #[serde(skip_serializing_if = "is_zero")]
    pub unjoined_log_records: u64,
    /// Number of per-call records in the config object, including any not kept in [`Self::calls`].
    #[serde(skip_serializing_if = "is_zero")]
    pub calls_total: u64,
    /// Per-call source timings (at most [`MAX_RECORDED_CALLS`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<RecordedCall>,
    /// Earliest source span start and latest source span end, when reported and well-formed. The
    /// report exposes it at top level, so it is not repeated here in JSON.
    #[serde(skip)]
    pub activity_window: Option<(OffsetDateTime, OffsetDateTime)>,
    /// Names of fields that were present but not of the expected type, and therefore ignored.
    #[serde(skip)]
    pub ignored_fields: Vec<&'static str>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl ImportFacts {
    /// True when the source or the importer reported leaving something out.
    #[must_use]
    pub fn has_omissions(&self) -> bool {
        self.skipped_operations_total > 0
            || self.unresolved_parent_spans > 0
            || !self.dropped.is_empty()
            || self.unparseable_content_slots > 0
            || self.referenced_content_slots > 0
            || self.unjoined_log_records > 0
    }
}

/// The recognized top-level config fields, each left unparsed. Unknown fields are skipped without
/// being materialized.
#[derive(Deserialize)]
struct RawConfig<'a> {
    #[serde(borrow, default)]
    akmon_otel_config: Option<&'a RawValue>,
    #[serde(borrow, default)]
    capture_level: Option<&'a RawValue>,
    #[serde(borrow, default)]
    source_semconv: Option<&'a RawValue>,
    #[serde(borrow, default)]
    skipped_operations: Option<&'a RawValue>,
    #[serde(borrow, default)]
    unresolved_parent_spans: Option<&'a RawValue>,
    #[serde(borrow, default)]
    dropped: Option<&'a RawValue>,
    #[serde(borrow, default)]
    unparseable_content_slots: Option<&'a RawValue>,
    #[serde(borrow, default)]
    referenced_content_slots: Option<&'a RawValue>,
    #[serde(borrow, default)]
    unjoined_log_records: Option<&'a RawValue>,
    #[serde(borrow, default)]
    activity_window: Option<&'a RawValue>,
    #[serde(borrow, default)]
    calls: Option<&'a RawValue>,
}

/// An OTEL import config object, parsed defensively.
pub(crate) struct ParsedOtelConfig {
    /// `capture_level`, or `None` when absent or not a string.
    pub(crate) capture_level: Option<String>,
    /// `source_semconv`, or `None` when absent or not a string.
    pub(crate) source_semconv: Option<String>,
    /// The optional facts.
    pub(crate) facts: ImportFacts,
}

/// A JSON array of which only the first `N` well-formed elements are kept; the rest are counted.
struct BoundedList<T, const N: usize> {
    items: Vec<T>,
    total: u64,
    malformed: bool,
}

impl<'de, T: DeserializeOwned, const N: usize> Deserialize<'de> for BoundedList<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ListVisitor<T, const N: usize>(PhantomData<T>);

        impl<'de, T: DeserializeOwned, const N: usize> Visitor<'de> for ListVisitor<T, N> {
            type Value = BoundedList<T, N>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut list = BoundedList {
                    items: Vec::new(),
                    total: 0,
                    malformed: false,
                };
                while let Some(raw) = seq.next_element::<&'de RawValue>()? {
                    list.total = list.total.saturating_add(1);
                    if list.items.len() < N {
                        match serde_json::from_str(raw.get()) {
                            Ok(item) => list.items.push(item),
                            Err(_) => list.malformed = true,
                        }
                    }
                }
                Ok(list)
            }
        }

        deserializer.deserialize_seq(ListVisitor::<T, N>(PhantomData))
    }
}

#[derive(Deserialize)]
struct WireSkipped {
    operation: String,
    spans: u64,
    #[serde(default)]
    with_content: u64,
}

#[derive(Deserialize)]
struct WireCall {
    sequence: u64,
    kind: String,
    #[serde(default)]
    span_id: String,
    started_at: String,
    ended_at: String,
}

#[derive(Deserialize)]
struct WireWindow {
    start: String,
    end: String,
}

/// Type-checks one field, recording its name when it is present but malformed.
fn field<'a, T: Deserialize<'a>>(
    raw: Option<&'a RawValue>,
    name: &'static str,
    ignored: &mut Vec<&'static str>,
) -> Option<T> {
    let parsed = serde_json::from_str(raw?.get()).ok();
    if parsed.is_none() {
        ignored.push(name);
    }
    parsed
}

/// Parses an RFC 3339 window whose end is not before its start.
fn parse_window(start: &str, end: &str) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let start = OffsetDateTime::parse(start, &Rfc3339).ok()?;
    let end = OffsetDateTime::parse(end, &Rfc3339).ok()?;
    (start <= end).then_some((start, end))
}

fn recorded_call(wire: WireCall) -> Option<RecordedCall> {
    if !matches!(wire.kind.as_str(), "provider_call" | "tool_call") {
        return None;
    }
    parse_window(&wire.started_at, &wire.ended_at)?;
    Some(RecordedCall {
        sequence: wire.sequence,
        kind: wire.kind,
        span_id: sanitize_bounded(&wire.span_id, MAX_TEXT_CHARS),
        started_at: wire.started_at,
        ended_at: wire.ended_at,
    })
}

/// Parses `bytes` as an OTEL import config object (`akmon_otel_config == true`); `None` otherwise.
///
/// A config object that repeats one of the recognized keys is ambiguous and is not recognized.
pub(crate) fn parse_otel_config(bytes: &[u8]) -> Option<ParsedOtelConfig> {
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let raw: RawConfig<'_> = serde_json::from_slice(bytes).ok()?;
    if raw.akmon_otel_config?.get() != "true" {
        return None;
    }

    let mut ignored = Vec::new();
    let capture_level = field::<String>(raw.capture_level, "capture_level", &mut ignored);
    let source_semconv = field::<String>(raw.source_semconv, "source_semconv", &mut ignored);

    let mut count = |value, name| field::<u64>(value, name, &mut ignored).unwrap_or(0);
    let unresolved_parent_spans = count(raw.unresolved_parent_spans, "unresolved_parent_spans");
    let unparseable_content_slots =
        count(raw.unparseable_content_slots, "unparseable_content_slots");
    let referenced_content_slots = count(raw.referenced_content_slots, "referenced_content_slots");
    let unjoined_log_records = count(raw.unjoined_log_records, "unjoined_log_records");

    let dropped = field::<DroppedCounts>(raw.dropped, "dropped", &mut ignored).unwrap_or_default();

    let skipped = field::<BoundedList<WireSkipped, MAX_SKIPPED_OPERATIONS>>(
        raw.skipped_operations,
        "skipped_operations",
        &mut ignored,
    );
    if skipped.as_ref().is_some_and(|list| list.malformed) {
        ignored.push("skipped_operations[]");
    }
    let skipped_operations_total = skipped.as_ref().map_or(0, |list| list.total);
    let skipped_operations = skipped.map_or_else(Vec::new, |list| {
        list.items
            .into_iter()
            .map(|op| SkippedOperation {
                operation: sanitize_bounded(&op.operation, MAX_TEXT_CHARS),
                spans: op.spans,
                with_content: op.with_content,
            })
            .collect()
    });

    let recorded =
        field::<BoundedList<WireCall, MAX_RECORDED_CALLS>>(raw.calls, "calls", &mut ignored);
    let calls_total = recorded.as_ref().map_or(0, |list| list.total);
    let mut calls = Vec::new();
    if let Some(list) = recorded {
        let parsed = list.items.len();
        calls = list.items.into_iter().filter_map(recorded_call).collect();
        if list.malformed || calls.len() != parsed {
            ignored.push("calls[]");
        }
    }

    let window = field::<WireWindow>(raw.activity_window, "activity_window", &mut ignored);
    let activity_window = window.and_then(|w| {
        let parsed = parse_window(&w.start, &w.end);
        if parsed.is_none() {
            ignored.push("activity_window");
        }
        parsed
    });

    Some(ParsedOtelConfig {
        capture_level,
        source_semconv,
        facts: ImportFacts {
            skipped_operations,
            skipped_operations_total,
            unresolved_parent_spans,
            dropped,
            unparseable_content_slots,
            referenced_content_slots,
            unjoined_log_records,
            calls_total,
            calls,
            activity_window,
            ignored_fields: ignored,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(value: &serde_json::Value) -> ParsedOtelConfig {
        parse_otel_config(&serde_json::to_vec(value).expect("json")).expect("otel config")
    }

    #[test]
    fn t_all_contract_fields_are_read() {
        let parsed = parse(&json!({
            "akmon_otel_config": true,
            "capture_level": "partial",
            "skipped_operations": [{"operation": "create_agent", "spans": 3, "with_content": 1}],
            "unresolved_parent_spans": 2,
            "dropped": {"attributes": 4, "events": 5},
            "unparseable_content_slots": 6,
            "referenced_content_slots": 7,
            "unjoined_log_records": 8,
            "activity_window": {"start": "2025-05-23T11:33:20Z", "end": "2025-05-23T11:33:25.5Z"},
            "calls": [{
                "sequence": 1, "kind": "tool_call", "span_id": "00f067aa0ba902b7",
                "started_at": "2025-05-23T11:33:20Z", "ended_at": "2025-05-23T11:33:21Z",
                "tool_name": "search"
            }],
        }));
        let facts = parsed.facts;
        assert!(facts.ignored_fields.is_empty(), "{facts:?}");
        assert!(facts.has_omissions());
        assert_eq!(facts.skipped_operations[0].operation, "create_agent");
        assert_eq!(facts.skipped_operations[0].with_content, 1);
        assert_eq!(facts.unresolved_parent_spans, 2);
        assert_eq!(facts.dropped.attributes, 4);
        assert_eq!(facts.dropped.events, 5);
        assert_eq!(facts.unparseable_content_slots, 6);
        assert_eq!(facts.referenced_content_slots, 7);
        assert_eq!(facts.unjoined_log_records, 8);
        assert_eq!(facts.calls[0].kind, "tool_call");
        assert!(facts.activity_window.is_some());
    }

    #[test]
    fn t_absent_fields_report_nothing() {
        let parsed = parse(&json!({"akmon_otel_config": true, "capture_level": "full"}));
        assert_eq!(parsed.facts, ImportFacts::default());
        assert!(!parsed.facts.has_omissions());
    }

    #[test]
    fn t_wrong_types_are_ignored_and_named() {
        let parsed = parse(&json!({
            "akmon_otel_config": true,
            "capture_level": 7,
            "skipped_operations": [{"operation": 1}, {"operation": "ok", "spans": 1}],
            "unresolved_parent_spans": -1,
            "dropped": "lots",
            "unparseable_content_slots": 1.5,
            "activity_window": {"start": "2026-01-02T00:00:00Z", "end": "2026-01-01T00:00:00Z"},
            "calls": [{"sequence": 1, "kind": "evil", "started_at": "x", "ended_at": "y"}],
        }));
        assert!(parsed.capture_level.is_none());
        let facts = parsed.facts;
        assert_eq!(facts.unresolved_parent_spans, 0);
        assert!(facts.activity_window.is_none());
        assert!(facts.calls.is_empty());
        assert_eq!(facts.skipped_operations.len(), 1);
        for name in [
            "capture_level",
            "skipped_operations[]",
            "unresolved_parent_spans",
            "dropped",
            "unparseable_content_slots",
            "activity_window",
            "calls[]",
        ] {
            assert!(
                facts.ignored_fields.contains(&name),
                "{name}: {:?}",
                facts.ignored_fields
            );
        }
    }

    #[test]
    fn t_lists_and_strings_are_bounded_and_escaped() {
        let ops: Vec<_> = (0..MAX_SKIPPED_OPERATIONS + 50)
            .map(|i| json!({"operation": format!("\u{1b}[31m{i}{}", "x".repeat(5000)), "spans": 1}))
            .collect();
        let facts = parse(&json!({"akmon_otel_config": true, "skipped_operations": ops})).facts;
        assert_eq!(facts.skipped_operations.len(), MAX_SKIPPED_OPERATIONS);
        assert_eq!(facts.skipped_operations_total, 150);
        let first = &facts.skipped_operations[0].operation;
        assert!(!first.contains('\u{1b}'), "{first}");
        assert!(first.len() < 1000, "{}", first.len());
    }

    #[test]
    fn t_non_otel_objects_are_not_recognized() {
        assert!(parse_otel_config(b"[true]").is_none());
        assert!(parse_otel_config(br#"{"akmon_otel_config":"true"}"#).is_none());
        assert!(parse_otel_config(br#"{"model":"x"}"#).is_none());
        // A repeated key is ambiguous: two readers could disagree on the value.
        assert!(
            parse_otel_config(
                br#"{"akmon_otel_config":true,"capture_level":"structural","capture_level":"full"}"#
            )
            .is_none()
        );
    }
}
