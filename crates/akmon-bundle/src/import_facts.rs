//! Facts an OTEL importer records about what it imported and what it knowingly left out.
//!
//! `akmon otel import` writes these into the signed `SessionStart` config object. They are covered
//! by the session head, but they are still the *producer's* statements: a verifier treats every one
//! as optional, untrusted input. Each field is type-checked on its own, bounded, and sanitized; an
//! absent field means nothing was reported, and a field of the wrong type is ignored and listed in
//! [`ImportFacts::ignored_fields`] so that it can be surfaced as a warning. Free-form records (call
//! metadata, structural spans, tool definitions) go through [`crate::json_bounds`].

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::capture::MAX_CAPTURE_LEVEL_CHARS;
use crate::json_bounds::{JsonBudget, MAX_METADATA_KEYS};
use crate::sanitize::sanitize_bounded;

/// Most skipped operation names kept from one config object.
pub const MAX_SKIPPED_OPERATIONS: usize = 100;

/// Most per-call records kept from one config object.
pub const MAX_RECORDED_CALLS: usize = 1000;

/// Most structural-span records, and most tool definitions, kept from one config object.
pub const MAX_STRUCTURAL_RECORDS: usize = 1000;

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

/// Source timing and metadata of one imported call, as reported by the source telemetry.
#[derive(Debug, Clone, PartialEq, Serialize)]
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
    /// Everything else the importer recorded for the call (model, token usage, tool call id,
    /// `content_refs`, `attributes`, ...), at most [`MAX_METADATA_KEYS`] keys. Strings are escaped,
    /// and a value that is too large to repeat in a report appears as
    /// `{"akmon_omitted_bytes": n}`; the config object in the bundle holds the original.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
    /// Metadata keys beyond [`MAX_METADATA_KEYS`], not listed in [`Self::metadata`].
    #[serde(skip_serializing_if = "is_zero")]
    pub metadata_keys_omitted: u64,
}

/// Everything beyond the capture level that the importer recorded in the config object.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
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
    /// Log records of a trace whose spans were not in the input; they were not imported.
    #[serde(skip_serializing_if = "is_zero")]
    pub other_trace_log_records: u64,
    /// Content values that differ from the content recorded for their call, or belong to no call. They
    /// are in the config object (`content_variants`), so they are not an omission.
    #[serde(skip_serializing_if = "is_zero")]
    pub content_variants_total: u64,
    /// Such content values the importer left out because of its recording limit.
    #[serde(skip_serializing_if = "is_zero")]
    pub content_variants_omitted: u64,
    /// Metadata values over the importer's size limit, of which only the size was recorded.
    #[serde(skip_serializing_if = "is_zero")]
    pub oversized_values_omitted: u64,
    /// Attributes and events of the imported calls that the importer did not record, because they are
    /// outside the GenAI conventions (for example `http.*`) or malformed.
    #[serde(skip_serializing_if = "is_zero")]
    pub unrecorded_items: u64,
    /// Number of per-call records in the config object, including any not kept in [`Self::calls`].
    #[serde(skip_serializing_if = "is_zero")]
    pub calls_total: u64,
    /// Per-call source timings (at most [`MAX_RECORDED_CALLS`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<RecordedCall>,
    /// Call records the importer left out because they exceeded its recording limit.
    #[serde(skip_serializing_if = "is_zero")]
    pub calls_omitted: u64,
    /// Structural events the importer left out for the same reason.
    #[serde(skip_serializing_if = "is_zero")]
    pub structural_events_omitted: u64,
    /// Structural spans the importer left out for the same reason.
    #[serde(skip_serializing_if = "is_zero")]
    pub structural_spans_omitted: u64,
    /// Number of structural spans (retrieval, memory, plan) in the config object.
    #[serde(skip_serializing_if = "is_zero")]
    pub structural_spans_total: u64,
    /// Structural spans, bounded and escaped like [`RecordedCall::metadata`] (at most
    /// [`MAX_STRUCTURAL_RECORDS`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub structural_spans: Vec<Value>,
    /// Number of distinct tool definition sets in the config object.
    #[serde(skip_serializing_if = "is_zero")]
    pub tool_definitions_total: u64,
    /// Tool definition sets that calls refer to by `tool_definitions_index`, bounded and escaped
    /// like [`RecordedCall::metadata`] (at most [`MAX_STRUCTURAL_RECORDS`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tool_definitions: Vec<Value>,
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
            || self.other_trace_log_records > 0
            || self.content_variants_omitted > 0
            || self.oversized_values_omitted > 0
            || self.unrecorded_items > 0
            || self.metadata_entries_omitted() > 0
    }

    /// Metadata records of any kind the importer left out because of its recording limits.
    #[must_use]
    pub fn metadata_entries_omitted(&self) -> u64 {
        self.calls_omitted
            .saturating_add(self.structural_events_omitted)
            .saturating_add(self.structural_spans_omitted)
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
    other_trace_log_records: Option<&'a RawValue>,
    #[serde(borrow, default)]
    content_variants: Option<&'a RawValue>,
    #[serde(borrow, default)]
    content_variants_omitted: Option<&'a RawValue>,
    #[serde(borrow, default)]
    oversized_values_omitted: Option<&'a RawValue>,
    #[serde(borrow, default)]
    unrecorded_items: Option<&'a RawValue>,
    #[serde(borrow, default)]
    activity_window: Option<&'a RawValue>,
    #[serde(borrow, default)]
    calls: Option<&'a RawValue>,
    #[serde(borrow, default)]
    calls_omitted: Option<&'a RawValue>,
    #[serde(borrow, default)]
    structural_events_omitted: Option<&'a RawValue>,
    #[serde(borrow, default)]
    structural_spans_omitted: Option<&'a RawValue>,
    #[serde(borrow, default)]
    structural_spans: Option<&'a RawValue>,
    #[serde(borrow, default)]
    tool_definitions: Option<&'a RawValue>,
}

/// An OTEL import config object, parsed defensively.
pub(crate) struct ParsedOtelConfig {
    /// `capture_level`, or `None` when absent, not a string, or longer than any defined level.
    pub(crate) capture_level: Option<String>,
    /// `source_semconv`, or `None` when absent or not a string.
    pub(crate) source_semconv: Option<String>,
    /// The optional facts.
    pub(crate) facts: ImportFacts,
}

/// A JSON array of which only the first `N` well-formed elements are kept; the rest are counted.
/// After `N` malformed elements no more are parsed, because each failed attempt costs time.
struct BoundedList<T, const N: usize> {
    items: Vec<T>,
    total: u64,
    malformed: bool,
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for BoundedList<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ListVisitor<T, const N: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for ListVisitor<T, N> {
            type Value = BoundedList<T, N>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut failed = 0;
                let mut list = BoundedList {
                    items: Vec::new(),
                    total: 0,
                    malformed: false,
                };
                while let Some(raw) = seq.next_element::<&'de RawValue>()? {
                    list.total = list.total.saturating_add(1);
                    if list.items.len() < N && failed < N {
                        match serde_json::from_str(raw.get()) {
                            Ok(item) => list.items.push(item),
                            Err(_) => {
                                list.malformed = true;
                                failed += 1;
                            }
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
    #[serde(deserialize_with = "short_string")]
    operation: String,
    spans: u64,
    #[serde(default)]
    with_content: u64,
}

/// The fields of a call record with a fixed meaning.
#[derive(Deserialize)]
struct WireTiming {
    sequence: u64,
    #[serde(deserialize_with = "short_string")]
    kind: String,
    #[serde(default, deserialize_with = "short_string")]
    span_id: String,
    #[serde(deserialize_with = "short_string")]
    started_at: String,
    #[serde(deserialize_with = "short_string")]
    ended_at: String,
}

/// One `calls[]` element: its fixed fields plus whatever metadata the importer added.
struct WireCall<'a> {
    timing: WireTiming,
    metadata: Vec<(String, &'a RawValue)>,
    metadata_keys: u64,
}

impl<'de> Deserialize<'de> for WireCall<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MetadataVisitor;

        impl<'de> Visitor<'de> for MetadataVisitor {
            type Value = (Vec<(String, &'de RawValue)>, u64);

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let (mut kept, mut total) = (Vec::new(), 0_u64);
                while let Some(key) = map.next_key::<String>()? {
                    let value = map.next_value::<&'de RawValue>()?;
                    if TIMING_FIELDS.contains(&key.as_str()) {
                        continue;
                    }
                    total = total.saturating_add(1);
                    if kept.len() < MAX_METADATA_KEYS {
                        kept.push((key, value));
                    }
                }
                Ok((kept, total))
            }
        }

        let raw = <&'de RawValue>::deserialize(deserializer)?.get();
        let timing = serde_json::from_str(raw).map_err(serde::de::Error::custom)?;
        let (metadata, metadata_keys) = serde_json::Deserializer::from_str(raw)
            .deserialize_map(MetadataVisitor)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            timing,
            metadata,
            metadata_keys,
        })
    }
}

/// The keys [`WireTiming`] reads; everything else in a call record is metadata.
const TIMING_FIELDS: [&str; 5] = ["sequence", "kind", "span_id", "started_at", "ended_at"];

#[derive(Deserialize)]
struct WireWindow {
    #[serde(deserialize_with = "short_string")]
    start: String,
    #[serde(deserialize_with = "short_string")]
    end: String,
}

/// Longest JSON text of a string field. Akmon writes a few dozen bytes.
const MAX_STRING_FIELD_BYTES: usize = 64 * 1024;

/// Reads a string without copying one that is longer than [`MAX_STRING_FIELD_BYTES`].
fn short_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let raw = <&'de RawValue>::deserialize(deserializer)?.get();
    if raw.len() > MAX_STRING_FIELD_BYTES {
        return Err(serde::de::Error::custom("string is too long"));
    }
    serde_json::from_str(raw).map_err(serde::de::Error::custom)
}

/// Whether an object key anywhere in `json` is longer than [`MAX_STRING_FIELD_BYTES`]. Decoding
/// a key copies it, even when the field is then ignored.
fn has_huge_key(json: &[u8]) -> bool {
    let mut at = 0;
    while let Some(start) = json[at..].iter().position(|b| *b == b'"') {
        let text = at + start + 1;
        let mut end = text;
        while let Some(byte) = json.get(end) {
            match byte {
                b'"' => break,
                b'\\' => end += 2,
                _ => end += 1,
            }
        }
        at = (end + 1).min(json.len());
        if end - text > MAX_STRING_FIELD_BYTES
            && json[at..].iter().find(|b| !b.is_ascii_whitespace()) == Some(&b':')
        {
            return true;
        }
    }
    false
}

/// Type-checks one field, recording its name when it is present but malformed.
fn field<'a, T: Deserialize<'a>>(
    raw: Option<&'a RawValue>,
    name: &'static str,
    ignored: &mut Vec<&'static str>,
) -> Option<T> {
    let raw = raw?.get();
    // Decoding a string with an escape copies it, so a huge one is refused first.
    let huge_string = raw.starts_with('"') && raw.len() > MAX_STRING_FIELD_BYTES;
    let parsed = (!huge_string)
        .then(|| serde_json::from_str(raw).ok())
        .flatten();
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

fn recorded_call(wire: WireCall<'_>, budget: &mut JsonBudget) -> Option<RecordedCall> {
    let timing = wire.timing;
    if !matches!(timing.kind.as_str(), "provider_call" | "tool_call") {
        return None;
    }
    parse_window(&timing.started_at, &timing.ended_at)?;
    let kept = wire.metadata.len() as u64;
    Some(RecordedCall {
        sequence: timing.sequence,
        kind: timing.kind,
        span_id: sanitize_bounded(&timing.span_id, MAX_TEXT_CHARS),
        started_at: timing.started_at,
        ended_at: timing.ended_at,
        metadata: wire
            .metadata
            .into_iter()
            .map(|(key, raw)| (sanitize_bounded(&key, MAX_TEXT_CHARS), budget.admit(raw)))
            .collect(),
        metadata_keys_omitted: wire.metadata_keys - kept,
    })
}

/// Reads an array of free-form records: the bounded, escaped records and how many there are.
fn free_form_records(
    raw: Option<&RawValue>,
    name: &'static str,
    budget: &mut JsonBudget,
    ignored: &mut Vec<&'static str>,
) -> (Vec<Value>, u64) {
    let Some(list) = field::<BoundedList<&RawValue, MAX_STRUCTURAL_RECORDS>>(raw, name, ignored)
    else {
        return (Vec::new(), 0);
    };
    let kept = list.items.iter().map(|raw| budget.admit(raw)).collect();
    (kept, list.total)
}

/// Parses `bytes` as an OTEL import config object (`akmon_otel_config == true`); `None` otherwise.
///
/// A config object that repeats one of the recognized keys is ambiguous and is not recognized.
pub(crate) fn parse_otel_config(bytes: &[u8]) -> Option<ParsedOtelConfig> {
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    if has_huge_key(bytes) {
        return None;
    }
    let raw: RawConfig<'_> = serde_json::from_slice(bytes).ok()?;
    if raw.akmon_otel_config?.get() != "true" {
        return None;
    }

    let mut ignored = Vec::new();
    let mut capture_level = field::<String>(raw.capture_level, "capture_level", &mut ignored);
    if capture_level
        .as_ref()
        .is_some_and(|level| level.chars().nth(MAX_CAPTURE_LEVEL_CHARS).is_some())
    {
        capture_level = None;
        ignored.push("capture_level");
    }
    let source_semconv = field::<String>(raw.source_semconv, "source_semconv", &mut ignored);

    let mut count = |value, name| field::<u64>(value, name, &mut ignored).unwrap_or(0);
    let unresolved_parent_spans = count(raw.unresolved_parent_spans, "unresolved_parent_spans");
    let unparseable_content_slots =
        count(raw.unparseable_content_slots, "unparseable_content_slots");
    let referenced_content_slots = count(raw.referenced_content_slots, "referenced_content_slots");
    let unjoined_log_records = count(raw.unjoined_log_records, "unjoined_log_records");
    let other_trace_log_records = count(raw.other_trace_log_records, "other_trace_log_records");
    let content_variants_omitted = count(raw.content_variants_omitted, "content_variants_omitted");
    let oversized_values_omitted = count(raw.oversized_values_omitted, "oversized_values_omitted");
    let unrecorded_items = count(raw.unrecorded_items, "unrecorded_items");
    let calls_omitted = count(raw.calls_omitted, "calls_omitted");
    let structural_events_omitted =
        count(raw.structural_events_omitted, "structural_events_omitted");
    let structural_spans_omitted = count(raw.structural_spans_omitted, "structural_spans_omitted");

    // Only counted: the values are content, and a report does not repeat content.
    let content_variants_total =
        field::<BoundedList<&RawValue, 0>>(raw.content_variants, "content_variants", &mut ignored)
            .map_or(0, |list| list.total);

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
        field::<BoundedList<WireCall<'_>, MAX_RECORDED_CALLS>>(raw.calls, "calls", &mut ignored);
    let calls_total = recorded.as_ref().map_or(0, |list| list.total);
    let mut calls = Vec::new();
    let mut budget = JsonBudget::default();
    if let Some(list) = recorded {
        let parsed = list.items.len();
        calls = list
            .items
            .into_iter()
            .filter_map(|wire| recorded_call(wire, &mut budget))
            .collect();
        if list.malformed || calls.len() != parsed {
            ignored.push("calls[]");
        }
    }

    let (structural_spans, structural_spans_total) = free_form_records(
        raw.structural_spans,
        "structural_spans",
        &mut budget,
        &mut ignored,
    );
    let (tool_definitions, tool_definitions_total) = free_form_records(
        raw.tool_definitions,
        "tool_definitions",
        &mut budget,
        &mut ignored,
    );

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
            other_trace_log_records,
            content_variants_total,
            content_variants_omitted,
            oversized_values_omitted,
            unrecorded_items,
            calls_total,
            calls,
            calls_omitted,
            structural_events_omitted,
            structural_spans_omitted,
            structural_spans_total,
            structural_spans,
            tool_definitions_total,
            tool_definitions,
            activity_window,
            ignored_fields: ignored,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decoding would copy the string or key, which can fill most of the archive.
    #[test]
    fn huge_strings_and_keys_are_not_decoded() {
        let huge = "k".repeat(MAX_STRING_FIELD_BYTES + 1);
        let parse = |rest: &str| {
            parse_otel_config(format!("{{\"akmon_otel_config\":true,{rest}}}").as_bytes())
        };
        assert!(parse(&format!("\"{huge}\" : 1")).is_none());
        assert!(parse(&format!("\"calls\":[{{\"\\\"{huge}\":1}}]")).is_none());
        // Long values, such as recorded content, are fine.
        assert!(parse(&format!("\"content_variants\":[\"{huge}\"],\"x\":1")).is_some());
        let skipped = |name: &str| {
            parse(&format!(
                "\"skipped_operations\":[{{\"operation\":\"{name}\",\"spans\":1}}]"
            ))
            .expect("config")
            .facts
            .skipped_operations
            .len()
        };
        assert_eq!((skipped("a"), skipped(&huge)), (1, 0));
    }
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
    fn t_variants_are_counted_and_each_omitted_count_is_an_omission() {
        let variants = json!([{"key": "a", "value": "x"}, {"key": "b", "value": 1}]);
        let facts = parse(&json!({"akmon_otel_config": true, "content_variants": variants})).facts;
        assert_eq!(facts.content_variants_total, 2);
        assert!(!facts.has_omissions(), "recorded content is not missing");
        for name in [
            "other_trace_log_records",
            "content_variants_omitted",
            "oversized_values_omitted",
            "unrecorded_items",
        ] {
            let facts = parse(&json!({"akmon_otel_config": true, name: 3})).facts;
            assert!(facts.ignored_fields.is_empty(), "{facts:?}");
            assert!(facts.has_omissions(), "{name}");
            assert_eq!(serde_json::to_value(&facts).expect("json")[name], 3);
        }
        let facts = parse(&json!({"akmon_otel_config": true, "content_variants": 7})).facts;
        assert_eq!(facts.ignored_fields, ["content_variants"]);
    }

    #[test]
    fn t_call_metadata_and_extra_importer_keys_are_carried() {
        let parsed = parse(&json!({
            "akmon_otel_config": true,
            "calls": [{
                "sequence": 4, "kind": "tool_call", "span_id": "aa",
                "started_at": "2025-05-23T11:33:20Z", "ended_at": "2025-05-23T11:33:21Z",
                "tool": "search\u{1b}[31m", "input_tokens": 31,
                "merged_span_ids": ["bb"], "tool_definitions_index": 0,
                "content_refs": {"gen_ai.input.messages_ref": "s3://b/k"},
                "attributes": {"akmon_omitted_bytes": 300_000},
                "big": "y".repeat(100_000),
            }],
            "structural_spans": [{"span_id": "cc", "operation": "retrieval"}],
            "tool_definitions": [[{"name": "search"}]],
            "calls_omitted": 2, "structural_events_omitted": 3, "structural_spans_omitted": 4,
        }));
        let facts = parsed.facts;
        assert!(facts.ignored_fields.is_empty(), "{facts:?}");
        let metadata = &facts.calls[0].metadata;
        assert_eq!(metadata["tool"], json!("search\\x1b[31m"));
        assert_eq!(metadata["input_tokens"], json!(31));
        assert_eq!(metadata["merged_span_ids"], json!(["bb"]));
        assert_eq!(
            metadata["content_refs"]["gen_ai.input.messages_ref"],
            json!("s3://b/k")
        );
        assert_eq!(
            metadata["attributes"],
            json!({"akmon_omitted_bytes": 300_000})
        );
        assert_eq!(metadata["big"], json!({"akmon_omitted_bytes": 100_002}));
        assert!(!metadata.contains_key("sequence"));
        assert_eq!(facts.structural_spans[0]["operation"], json!("retrieval"));
        assert_eq!(facts.tool_definitions_total, 1);
        assert_eq!(facts.metadata_entries_omitted(), 9);
        assert!(facts.has_omissions());
    }

    #[test]
    fn t_call_metadata_is_bounded_in_total() {
        let call = |i: usize| {
            let mut call = json!({
                "sequence": i, "kind": "provider_call",
                "started_at": "2025-05-23T11:33:20Z", "ended_at": "2025-05-23T11:33:21Z",
            });
            for key in 0..MAX_METADATA_KEYS + 10 {
                call[format!("k{key:03}")] = json!("z".repeat(1000));
            }
            call
        };
        let calls: Vec<_> = (0..200).map(call).collect();
        let facts = parse(&json!({"akmon_otel_config": true, "calls": calls})).facts;
        assert_eq!(facts.calls.len(), 200);
        assert_eq!(facts.calls[0].metadata.len(), MAX_METADATA_KEYS);
        assert_eq!(facts.calls[0].metadata_keys_omitted, 10);
        let size = serde_json::to_vec(&facts).expect("json").len();
        assert!(size < 3_000_000, "{size}");
    }

    #[test]
    fn t_an_overlong_capture_level_is_ignored() {
        let parsed =
            parse(&json!({"akmon_otel_config": true, "capture_level": "A".repeat(1_000_000)}));
        assert!(parsed.capture_level.is_none());
        assert_eq!(parsed.facts.ignored_fields, ["capture_level"]);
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
