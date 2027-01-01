//! OTLP/JSON trace types and a typed attribute normalization layer (F7).
//!
//! These types model the subset of the OTLP `ExportTraceServiceRequest` JSON
//! shape that Akmon needs to map GenAI spans into AGEF events. They follow the
//! OTLP/JSON (protobuf JSON mapping) rules leniently but explicitly (OTEL-4):
//!
//! - 64-bit integers (`intValue`, `startTimeUnixNano`, `endTimeUnixNano`) are
//!   accepted either as JSON strings or as JSON numbers;
//! - `doubleValue` accepts JSON numbers, numeric strings, and the proto-JSON
//!   spellings `"NaN"`, `"Infinity"`, `"-Infinity"`;
//! - `bytesValue` (base64) is accepted;
//! - an empty `AnyValue` (`{}`) or a JSON `null` value is accepted as "no value".
//!
//! A malformed scalar inside one attribute (for example a non-numeric
//! `intValue`) degrades that one value to [`AnyValue::Invalid`] instead of
//! failing the whole import, so one odd attribute on an unrelated span cannot
//! reject an otherwise valid trace.
//!
//! The input may be one document or several (JSON Lines, as the Collector file
//! exporter writes them), and each document may carry `resourceSpans`,
//! `resourceLogs` or both. All documents are merged before trace selection.

use crate::error::OtelImportError;
use crate::logs::{NormalizedLog, ResourceLogs, normalize_logs};
use crate::value::{AnyValue, IntLike, KeyValue};
use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

/// One OTLP/JSON document: an `ExportTraceServiceRequest`, an
/// `ExportLogsServiceRequest`, or a file holding both.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OtlpDocument {
    #[serde(default)]
    resource_spans: Vec<ResourceSpans>,
    #[serde(default)]
    resource_logs: Vec<ResourceLogs>,
}

/// One resource and its scoped span batches.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpans {
    #[serde(default)]
    scope_spans: Vec<ScopeSpans>,
    /// Producer-declared semconv schema URL for the resource.
    #[serde(default)]
    schema_url: Option<String>,
}

/// One instrumentation scope and its spans.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScopeSpans {
    #[serde(default)]
    spans: Vec<Span>,
    /// Producer-declared semconv schema URL for the scope.
    #[serde(default)]
    schema_url: Option<String>,
}

/// A single OTLP span.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Span {
    #[serde(default)]
    trace_id: String,
    #[serde(default)]
    span_id: String,
    #[serde(default)]
    parent_span_id: String,
    #[serde(default)]
    start_time_unix_nano: IntLike,
    #[serde(default)]
    end_time_unix_nano: IntLike,
    #[serde(default)]
    attributes: Vec<KeyValue>,
    #[serde(default)]
    events: Vec<SpanEvent>,
    #[serde(default)]
    status: Option<Status>,
    /// Attributes the producer's SDK dropped (attribute limits).
    #[serde(default)]
    dropped_attributes_count: IntLike,
    /// Events the producer's SDK dropped (event limits).
    #[serde(default)]
    dropped_events_count: IntLike,
}

/// OTLP span status.
#[derive(Debug, Deserialize)]
struct Status {
    #[serde(default)]
    code: StatusCode,
    #[serde(default)]
    message: Option<String>,
}

/// A timestamped span event.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpanEvent {
    #[serde(default)]
    name: String,
    #[serde(default)]
    attributes: Vec<KeyValue>,
    #[serde(default)]
    dropped_attributes_count: IntLike,
}

/// An OTLP status code given as an integer or as its enum name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StatusCode(i64);

impl<'de> Deserialize<'de> for StatusCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = StatusCode;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an OTLP status code (integer or STATUS_CODE_* name)")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<StatusCode, E> {
                Ok(StatusCode(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<StatusCode, E> {
                Ok(StatusCode(i64::try_from(v).unwrap_or(-1)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<StatusCode, E> {
                Ok(StatusCode(match v {
                    "STATUS_CODE_UNSET" => 0,
                    "STATUS_CODE_OK" => 1,
                    "STATUS_CODE_ERROR" => 2,
                    other => other.parse::<i64>().unwrap_or(-1),
                }))
            }
            fn visit_unit<E: de::Error>(self) -> Result<StatusCode, E> {
                Ok(StatusCode(0))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Normalized span status (OTEL-5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SpanStatus {
    /// True when the span status code is ERROR (2).
    pub(crate) is_error: bool,
    /// The status message, when present and non-empty.
    pub(crate) message: Option<String>,
}

/// A span with its attributes flattened into a sorted, typed map (F7).
#[derive(Debug, Clone)]
pub(crate) struct NormalizedSpan {
    /// Source span identifier.
    pub(crate) span_id: String,
    /// Source parent span identifier (empty for root spans).
    pub(crate) parent_span_id: String,
    /// Source trace identifier.
    pub(crate) trace_id: String,
    /// Start time in unix nanoseconds as transported.
    pub(crate) start: IntLike,
    /// End time in unix nanoseconds as transported.
    pub(crate) end: IntLike,
    /// Span status.
    pub(crate) status: SpanStatus,
    /// Flattened attribute map keyed by attribute name.
    pub(crate) attributes: BTreeMap<String, AnyValue>,
    /// Further, different values of keys in `attributes`.
    pub(crate) shadowed: Vec<(String, AnyValue)>,
    /// Span events in OTLP source order.
    pub(crate) events: Vec<NormalizedEvent>,
    /// Attributes the producer reported as dropped on the span itself.
    pub(crate) dropped_attributes: u64,
    /// Events the producer reported as dropped.
    pub(crate) dropped_events: u64,
    /// Producer-declared schema URLs of the span's resource and scope.
    pub(crate) schema_urls: Arc<[String]>,
}

/// A span event with its attributes flattened into a sorted, typed map.
#[derive(Debug, Clone)]
pub(crate) struct NormalizedEvent {
    /// Event name.
    pub(crate) name: String,
    /// Flattened event-attribute map keyed by attribute name.
    pub(crate) attributes: BTreeMap<String, AnyValue>,
    /// Further, different values of keys in `attributes`.
    pub(crate) shadowed: Vec<(String, AnyValue)>,
    /// Attributes the producer reported as dropped on the event.
    pub(crate) dropped_attributes: u64,
    /// True when the event was joined from an OTLP log record.
    pub(crate) from_log: bool,
}

impl NormalizedEvent {
    /// Reads a string-typed event attribute by key.
    #[must_use]
    pub(crate) fn attr_str(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).and_then(AnyValue::as_str)
    }

    /// Reads an integer-typed event attribute by key.
    #[must_use]
    pub(crate) fn attr_i64(&self, key: &str) -> Option<i64> {
        self.attributes.get(key).and_then(AnyValue::as_i64)
    }

    /// Converts all event attributes into a JSON object (sorted by key).
    #[must_use]
    pub(crate) fn attributes_json(&self) -> Map<String, Value> {
        self.attributes
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect()
    }
}

impl NormalizedSpan {
    /// True when two spans carry the same evidence: every parsed field except the
    /// declared schema URLs and the dropped counts, which may legitimately differ
    /// between two exports of one span.
    #[must_use]
    pub(crate) fn same_evidence(&self, other: &Self) -> bool {
        self.span_id == other.span_id
            && self.parent_span_id == other.parent_span_id
            && self.trace_id == other.trace_id
            && self.start == other.start
            && self.end == other.end
            && self.status == other.status
            && self.attributes == other.attributes
            && self.shadowed == other.shadowed
            && self.events.len() == other.events.len()
            && self.events.iter().zip(&other.events).all(|(a, b)| {
                a.name == b.name && a.attributes == b.attributes && a.shadowed == b.shadowed
            })
    }

    /// Reads a string-typed attribute by key.
    #[must_use]
    pub(crate) fn attr_str(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).and_then(AnyValue::as_str)
    }

    /// Iterates over this span's events whose name equals `name`, in source order.
    pub(crate) fn events_named<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = &'a NormalizedEvent> {
        self.events.iter().filter(move |e| e.name == name)
    }
}

/// A parsed, normalized input file.
#[derive(Debug)]
pub(crate) struct ParsedTrace {
    /// Every span, flattened across documents and batches, in source order.
    pub(crate) spans: Vec<NormalizedSpan>,
    /// Every GenAI log record, in source order (not yet joined to spans).
    pub(crate) logs: Vec<NormalizedLog>,
}

/// Parses one or more OTLP/JSON documents and flattens their spans and GenAI log
/// records.
///
/// Values are moved (not cloned) out of the deserialized documents (OTEL-9).
///
/// # Errors
///
/// Returns [`OtelImportError::Parse`] when the input is empty or any document in
/// it is not valid OTLP/JSON.
pub(crate) fn parse_and_normalize(trace_json: &[u8]) -> Result<ParsedTrace, OtelImportError> {
    let mut spans = Vec::new();
    let mut logs = Vec::new();
    let mut documents = 0_usize;
    for document in serde_json::Deserializer::from_slice(trace_json).into_iter::<OtlpDocument>() {
        documents += 1;
        let document = document.map_err(|err| {
            OtelImportError::Parse(format!(
                "document {documents}: {} (expected OTLP/JSON: one document, or JSON Lines \
                 with one complete document per line)",
                bounded(&err.to_string())
            ))
        })?;
        for resource_spans in document.resource_spans {
            let resource_url = declared(resource_spans.schema_url);
            for scope_spans in resource_spans.scope_spans {
                let urls: Arc<[String]> = resource_url
                    .iter()
                    .cloned()
                    .chain(declared(scope_spans.schema_url))
                    .collect();
                spans.extend(
                    scope_spans
                        .spans
                        .into_iter()
                        .map(|span| normalize_span(span, Arc::clone(&urls))),
                );
            }
        }
        normalize_logs(document.resource_logs, &mut logs);
    }
    if documents == 0 {
        return Err(OtelImportError::Parse("the input is empty".to_owned()));
    }
    Ok(ParsedTrace { spans, logs })
}

/// A parser error, which can quote a value of any length.
fn bounded(err: &str) -> String {
    const MAX: usize = 300;
    if err.chars().count() <= MAX {
        return err.to_owned();
    }
    format!("{:?}...", err.chars().take(MAX).collect::<String>())
}

/// A schema URL, when the producer declared a non-blank one.
fn declared(url: Option<String>) -> Option<String> {
    url.filter(|u| !u.trim().is_empty())
}

/// Attributes by key, and the further values of repeated keys.
pub(crate) type Flattened = (BTreeMap<String, AnyValue>, Vec<(String, AnyValue)>);

/// Flattens attributes into a map. Keys must be unique in OTLP; when a producer
/// repeats one, the last value counts and the other ones are returned next to the
/// map, so that they are not lost.
pub(crate) fn flatten(attributes: Vec<KeyValue>) -> Flattened {
    let mut map = BTreeMap::new();
    let mut shadowed = Vec::new();
    for KeyValue { key, value } in attributes {
        add_attribute(&mut map, &mut shadowed, key, value, true);
    }
    (map, shadowed)
}

/// Adds one attribute. A value already there is replaced when `replace` is set, and
/// whichever of two different values loses goes to `shadowed`. No value (`{}`) never
/// wins over a value.
pub(crate) fn add_attribute(
    map: &mut BTreeMap<String, AnyValue>,
    shadowed: &mut Vec<(String, AnyValue)>,
    key: String,
    value: AnyValue,
    replace: bool,
) {
    let Some(present) = map.get_mut(&key) else {
        map.insert(key, value);
        return;
    };
    if value == AnyValue::Empty || *present == value {
        return;
    }
    if *present == AnyValue::Empty {
        *present = value;
    } else if replace {
        shadowed.push((key, std::mem::replace(present, value)));
    } else {
        shadowed.push((key, value));
    }
}

/// A dropped-items counter as `u64` (absent or malformed counts as zero).
pub(crate) fn dropped_count(count: IntLike) -> u64 {
    match count {
        IntLike::Valid(n) => u64::try_from(n).unwrap_or(0),
        IntLike::Missing | IntLike::Invalid => 0,
    }
}

/// Normalizes a trace or span id: hex ids become lowercase, and the all-zero id
/// (invalid in OpenTelemetry, meaning "none") becomes empty. Ids in any other
/// encoding are kept verbatim.
pub(crate) fn normalize_id(id: String) -> String {
    if !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return id;
    }
    if matches!(id.len(), 16 | 32) && id.bytes().all(|b| b == b'0') {
        return String::new();
    }
    id.to_ascii_lowercase()
}

/// Flattens one [`Span`] into a [`NormalizedSpan`], moving its values.
fn normalize_span(span: Span, schema_urls: Arc<[String]>) -> NormalizedSpan {
    let status = span
        .status
        .map_or_else(SpanStatus::default, |s| SpanStatus {
            is_error: s.code.0 == 2,
            message: s.message.filter(|m| !m.trim().is_empty()),
        });
    let events = span
        .events
        .into_iter()
        .map(|event| {
            let (attributes, shadowed) = flatten(event.attributes);
            NormalizedEvent {
                name: event.name,
                attributes,
                shadowed,
                dropped_attributes: dropped_count(event.dropped_attributes_count),
                from_log: false,
            }
        })
        .collect();
    let (attributes, shadowed) = flatten(span.attributes);
    NormalizedSpan {
        span_id: normalize_id(span.span_id),
        parent_span_id: normalize_id(span.parent_span_id),
        trace_id: normalize_id(span.trace_id),
        start: span.start_time_unix_nano,
        end: span.end_time_unix_nano,
        status,
        attributes,
        shadowed,
        events,
        dropped_attributes: dropped_count(span.dropped_attributes_count),
        dropped_events: dropped_count(span.dropped_events_count),
        schema_urls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one_span(span_json: &str) -> NormalizedSpan {
        let json = format!(r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{span_json}]}}]}}]}}"#);
        let mut parsed = parse_and_normalize(json.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        parsed.spans.remove(0)
    }

    fn attr(span: &NormalizedSpan, key: &str) -> AnyValue {
        span.attributes
            .get(key)
            .cloned()
            .unwrap_or(AnyValue::Invalid)
    }

    #[test]
    fn int_value_accepts_string_and_number() {
        let s = one_span(
            r#"{"attributes":[{"key":"a","value":{"intValue":"512"}},{"key":"b","value":{"intValue":31}}]}"#,
        );
        assert_eq!(attr(&s, "a"), AnyValue::Int(512));
        assert_eq!(attr(&s, "b"), AnyValue::Int(31));
        assert_eq!(attr(&s, "a").as_f64(), Some(512.0));
    }

    #[test]
    fn timestamps_accept_string_and_number() {
        let s = one_span(
            r#"{"startTimeUnixNano":1748000000000000000,"endTimeUnixNano":"1748000001000000000"}"#,
        );
        assert_eq!(s.start, IntLike::Valid(1_748_000_000_000_000_000));
        assert_eq!(s.end, IntLike::Valid(1_748_000_001_000_000_000));
    }

    #[test]
    fn missing_and_invalid_timestamps_are_distinguished() {
        let s = one_span(r#"{"name":"x","endTimeUnixNano":"abc"}"#);
        assert_eq!(s.start, IntLike::Missing);
        assert_eq!(s.end, IntLike::Invalid);
    }

    #[test]
    fn bytes_empty_null_and_nonfinite_doubles_are_accepted() {
        let s = one_span(
            r#"{"attributes":[
                {"key":"bytes","value":{"bytesValue":"aGVsbG8="}},
                {"key":"empty","value":{}},
                {"key":"null","value":null},
                {"key":"nan","value":{"doubleValue":"NaN"}},
                {"key":"inf","value":{"doubleValue":"Infinity"}},
                {"key":"ninf","value":{"doubleValue":"-Infinity"}},
                {"key":"badint","value":{"intValue":"twelve"}}
            ]}"#,
        );
        assert_eq!(attr(&s, "bytes"), AnyValue::Bytes("aGVsbG8=".to_owned()));
        assert_eq!(attr(&s, "empty"), AnyValue::Empty);
        assert_eq!(attr(&s, "null"), AnyValue::Empty);
        assert!(matches!(attr(&s, "nan"), AnyValue::Double(d) if d.is_nan()));
        assert_eq!(attr(&s, "inf"), AnyValue::Double(f64::INFINITY));
        assert_eq!(attr(&s, "ninf"), AnyValue::Double(f64::NEG_INFINITY));
        assert_eq!(attr(&s, "badint"), AnyValue::Invalid);
        assert_eq!(attr(&s, "nan").to_json(), Value::String("NaN".to_owned()));
    }

    #[test]
    fn structured_any_value_converts_to_json() {
        let s = one_span(
            r#"{"attributes":[{"key":"m","value":{"arrayValue":{"values":[{"kvlistValue":{"values":[{"key":"role","value":{"stringValue":"user"}},{"key":"n","value":{"intValue":"2"}}]}}]}}}]}"#,
        );
        assert_eq!(
            attr(&s, "m").to_json(),
            serde_json::json!([{"role": "user", "n": 2}])
        );
    }

    #[test]
    fn status_code_parses_int_and_name() {
        let a = one_span(r#"{"status":{"code":2,"message":"boom"}}"#);
        assert!(a.status.is_error);
        assert_eq!(a.status.message.as_deref(), Some("boom"));
        let b = one_span(r#"{"status":{"code":"STATUS_CODE_ERROR"}}"#);
        assert!(b.status.is_error);
        let c = one_span(r#"{"status":{"code":1}}"#);
        assert!(!c.status.is_error);
    }

    #[test]
    fn schema_urls_stay_with_their_spans() {
        let json = br#"{"resourceSpans":[
            {"schemaUrl":"https://opentelemetry.io/schemas/1.40.0","scopeSpans":[{"schemaUrl":"","spans":[{"spanId":"a"}]}]},
            {"scopeSpans":[{"spans":[{"spanId":"b"}]}]}]}"#;
        let parsed = parse_and_normalize(json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.spans[0].schema_urls.len(), 1);
        assert!(parsed.spans[1].schema_urls.is_empty());
    }

    #[test]
    fn json_lines_documents_are_merged_and_errors_name_the_document() {
        let two = b"{\"resourceSpans\":[{\"scopeSpans\":[{\"spans\":[{\"spanId\":\"a\"}]}]}]}\n{\"resourceSpans\":[{\"scopeSpans\":[{\"spans\":[{\"spanId\":\"b\"}]}]}]}\n";
        let parsed = parse_and_normalize(two).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.spans.len(), 2);
        let cut = &two[..two.len() - 6];
        let err = parse_and_normalize(cut).expect_err("cut line must be refused");
        assert!(err.to_string().contains("document 2"), "{err}");
        assert!(err.to_string().contains("JSON Lines"), "{err}");
        assert!(parse_and_normalize(b" \n").is_err());
    }

    #[test]
    fn ids_are_normalized() {
        assert_eq!(normalize_id("00F067AA".to_owned()), "00f067aa");
        assert_eq!(normalize_id("0".repeat(16)), "");
        assert_eq!(normalize_id("AAbb+/==".to_owned()), "AAbb+/==");
    }

    #[test]
    fn event_attributes_round_trip_into_normalized_event() {
        let s = one_span(
            r#"{"events":[{"name":"gen_ai.user.message","attributes":[{"key":"role","value":{"stringValue":"user"}},{"key":"index","value":{"intValue":"0"}}]}]}"#,
        );
        let event = s
            .events_named("gen_ai.user.message")
            .next()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(event.attr_str("role"), Some("user"));
        assert_eq!(event.attr_i64("index"), Some(0));
    }

    #[test]
    fn invalid_json_is_parse_error() {
        let err = parse_and_normalize(b"not json").expect_err("must fail");
        assert!(matches!(err, OtelImportError::Parse(_)));
    }
}
