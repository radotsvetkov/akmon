//! Per-call metadata: failures, metadata envelopes and the signed `calls` entries.
//!
//! When content is captured, the request and response objects hold that content and
//! nothing else. The metadata of every call (model, usage, response id, tool call
//! id, ...) is therefore always recorded in the session config object as well, next
//! to the sequence number of the event it belongs to.

use crate::content::{ContentSources, Slot, json_or_text, read_tool_value};
use crate::objects::metadata_envelope_bytes;
use crate::otlp::{NormalizedEvent, NormalizedSpan};
use crate::semconv::{self, GenAiEventClass, classify_event};
use crate::structural::insert_repeated;
use crate::value::{AnyValue, json_double};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};

/// Largest single metadata value recorded in the config object, in JSON bytes.
const MAX_VALUE_BYTES: usize = 256 * 1024;
/// Total size of the metadata added to the config object, in JSON bytes.
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Prefixes of the remaining attributes worth recording for a call.
const METADATA_PREFIXES: [&str; 11] = [
    "gen_ai.",
    "mcp.",
    "a2a.",
    "openai.",
    "anthropic.",
    "aws.bedrock.",
    "azure.",
    "jsonrpc.",
    "rpc.",
    "server.",
    "network.",
];

/// Attributes with a short, stable name of their own in a `calls` entry.
const NAMED: [(&str, &str); 14] = [
    (semconv::OPERATION_NAME, "operation"),
    (semconv::PROVIDER_NAME, "provider"),
    (semconv::REQUEST_MODEL, "request_model"),
    (semconv::RESPONSE_MODEL, "response_model"),
    (semconv::RESPONSE_ID, "response_id"),
    (semconv::FINISH_REASONS, "finish_reasons"),
    (semconv::USAGE_INPUT_TOKENS, "input_tokens"),
    (semconv::USAGE_OUTPUT_TOKENS, "output_tokens"),
    (
        semconv::USAGE_CACHE_READ_INPUT_TOKENS,
        "cache_read_input_tokens",
    ),
    (
        semconv::USAGE_REASONING_OUTPUT_TOKENS,
        "reasoning_output_tokens",
    ),
    (semconv::REQUEST_TEMPERATURE, "temperature"),
    (semconv::REQUEST_MAX_TOKENS, "max_tokens"),
    (semconv::TOOL_NAME, "tool_name"),
    (semconv::TOOL_CALL_ID, "tool_call_id"),
];

/// Limits how much metadata the config object can grow by. Oversized values are
/// replaced by a marker that says so, never dropped silently.
#[derive(Debug)]
pub(crate) struct Budget {
    remaining: usize,
    /// Values replaced by a marker, or left out for good.
    pub(crate) omitted: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            remaining: MAX_TOTAL_BYTES,
            omitted: 0,
        }
    }
}

impl Budget {
    /// Returns the value, or a `{"akmon_omitted_bytes": n}` marker when it is over
    /// the per-value or the total limit.
    pub(crate) fn admit(&mut self, value: Value) -> Value {
        self.admit_up_to(value, MAX_VALUE_BYTES)
    }

    /// Like [`Budget::admit`] for a value that is content: only the total counts.
    pub(crate) fn admit_content(&mut self, value: Value) -> Value {
        self.admit_up_to(value, MAX_TOTAL_BYTES)
    }

    fn admit_up_to(&mut self, value: Value, max: usize) -> Value {
        let size = value.to_string().len();
        if size <= max && size <= self.remaining {
            self.remaining -= size;
            return value;
        }
        self.omitted += 1;
        let mut marker = Map::new();
        marker.insert("akmon_omitted_bytes".to_owned(), Value::from(size));
        Value::Object(marker)
    }

    /// Admits every value of an object.
    pub(crate) fn admit_all(&mut self, attributes: Map<String, Value>) -> Map<String, Value> {
        attributes
            .into_iter()
            .map(|(k, v)| (k, self.admit(v)))
            .collect()
    }
}

/// An attribute of the span, or of its inference-details event (which repeats the
/// span's metadata and may be the only place that carries it).
pub(crate) fn attr<'a>(span: &'a NormalizedSpan, key: &str) -> Option<&'a AnyValue> {
    let present = |attributes: &'a BTreeMap<String, AnyValue>| {
        attributes.get(key).filter(|v| !v.is_missing())
    };
    present(&span.attributes).or_else(|| {
        span.events_named(semconv::EVENT_INFERENCE_DETAILS)
            .find_map(|e| present(&e.attributes))
    })
}

/// String form of [`attr`].
pub(crate) fn attr_str<'a>(span: &'a NormalizedSpan, key: &str) -> Option<&'a str> {
    attr(span, key).and_then(AnyValue::as_str)
}

/// The non-blank `<key>_ref` URI of externally stored content.
pub(crate) fn content_ref<'a>(span: &'a NormalizedSpan, key: &str) -> Option<&'a str> {
    attr_str(span, &format!("{key}{}", semconv::REF_SUFFIX)).filter(|uri| !uri.trim().is_empty())
}

/// A recorded failure of a span (OTEL-5).
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) label: String,
    pub(crate) message: Option<String>,
}

/// Detects a failed span: status ERROR, an `error.type` attribute, or an
/// exception event (on the span or joined from a log record).
pub(crate) fn failure(span: &NormalizedSpan) -> Option<Failure> {
    let exception = span
        .events
        .iter()
        .find(|e| classify_event(&e.name) == GenAiEventClass::Exception);
    let error_type = attr_str(span, semconv::ERROR_TYPE);
    if !span.status.is_error && error_type.is_none() && exception.is_none() {
        return None;
    }
    let from_exception = |key: &str| exception.and_then(|e: &NormalizedEvent| e.attr_str(key));
    let label = error_type
        .or_else(|| from_exception(semconv::EXCEPTION_TYPE))
        .unwrap_or(if span.status.is_error {
            "span_status_error"
        } else {
            "exception"
        })
        .to_owned();
    let message = span
        .status
        .message
        .as_deref()
        .or_else(|| from_exception(semconv::EXCEPTION_MESSAGE))
        .or(error_type)
        .map(str::to_owned);
    Some(Failure { label, message })
}

/// Tokens written to the prompt cache: the v0.1.0 attribute, or the older name.
fn cache_write_tokens(span: &NormalizedSpan) -> Option<&AnyValue> {
    attr(span, semconv::USAGE_CACHE_WRITE_INPUT_TOKENS)
        .or_else(|| attr(span, semconv::USAGE_CACHE_CREATION_INPUT_TOKENS))
}

/// Metadata of one call for its `calls` entry, merged over the spans that describe
/// it. The first value of an attribute wins; a different one, from another span or
/// from an event, is listed under `differing_attributes`. Status messages that are not
/// the error message of the call are listed under `status_messages`.
pub(crate) fn call_metadata(spans: &[&NormalizedSpan], budget: &mut Budget) -> Map<String, Value> {
    let mut named: Map<String, Value> = Map::new();
    let mut other: Map<String, Value> = Map::new();
    let mut refs: Map<String, Value> = Map::new();
    let mut differing: Vec<Value> = Vec::new();
    let mut exceptions: Vec<Value> = Vec::new();
    let mut status_messages: Vec<Value> = Vec::new();
    // The first failure is recorded with the event of the call.
    let sealed_failure = spans.iter().find_map(|s| failure(s));
    let mut messages: HashSet<&str> = HashSet::new();
    for span in spans {
        let sealed_message = sealed_failure.as_ref().and_then(|f| f.message.as_deref());
        if let Some(message) = span.status.message.as_deref() {
            if sealed_message != Some(message) && messages.insert(message) {
                let mut entry = Map::new();
                insert_str(&mut entry, "span_id", Some(&span.span_id));
                let message = budget.admit_content(Value::from(message));
                entry.insert("message".to_owned(), message);
                status_messages.push(Value::Object(entry));
            }
        }
        if let Some(provider) =
            attr(span, semconv::PROVIDER_NAME).or_else(|| attr(span, semconv::SYSTEM_DEPRECATED))
        {
            named
                .entry("provider".to_owned())
                .or_insert_with(|| provider.to_json());
        }
        if let Some(tokens) = cache_write_tokens(span) {
            named
                .entry("cache_write_input_tokens".to_owned())
                .or_insert_with(|| tokens.to_json());
        }
        let details = span
            .events_named(semconv::EVENT_INFERENCE_DETAILS)
            .map(|e| &e.attributes);
        for (key, value) in std::iter::once(&span.attributes).chain(details).flatten() {
            if value.is_missing() {
                continue;
            }
            let value = value.to_json();
            let (target, name) = match NAMED.iter().find(|(k, _)| k == key) {
                Some((_, name)) => (&mut named, (*name).to_owned()),
                None if key == semconv::SYSTEM_DEPRECATED => (&mut named, "provider".to_owned()),
                None if is_cache_write_key(key) => {
                    (&mut named, "cache_write_input_tokens".to_owned())
                }
                None if !is_extra_metadata(key) => continue,
                None if key.starts_with("gen_ai.") && key.ends_with(semconv::REF_SUFFIX) => {
                    (&mut refs, key.clone())
                }
                None => (&mut other, key.clone()),
            };
            match target.get(&name) {
                None => {
                    target.insert(name, value);
                }
                Some(first) if *first != value => {
                    let mut entry = Map::new();
                    insert_str(&mut entry, "span_id", Some(&span.span_id));
                    insert_str(&mut entry, "key", Some(key));
                    entry.insert("value".to_owned(), budget.admit(value));
                    differing.push(Value::Object(entry));
                }
                Some(_) => {}
            }
        }
        for event in &span.events {
            if classify_event(&event.name) == GenAiEventClass::Exception
                && !event.attributes.is_empty()
            {
                let mut exception = budget.admit_all(event.attributes_json());
                insert_repeated(&mut exception, &event.shadowed, budget);
                exceptions.push(Value::Object(exception));
            }
        }
    }
    let mut out = budget.admit_all(named);
    for (name, group) in [("content_refs", refs), ("attributes", other)] {
        if !group.is_empty() {
            out.insert(name.to_owned(), Value::Object(budget.admit_all(group)));
        }
    }
    for (name, list) in [
        ("differing_attributes", differing),
        ("exceptions", exceptions),
        ("status_messages", status_messages),
    ] {
        if !list.is_empty() {
            out.insert(name.to_owned(), Value::Array(list));
        }
    }
    out
}

fn is_cache_write_key(key: &str) -> bool {
    matches!(
        key,
        semconv::USAGE_CACHE_WRITE_INPUT_TOKENS | semconv::USAGE_CACHE_CREATION_INPUT_TOKENS
    )
}

/// Adds the metadata of message events that the call does not have.
pub(crate) fn add_differing(
    metadata: &mut Map<String, Value>,
    entries: Vec<Map<String, Value>>,
    budget: &mut Budget,
) {
    if entries.is_empty() {
        return;
    }
    let list = metadata
        .entry("differing_attributes".to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(list) = list {
        list.extend(entries.into_iter().map(|mut entry| {
            if let Some(value) = entry.get_mut("value") {
                *value = budget.admit(value.take());
            }
            Value::Object(entry)
        }));
    }
}

/// True for a metadata attribute with a name of its own in a `calls` entry.
pub(crate) fn is_named_metadata(key: &str) -> bool {
    NAMED.iter().any(|(k, _)| *k == key)
        || key == semconv::SYSTEM_DEPRECATED
        || is_cache_write_key(key)
}

/// True for a metadata attribute that has no name of its own in a `calls` entry.
fn is_extra_metadata(key: &str) -> bool {
    !is_named_metadata(key)
        && !semconv::CONTENT_KEYS.contains(&key)
        && (key == semconv::ERROR_TYPE || METADATA_PREFIXES.iter().any(|p| key.starts_with(p)))
}

/// True when [`call_metadata`] records the attribute.
pub(crate) fn is_recorded_metadata(key: &str) -> bool {
    is_named_metadata(key) || is_extra_metadata(key)
}

/// The tool definitions supplied to a call, when captured.
pub(crate) fn tool_definitions(span: &NormalizedSpan) -> Option<Value> {
    json_or_text(attr(span, semconv::TOOL_DEFINITIONS))
}

/// Builds the request metadata envelope (no input content recorded).
pub(crate) fn request_envelope(span: &NormalizedSpan) -> Vec<u8> {
    let mut attrs = Map::new();
    insert_str(&mut attrs, "model", attr_str(span, semconv::REQUEST_MODEL));
    if let Some(temp) = attr(span, semconv::REQUEST_TEMPERATURE).and_then(AnyValue::as_f64) {
        attrs.insert("temperature".to_owned(), json_double(temp));
    }
    for (name, value) in [
        ("max_tokens", attr(span, semconv::REQUEST_MAX_TOKENS)),
        ("input_tokens", attr(span, semconv::USAGE_INPUT_TOKENS)),
        (
            "cache_read_input_tokens",
            attr(span, semconv::USAGE_CACHE_READ_INPUT_TOKENS),
        ),
        ("cache_write_input_tokens", cache_write_tokens(span)),
    ] {
        insert_int(&mut attrs, name, value);
    }
    if let Some(AnyValue::Bool(stream)) = attr(span, semconv::REQUEST_STREAM) {
        attrs.insert("stream".to_owned(), Value::Bool(*stream));
    }
    if let Some(defs) = tool_definitions(span) {
        attrs.insert("tool_definitions".to_owned(), defs);
    }
    metadata_envelope_bytes("request", attrs)
}

/// Builds the response metadata envelope (no output content recorded).
pub(crate) fn response_envelope(span: &NormalizedSpan) -> Vec<u8> {
    let mut attrs = Map::new();
    insert_str(&mut attrs, "model", attr_str(span, semconv::RESPONSE_MODEL));
    for (name, key) in [
        ("output_tokens", semconv::USAGE_OUTPUT_TOKENS),
        (
            "reasoning_output_tokens",
            semconv::USAGE_REASONING_OUTPUT_TOKENS,
        ),
    ] {
        insert_int(&mut attrs, name, attr(span, key));
    }
    if let Some(reasons) = attr(span, semconv::FINISH_REASONS).and_then(AnyValue::as_array) {
        let reasons: Vec<Value> = reasons
            .iter()
            .filter_map(|v| v.as_str().map(|s| Value::String(s.to_owned())))
            .collect();
        attrs.insert("finish_reasons".to_owned(), Value::Array(reasons));
    }
    insert_str(
        &mut attrs,
        "response_id",
        attr_str(span, semconv::RESPONSE_ID),
    );
    insert_str(
        &mut attrs,
        "output_type",
        attr_str(span, semconv::OUTPUT_TYPE),
    );
    metadata_envelope_bytes("response", attrs)
}

/// The best value one span has for a tool attribute: its own, or the one on a
/// details event. The flags say where it came from.
pub(crate) fn tool_attr<'a>(
    span: &'a NormalizedSpan,
    key: &str,
) -> (Option<&'a AnyValue>, ContentSources) {
    let on_span = ContentSources {
        attributes: true,
        ..ContentSources::default()
    };
    let mut best = (span.attributes.get(key), on_span);
    let mut best_state = read_tool_value(best.0).state;
    for event in span.events_named(semconv::EVENT_INFERENCE_DETAILS) {
        let value = event.attributes.get(key);
        let state = read_tool_value(value).state;
        if state > best_state {
            best_state = state;
            let source = ContentSources {
                details_event: true,
                log_records: event.from_log,
                ..ContentSources::default()
            };
            best = (value, source);
        }
    }
    best
}

/// The value of a tool attribute over the spans of one call: the first captured one,
/// or else the first one that was recorded at all.
pub(crate) fn tool_value(spans: &[&NormalizedSpan], key: &str) -> (Slot, ContentSources) {
    let mut best = (Slot::default(), ContentSources::default());
    for span in spans {
        let (value, source) = tool_attr(span, key);
        let slot = read_tool_value(value);
        if slot.state > best.0.state {
            best = (slot, source);
        }
    }
    best
}

/// Inserts a string attribute when present.
pub(crate) fn insert_str(attrs: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        attrs.insert(key.to_owned(), Value::String(v.to_owned()));
    }
}

fn insert_int(attrs: &mut Map<String, Value>, key: &str, value: Option<&AnyValue>) {
    if let Some(v) = value.and_then(AnyValue::as_i64) {
        attrs.insert(key.to_owned(), Value::from(v));
    }
}
