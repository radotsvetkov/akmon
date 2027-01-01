//! OTLP log records carrying GenAI events.
//!
//! Since the standalone GenAI conventions v0.1.0, message content and failures are
//! emitted as log records (events) correlated with a span by trace and span id.
//! The importer joins each record to its span and then treats it exactly like a
//! span event of the same name.

use crate::coverage::is_content_carrier;
use crate::json_text::parse_lenient;
use crate::otlp::{
    NormalizedEvent, NormalizedSpan, add_attribute, dropped_count, flatten, normalize_id,
};
use crate::semconv::{self, GenAiEventClass, classify_event};
use crate::value::{AnyValue, IntLike, KeyValue};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

/// One resource and its scoped log batches.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResourceLogs {
    #[serde(default)]
    scope_logs: Vec<ScopeLogs>,
}

/// One instrumentation scope and its log records.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScopeLogs {
    #[serde(default)]
    log_records: Vec<LogRecord>,
}

/// A single OTLP log record.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogRecord {
    #[serde(default)]
    trace_id: String,
    #[serde(default)]
    span_id: String,
    #[serde(default)]
    time_unix_nano: IntLike,
    #[serde(default)]
    observed_time_unix_nano: IntLike,
    #[serde(default)]
    event_name: Option<String>,
    #[serde(default)]
    body: AnyValue,
    #[serde(default)]
    attributes: Vec<KeyValue>,
    #[serde(default)]
    dropped_attributes_count: IntLike,
}

/// A GenAI log record reduced to the span-event shape, with its join keys.
#[derive(Debug)]
pub(crate) struct NormalizedLog {
    trace_id: String,
    span_id: String,
    time: IntLike,
    observed: IntLike,
    event: NormalizedEvent,
}

/// Result of joining log records to the selected spans.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct JoinStats {
    /// Records attached to a span.
    pub(crate) joined: u64,
    /// GenAI records of the selected trace (or of no trace) without a span.
    pub(crate) unjoined: u64,
    /// GenAI records of a trace that is not in the input, or was not selected.
    pub(crate) other_trace: u64,
    /// Identical records dropped (export retries).
    pub(crate) duplicates: u64,
}

/// Flattens the GenAI log records of one document into `out`, in source order.
/// Records that are neither GenAI events nor exceptions, and carry no GenAI content,
/// are ignored.
pub(crate) fn normalize_logs(batches: Vec<ResourceLogs>, out: &mut Vec<NormalizedLog>) {
    out.extend(
        batches
            .into_iter()
            .flat_map(|r| r.scope_logs)
            .flat_map(|s| s.log_records)
            .filter_map(normalize_log),
    );
}

fn normalize_log(record: LogRecord) -> Option<NormalizedLog> {
    let (mut attributes, mut shadowed) = flatten(record.attributes);
    let name = record
        .event_name
        .filter(|n| !n.trim().is_empty())
        .or_else(|| {
            attributes
                .get("event.name")
                .and_then(AnyValue::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default();
    attributes.remove("event.name");
    merge_body(&mut attributes, &mut shadowed, record.body, &name);
    let carries_content = semconv::CONTENT_KEYS
        .iter()
        .any(|key| attributes.contains_key(*key));
    let name = if name.is_empty() && carries_content {
        // Older collectors drop the event name; the attributes identify the event.
        semconv::EVENT_INFERENCE_DETAILS.to_owned()
    } else {
        name
    };
    let event = NormalizedEvent {
        name,
        attributes,
        shadowed,
        dropped_attributes: dropped_count(record.dropped_attributes_count),
        from_log: true,
    };
    if classify_event(&event.name) == GenAiEventClass::NotGenAi && !is_content_carrier(&event) {
        return None;
    }
    Some(NormalizedLog {
        trace_id: normalize_id(record.trace_id),
        span_id: normalize_id(record.span_id),
        time: record.time_unix_nano,
        observed: record.observed_time_unix_nano,
        event,
    })
}

/// Merges a log body into the event attributes. A map body (or a string holding a
/// JSON object) supplies fields by name without overriding attributes; any other
/// body is the message content of a legacy event, or is kept under `body`.
///
/// The content of a legacy event may itself be a JSON object (a tool result, for
/// example). Such a body is the content as a whole unless it is an event body.
fn merge_body(
    attributes: &mut BTreeMap<String, AnyValue>,
    shadowed: &mut Vec<(String, AnyValue)>,
    body: AnyValue,
    name: &str,
) {
    let (fields, is_text) = match &body {
        AnyValue::Empty => return,
        AnyValue::Kvlist(entries) => (Some(entries.clone()), false),
        AnyValue::String(raw) => match parse_lenient(raw) {
            Some(Value::Object(object)) => {
                let fields = object.into_iter();
                let fields = fields.map(|(k, v)| (k, AnyValue::from_json(v)));
                (Some(fields.collect()), true)
            }
            _ => (None, true),
        },
        _ => (None, false),
    };
    let fields = fields
        .filter(|fields| is_event_body(name, attributes, fields, is_text))
        .unwrap_or_else(|| vec![(body_key(name).to_owned(), body)]);
    for (key, value) in fields {
        add_attribute(attributes, shadowed, key, value, false);
    }
}

/// True when an object with these fields is the body of the event `name`, rather than
/// message content that happens to be an object.
///
/// A legacy body has one of the fields that carry its content. Without one it may be a
/// body whose content was not captured, or the content itself: `{"id":"ord_1"}` is what
/// a tool that created something returns. It is a body if the role or the finish
/// reason in it shows that. Otherwise text is content, and so is an object that
/// repeats an attribute of the event.
fn is_event_body(
    name: &str,
    attributes: &BTreeMap<String, AnyValue>,
    fields: &[(String, AnyValue)],
    is_text: bool,
) -> bool {
    if classify_event(name) != GenAiEventClass::SupportedLegacy {
        return true;
    }
    let content_fields: &[&str] = match name {
        semconv::EVENT_CHOICE => &[
            semconv::BODY_MESSAGE,
            semconv::BODY_CONTENT,
            semconv::BODY_TOOL_CALLS,
        ],
        semconv::EVENT_ASSISTANT_MESSAGE => &[semconv::BODY_CONTENT, semconv::BODY_TOOL_CALLS],
        _ => &[semconv::BODY_CONTENT],
    };
    if fields
        .iter()
        .any(|(key, _)| content_fields.contains(&key.as_str()))
    {
        return true;
    }
    let roles: &[&str] = match name {
        semconv::EVENT_SYSTEM_MESSAGE => &["system", "developer"],
        semconv::EVENT_USER_MESSAGE => &["user"],
        semconv::EVENT_TOOL_MESSAGE => &["tool"],
        _ => &["assistant", "model"],
    };
    let mut shown = false;
    for (key, value) in fields {
        let describes = match (key.as_str(), name) {
            (semconv::BODY_ROLE, _) => {
                let own = value.as_str().is_some_and(|role| roles.contains(&role));
                shown |= own;
                own
            }
            (semconv::BODY_FINISH_REASON, semconv::EVENT_CHOICE) => {
                shown |= value.as_str().is_some();
                true
            }
            (semconv::BODY_INDEX, semconv::EVENT_CHOICE)
            | (semconv::BODY_ID, semconv::EVENT_TOOL_MESSAGE) => true,
            _ => false,
        };
        if !describes {
            return false;
        }
    }
    shown || (!is_text && fields.iter().all(|(key, _)| !attributes.contains_key(key)))
}

fn body_key(name: &str) -> &'static str {
    if classify_event(name) == GenAiEventClass::SupportedLegacy {
        semconv::BODY_CONTENT
    } else {
        "body"
    }
}

/// Identity of a log record for retry detection: span index, time, observed time,
/// event name and attributes as JSON.
type RetryKey = (usize, Option<i128>, Option<i128>, String, String);

/// Attaches each log record to the span with the same trace and span id, after the
/// span's own events and ordered by time when every record of the span has one.
pub(crate) fn join_logs(
    spans: &mut [NormalizedSpan],
    logs: Vec<NormalizedLog>,
    selected_trace: Option<&str>,
) -> JoinStats {
    let mut stats = JoinStats::default();
    if logs.is_empty() {
        return stats;
    }
    let index: HashMap<(String, String), usize> = spans
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.span_id.is_empty())
        .map(|(i, s)| ((s.trace_id.clone(), s.span_id.clone()), i))
        .collect();
    let mut seen: HashSet<RetryKey> = HashSet::new();
    let mut by_span: BTreeMap<usize, Vec<(Option<i128>, NormalizedEvent)>> = BTreeMap::new();
    for log in logs {
        let key = (log.trace_id, log.span_id);
        let Some(&span) = index.get(&key) else {
            let ours = key.0.is_empty()
                || selected_trace.is_some_and(|t| t.eq_ignore_ascii_case(key.0.as_str()));
            if log.event.name.starts_with("gen_ai.") || is_content_carrier(&log.event) {
                if ours {
                    stats.unjoined += 1;
                } else {
                    stats.other_trace += 1;
                }
            }
            continue;
        };
        let (time, observed) = (stamp(log.time), stamp(log.observed));
        // Only a timestamped record can be recognised as a retry; two equal
        // messages without a timestamp may both be genuine.
        if time.is_some() || observed.is_some() {
            let attributes = format!(
                "{}{:?}",
                Value::Object(log.event.attributes_json()),
                log.event.shadowed
            );
            if !seen.insert((span, time, observed, log.event.name.clone(), attributes)) {
                stats.duplicates += 1;
                continue;
            }
        }
        stats.joined += 1;
        by_span
            .entry(span)
            .or_default()
            .push((time.or(observed), log.event));
    }
    for (span, mut events) in by_span {
        if events.iter().all(|(time, _)| time.is_some()) {
            events.sort_by_key(|(time, _)| *time);
        }
        if let Some(span) = spans.get_mut(span) {
            span.events.extend(events.into_iter().map(|(_, e)| e));
        }
    }
    stats
}

/// A usable timestamp (absent, malformed and zero mean "unknown").
fn stamp(time: IntLike) -> Option<i128> {
    match time {
        IntLike::Valid(n) if n > 0 => Some(n),
        _ => None,
    }
}
