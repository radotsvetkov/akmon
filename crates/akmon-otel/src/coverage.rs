//! The safety net behind the content readers: whatever content a span recorded that
//! did not end up in the objects of its call.
//!
//! Every content slot takes one value, but a trace may hold several: messages on the
//! span and on an event that do not say the same, tool arguments on a model call, a
//! message body with fields nobody defined, an attribute given twice. The readers in
//! [`crate::content`] and [`crate::legacy`] pick and translate; this module compares
//! what they produced with what was there and returns the rest, so that it can be
//! recorded (`content_variants` in the config object) instead of vanishing.

use crate::calls::{is_named_metadata, is_recorded_metadata};
use crate::content::{is_blank, json_or_text, read_tool_value};
use crate::json_text::{is_fragment_of, parse_lenient};
use crate::otlp::{NormalizedEvent, NormalizedSpan};
use crate::semconv::{self, CONTENT_KEYS, GenAiEventClass, classify_event};
use crate::value::AnyValue;
use serde_json::{Map, Value};
use std::collections::HashSet;

/// Attributes every SDK or logger may add to an event; they are not content.
const AMBIENT_PREFIXES: [&str; 5] = ["event.", "log.", "thread.", "code.", "exception."];

/// One recorded value with its place in the trace.
struct Source<'a> {
    /// `span`, or the name of the event that carried the value.
    place: &'a str,
    key: &'a str,
    value: &'a AnyValue,
}

/// A value that is in none of the objects of its call.
#[derive(Debug)]
pub(crate) struct Variant {
    pub(crate) source: String,
    pub(crate) key: String,
    pub(crate) value: Value,
}

/// What was sealed for one call, prepared for comparison.
#[derive(Default)]
pub(crate) struct Sealed<'a> {
    /// The sealed value by content attribute key.
    slots: Vec<(&'static str, &'a Value)>,
    /// Every text, number and boolean of the sealed values.
    leaves: HashSet<String>,
}

impl<'a> Sealed<'a> {
    /// Adds the value that fills the slot of a content attribute.
    pub(crate) fn slot(&mut self, key: &'static str, value: Option<&'a Value>) {
        if let Some(value) = value {
            self.leaves.extend(leaves(value));
            self.slots.push((key, value));
        }
    }

    /// Adds a text that is sealed outside of the content slots.
    pub(crate) fn text(&mut self, text: Option<&str>) {
        self.leaves.extend(text.map(|t| t.trim().to_owned()));
    }

    /// True when nothing of the source is missing from the sealed values.
    fn covers(&self, source: &Source<'_>) -> bool {
        let slot = self.slots.iter().find(|(key, _)| *key == source.key);
        match slot {
            Some((semconv::TOOL_CALL_ARGUMENTS | semconv::TOOL_CALL_RESULT, sealed)) => {
                read_tool_value(Some(source.value))
                    .value
                    .is_none_or(|value| value == **sealed)
            }
            // Messages may be written in different ways, but all texts must be there,
            // in the same order.
            Some((_, sealed)) => {
                let mut sealed = leaves(sealed).into_iter();
                source_leaves(source)
                    .iter()
                    .all(|leaf| sealed.any(|s| s == *leaf))
            }
            None => source_leaves(source)
                .iter()
                .all(|leaf| self.leaves.contains(leaf)),
        }
    }
}

/// The content recorded on `span` that is missing from `sealed`. A cut-off copy of
/// another recorded value is not reported.
pub(crate) fn missing_content(span: &NormalizedSpan, sealed: &Sealed<'_>) -> Vec<Variant> {
    let sources = content_sources(span);
    let is_fragment = |source: &Source<'_>| {
        let Some(text) = source.value.as_str() else {
            return false;
        };
        sources.iter().any(|other| {
            other.key == source.key
                && other
                    .value
                    .as_str()
                    .is_some_and(|whole| is_fragment_of(text, whole))
        })
    };
    let mut seen: HashSet<(String, String)> = HashSet::new();
    sources
        .iter()
        .filter(|source| !sealed.covers(source) && !is_fragment(source))
        .map(|source| Variant {
            source: source.place.to_owned(),
            key: source.key.to_owned(),
            value: source.value.to_json(),
        })
        .filter(|v| seen.insert((v.key.clone(), v.value.to_string())))
        .collect()
}

/// True when a span carries message or tool content in any form, readable or not.
pub(crate) fn carries_content(span: &NormalizedSpan) -> bool {
    content_sources(span)
        .iter()
        .any(|source| source.value.has_invalid() || !source_leaves(source).is_empty())
        || span
            .attributes
            .iter()
            .any(|(key, value)| is_content_key(key) && !is_blank(&value.to_json()))
}

/// True when an event outside the conventions nevertheless carries GenAI content.
pub(crate) fn is_content_carrier(event: &NormalizedEvent) -> bool {
    classify_event(&event.name) == GenAiEventClass::NotGenAi
        && event.attributes.keys().any(|key| is_content_key(key))
}

/// True for the content attributes of the structured form and for those of the
/// conventions before the message events.
pub(crate) fn is_content_key(key: &str) -> bool {
    CONTENT_KEYS.contains(&key)
        || key.starts_with("gen_ai.completion")
        || (key.starts_with("gen_ai.prompt") && key != "gen_ai.prompt.name")
}

/// Number of attributes and events of an imported call that are neither content nor
/// metadata the importer records, or that could not be read.
pub(crate) fn unrecorded_items(span: &NormalizedSpan) -> u64 {
    let unrecorded = |key: &str, value: &AnyValue| {
        !matches!(value, AnyValue::Empty)
            && !CONTENT_KEYS.contains(&key)
            && (!is_recorded_metadata(key) || *value == AnyValue::Invalid)
    };
    let shadowed = span.shadowed.iter().map(|(k, v)| (k, v));
    let on_span = span
        .attributes
        .iter()
        .chain(shadowed)
        .filter(|(key, value)| unrecorded(key, value));
    let on_events = span.events.iter().map(|event| {
        let class = classify_event(&event.name);
        match class {
            GenAiEventClass::NotGenAi => usize::from(!is_content_carrier(event)),
            GenAiEventClass::SupportedLegacy | GenAiEventClass::InferenceDetails => event
                .attributes
                .iter()
                .filter(|(key, value)| is_ambient(key) || **value == AnyValue::Invalid)
                .count(),
            _ => 0,
        }
    });
    u64::try_from(on_span.count() + on_events.sum::<usize>()).unwrap_or(u64::MAX)
}

fn is_ambient(key: &str) -> bool {
    AMBIENT_PREFIXES.iter().any(|p| key.starts_with(p))
}

/// Every value of the span and its events that is, or may be, content.
fn content_sources(span: &NormalizedSpan) -> Vec<Source<'_>> {
    const SPAN: &str = "span";
    let source = |place, (key, value)| Source { place, key, value };
    let mut out: Vec<Source<'_>> = Vec::new();
    let attributes = span.attributes.iter().map(|(k, v)| (k.as_str(), v));
    out.extend(
        attributes
            .filter(|(key, _)| is_content_key(key) && !is_recorded_metadata(key))
            .map(|entry| source(SPAN, entry)),
    );
    let shadowed = span.shadowed.iter().map(|(k, v)| (k.as_str(), v));
    out.extend(
        shadowed
            .filter(|(key, _)| is_content_key(key) || is_recorded_metadata(key))
            .map(|entry| source(SPAN, entry)),
    );
    for event in &span.events {
        // A legacy event repeats some metadata of its span; the metadata of a details
        // event is recorded with the call.
        let repeated = |key: &str| match classify_event(&event.name) {
            GenAiEventClass::SupportedLegacy => is_named_metadata(key),
            _ => is_recorded_metadata(key),
        };
        if !matches!(
            classify_event(&event.name),
            GenAiEventClass::SupportedLegacy | GenAiEventClass::InferenceDetails
        ) {
            continue;
        }
        let attributes = event.attributes.iter().map(|(k, v)| (k.as_str(), v));
        let shadowed = event.shadowed.iter().map(|(k, v)| (k.as_str(), v));
        out.extend(
            attributes
                .filter(|(key, _)| !repeated(key))
                .chain(shadowed)
                .filter(|(key, _)| !is_ambient(key))
                .map(|entry| source(event.name.as_str(), entry)),
        );
    }
    out
}

/// The leaves of a source, read under its key so that a bare `role` or `index` field
/// of a legacy event is recognised as message structure.
fn source_leaves(source: &Source<'_>) -> Vec<String> {
    let json = source.value.to_json();
    if CONTENT_KEYS.contains(&source.key) {
        return json_or_text(Some(source.value)).map_or_else(Vec::new, |v| leaves(&v));
    }
    let mut field = Map::new();
    field.insert(source.key.to_owned(), json);
    leaves(&Value::Object(field))
}

/// All texts, numbers and booleans of a value, in order. Strings that hold a JSON
/// structure are opened, because the readers open some of them too.
fn leaves(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect(value, true, &mut out);
    out
}

/// `structure` is true while the objects are messages, parts or calls rather than
/// content; only there do some fields merely describe the message.
fn collect(value: &Value, structure: bool, out: &mut Vec<String>) {
    match value {
        Value::Null => {}
        Value::String(text) => match opened(text) {
            Some(json) => collect(&json, structure, out),
            None if !is_blank(value) => out.push(text.trim().to_owned()),
            None => {}
        },
        Value::Bool(_) | Value::Number(_) => out.push(value.to_string()),
        Value::Array(items) => items.iter().for_each(|i| collect(i, structure, out)),
        Value::Object(object) => {
            let mut fields: Vec<(&String, &Value)> = object.iter().collect();
            fields.sort_by_key(|(key, _)| *key);
            for (key, field) in fields {
                if !(structure && describes_message(key, field)) {
                    let nested = match key.as_str() {
                        "parts" | "message" | "tool_calls" | "function" => true,
                        // A list of parts, unlike content that is an object.
                        "content" => {
                            field.is_array()
                                || field
                                    .as_str()
                                    .and_then(opened)
                                    .is_some_and(|json| json.is_array())
                        }
                        _ => false,
                    };
                    collect(field, structure && nested, out);
                }
            }
        }
    }
}

/// The JSON structure a text holds, if any.
fn opened(text: &str) -> Option<Value> {
    text.trim_start()
        .starts_with(['{', '['])
        .then(|| parse_lenient(text))
        .flatten()
}

/// True for the fields that the message forms spell differently or leave out.
fn describes_message(key: &str, value: &Value) -> bool {
    match key {
        semconv::BODY_INDEX => value.is_number(),
        semconv::BODY_FINISH_REASON => value.is_string(),
        semconv::BODY_ROLE => matches!(
            value.as_str(),
            Some("system" | "developer" | "user" | "assistant" | "tool" | "model")
        ),
        "type" => matches!(
            value.as_str(),
            Some("text" | "function" | "message" | "tool_call" | "tool_call_response")
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sealed<'a>(key: &'static str, value: &'a Value) -> Sealed<'a> {
        let mut out = Sealed::default();
        out.slot(key, Some(value));
        out
    }

    fn covers(sealed: &Sealed<'_>, key: &str, value: &Value) -> bool {
        sealed.covers(&Source {
            place: "span",
            key,
            value: &AnyValue::String(value.to_string()),
        })
    }

    #[test]
    fn messages_are_covered_by_any_spelling_but_not_in_another_order() {
        let text = |role: &str, text: &str| json!({"role": role, "content": text});
        let parts = |role: &str, text: &str| json!({"role": role, "parts": [{"type": "text", "content": text}], "finish_reason": "stop"});
        let key = semconv::INPUT_MESSAGES;
        let history = json!([parts("user", "yes"), parts("assistant", "no")]);
        let known = sealed(key, &history);
        assert!(covers(
            &known,
            key,
            &json!([text("user", "yes"), text("assistant", "no")])
        ));
        assert!(covers(&known, key, &json!([text("user", "yes")])));
        assert!(!covers(
            &known,
            key,
            &json!([text("user", "no"), text("assistant", "yes")])
        ));
        assert!(!covers(&known, key, &json!([text("user", "maybe")])));
    }

    #[test]
    fn message_structure_is_not_content_but_content_fields_are() {
        assert!(
            leaves(&json!({"role": "user", "index": 0, "message": {"type": "text"}})).is_empty()
        );
        assert_eq!(
            leaves(&json!({"role": "admin", "content": {"role": "user", "index": 1}})),
            ["1", "user", "admin"]
        );
    }
}
