//! Reduction of the legacy (<= v1.36) message events to structured messages (F8).
//!
//! The reduction produces the same canonical JSON as the structured form whenever
//! both describe the same content, so the content-object hashes match. Limits on
//! that parity with *real-world* structured emitters:
//!
//! - the `finish_reason` of a `gen_ai.choice` is lifted into the assistant message
//!   object (the v1.37 per-message field);
//! - tool-call `arguments` given as a JSON string are parsed when that is exact,
//!   and kept as a string otherwise;
//! - a `gen_ai.tool.message` becomes a `tool_call_response` part.
//!
//! Routing, per source (span events or log records):
//!
//! - `gen_ai.system.message` -> system instructions;
//! - `gen_ai.user.message`, `gen_ai.tool.message` -> input;
//! - `gen_ai.choice` -> output;
//! - `gen_ai.assistant.message` -> input, in its original position, because it is
//!   normally an earlier turn of the history. Only when the span has no
//!   `gen_ai.choice`, did not fail, and ends with that assistant message is it the
//!   response of this call -> output.

use crate::content::{Slot, SlotState, exact_or_text, is_blank, message_has_content};
use crate::json_text::{looks_cut_off, parse_lenient};
use crate::otlp::{NormalizedEvent, NormalizedSpan};
use crate::semconv;
use crate::value::AnyValue;
use serde_json::{Map, Value};

/// The structured equivalents of a span's legacy message bodies.
#[derive(Debug, Default)]
pub(crate) struct LegacyMessages {
    pub(crate) system: Slot,
    pub(crate) input: Slot,
    pub(crate) output: Slot,
}

/// Messages or parts collected from event bodies, and whether any present,
/// non-empty body could not be fully reduced.
#[derive(Debug, Default)]
struct Reduced {
    items: Vec<Value>,
    damaged: bool,
}

impl Reduced {
    fn append(&mut self, other: Self) {
        self.items.extend(other.items);
        self.damaged |= other.damaged;
    }

    fn into_slot(self, has_content: fn(&Value) -> bool) -> Slot {
        let state = if self.damaged {
            SlotState::Unparseable
        } else if self.items.iter().any(has_content) {
            SlotState::Captured
        } else if self.items.is_empty() {
            SlotState::Absent
        } else {
            SlotState::Hollow
        };
        Slot {
            state,
            value: (!self.items.is_empty()).then_some(Value::Array(self.items)),
        }
    }
}

/// Reduces the legacy events of a span: those on the span itself, then those
/// joined from log records.
pub(crate) fn reduce(span: &NormalizedSpan, failed: bool) -> [LegacyMessages; 2] {
    let has_choice = span.events_named(semconv::EVENT_CHOICE).next().is_some();
    [false, true].map(|from_log| {
        let events: Vec<&NormalizedEvent> = span
            .events
            .iter()
            .filter(|e| {
                e.from_log == from_log
                    && semconv::SUPPORTED_LEGACY_EVENTS.contains(&e.name.as_str())
            })
            .collect();
        reduce_events(&events, !has_choice && !failed)
    })
}

/// Reduces one source's legacy events. `trailing_is_output` allows a final
/// assistant message to be the response.
fn reduce_events(events: &[&NormalizedEvent], trailing_is_output: bool) -> LegacyMessages {
    let response = events
        .iter()
        .rposition(|e| e.name != semconv::EVENT_SYSTEM_MESSAGE)
        .filter(|&last| {
            trailing_is_output
                && events
                    .get(last)
                    .is_some_and(|e| e.name == semconv::EVENT_ASSISTANT_MESSAGE)
        });
    let mut system = Reduced::default();
    let mut input = Reduced::default();
    let mut output = Reduced::default();
    let mut choices: Vec<(i64, Reduced)> = Vec::new();
    for (position, event) in events.iter().enumerate() {
        match event.name.as_str() {
            semconv::EVENT_SYSTEM_MESSAGE => {
                system.append(body_parts(event, semconv::BODY_CONTENT));
            }
            semconv::EVENT_USER_MESSAGE => {
                let role = event.attr_str(semconv::BODY_ROLE).unwrap_or("user");
                input.append(message(role, body_parts(event, semconv::BODY_CONTENT)));
            }
            semconv::EVENT_TOOL_MESSAGE => input.append(tool_message(event)),
            semconv::EVENT_ASSISTANT_MESSAGE => {
                let mut parts = body_parts(event, semconv::BODY_CONTENT);
                parts.append(tool_call_parts(
                    event.attributes.get(semconv::BODY_TOOL_CALLS),
                ));
                let reduced = message("assistant", parts);
                if response == Some(position) {
                    output.append(reduced);
                } else {
                    input.append(reduced);
                }
            }
            semconv::EVENT_CHOICE => {
                let index = event.attr_i64(semconv::BODY_INDEX).unwrap_or(0);
                choices.push((index, choice_message(event)));
            }
            _ => {}
        }
    }
    choices.sort_by_key(|(index, _)| *index);
    for (_, choice) in choices {
        output.append(choice);
    }
    LegacyMessages {
        system: system.into_slot(|_| true),
        input: input.into_slot(message_has_content),
        output: output.into_slot(response_has_content),
    }
}

/// True when a reduced response holds real content. The legacy conventions always
/// record a tool call's name and id but make its arguments opt-in, so a tool call
/// without arguments is what content capture *off* looks like.
fn response_has_content(message: &Value) -> bool {
    let parts = message.get("parts").and_then(Value::as_array);
    parts.is_some_and(|parts| {
        parts.iter().any(|part| {
            part.get("type").and_then(Value::as_str) != Some("tool_call")
                || part.get("arguments").is_some()
                || part.get("raw").is_some()
        })
    })
}

/// Wraps parts into a `{"role": .., "parts": [..]}` message (none when empty).
fn message(role: &str, parts: Reduced) -> Reduced {
    let mut items = Vec::new();
    if !parts.items.is_empty() {
        let mut obj = Map::new();
        obj.insert("role".to_owned(), Value::String(role.to_owned()));
        obj.insert("parts".to_owned(), Value::Array(parts.items));
        items.push(Value::Object(obj));
    }
    Reduced {
        items,
        damaged: parts.damaged,
    }
}

/// Reduces a `gen_ai.tool.message` event to a tool message object.
fn tool_message(event: &NormalizedEvent) -> Reduced {
    let response = match event.attributes.get(semconv::BODY_CONTENT) {
        None | Some(AnyValue::Empty) => return Reduced::default(),
        Some(AnyValue::Invalid) => {
            return Reduced {
                damaged: true,
                ..Reduced::default()
            };
        }
        Some(AnyValue::String(raw)) if raw.trim().is_empty() => return Reduced::default(),
        Some(AnyValue::String(raw)) => exact_or_text(raw),
        Some(other) => other.to_json(),
    };
    let mut part = Map::new();
    part.insert(
        "type".to_owned(),
        Value::String("tool_call_response".to_owned()),
    );
    if let Some(id) = event.attr_str(semconv::BODY_ID) {
        part.insert("id".to_owned(), Value::String(id.to_owned()));
    }
    part.insert("response".to_owned(), response);
    message(
        "tool",
        Reduced {
            items: vec![Value::Object(part)],
            damaged: false,
        },
    )
}

/// Reduces a `gen_ai.choice` event to an assistant message object matching the
/// structured `gen_ai.output.messages` element shape.
///
/// The body is either flat (`content` / `tool_calls`) or nested under `message`,
/// as an object, as its JSON text, or as the plain answer text.
fn choice_message(event: &NormalizedEvent) -> Reduced {
    let mut parts = Reduced::default();
    let nested = match event.attributes.get(semconv::BODY_MESSAGE) {
        Some(AnyValue::String(raw)) => match parse_lenient(raw) {
            Some(Value::Object(object)) => Some(Value::Object(object)),
            _ => {
                parts.append(value_parts(&Value::String(raw.clone())));
                parts.damaged |= looks_cut_off(raw);
                None
            }
        },
        Some(AnyValue::Invalid) => {
            parts.damaged = true;
            None
        }
        Some(other) => Some(other.to_json()),
        None => None,
    };
    match nested {
        Some(Value::Object(object)) => {
            match object.get(semconv::BODY_CONTENT) {
                Some(content) => parts.append(value_parts(content)),
                None => parts.append(body_parts(event, semconv::BODY_CONTENT)),
            }
            match object.get(semconv::BODY_TOOL_CALLS) {
                Some(calls) => parts.append(tool_calls_value_parts(calls)),
                None => {
                    parts.append(tool_call_parts(
                        event.attributes.get(semconv::BODY_TOOL_CALLS),
                    ));
                }
            }
        }
        other => {
            if let Some(value) = other {
                parts.append(value_parts(&value));
            }
            parts.append(body_parts(event, semconv::BODY_CONTENT));
            parts.append(tool_call_parts(
                event.attributes.get(semconv::BODY_TOOL_CALLS),
            ));
        }
    }
    let mut reduced = message("assistant", parts);
    if let (Some(Value::Object(obj)), Some(finish)) = (
        reduced.items.first_mut(),
        event.attr_str(semconv::BODY_FINISH_REASON),
    ) {
        obj.insert("finish_reason".to_owned(), Value::String(finish.to_owned()));
    }
    reduced
}

/// Reads a body attribute as message parts, whatever OTLP type carries it.
fn body_parts(event: &NormalizedEvent, key: &str) -> Reduced {
    match event.attributes.get(key) {
        None => Reduced::default(),
        Some(AnyValue::Invalid) => Reduced {
            damaged: true,
            ..Reduced::default()
        },
        Some(value) => value_parts(&value.to_json()),
    }
}

/// Converts a message body into structured parts. Text becomes a `text` part; an
/// array of typed parts (also as JSON text) is used as it is; any other value is
/// kept whole as the content of one text part.
fn value_parts(value: &Value) -> Reduced {
    if is_blank(value) {
        return Reduced::default();
    }
    let items = match value {
        Value::String(text) => match parse_lenient(text) {
            Some(Value::Array(items)) if are_typed_parts(&items) => {
                items.into_iter().map(normalize_part).collect()
            }
            _ => vec![text_part(value.clone())],
        },
        Value::Array(items) if are_typed_parts(items) => {
            items.iter().cloned().map(normalize_part).collect()
        }
        Value::Array(items) if items.iter().all(Value::is_string) => items
            .iter()
            .filter(|i| !is_blank(i))
            .cloned()
            .map(text_part)
            .collect(),
        Value::Object(object) if object.get("type").is_some_and(Value::is_string) => {
            vec![normalize_part(value.clone())]
        }
        _ => vec![text_part(value.clone())],
    };
    Reduced {
        items,
        damaged: false,
    }
}

fn are_typed_parts(items: &[Value]) -> bool {
    !items.is_empty()
        && items
            .iter()
            .all(|item| item.get("type").is_some_and(Value::is_string))
}

fn text_part(content: Value) -> Value {
    let mut part = Map::new();
    part.insert("type".to_owned(), Value::String("text".to_owned()));
    part.insert("content".to_owned(), content);
    Value::Object(part)
}

/// Maps the provider-style `{"type":"text","text":..}` onto the structured
/// `{"type":"text","content":..}`; other parts are unchanged.
fn normalize_part(mut part: Value) -> Value {
    if let Some(object) = part.as_object_mut() {
        if object.get("type").and_then(Value::as_str) == Some("text")
            && !object.contains_key("content")
        {
            if let Some(text) = object.remove("text") {
                object.insert("content".to_owned(), text);
            }
        }
    }
    part
}

/// Reads a `tool_calls` body attribute as structured `tool_call` parts.
fn tool_call_parts(value: Option<&AnyValue>) -> Reduced {
    match value {
        None => Reduced::default(),
        Some(AnyValue::Invalid) => Reduced {
            damaged: true,
            ..Reduced::default()
        },
        Some(value) => tool_calls_value_parts(&value.to_json()),
    }
}

/// Converts an OpenAI-style `tool_calls` value into structured `tool_call` parts
/// (`{"type":"tool_call","id":..,"name":..,"arguments":..}`). A value that is not
/// a list of calls is kept verbatim and marks the slot as damaged.
fn tool_calls_value_parts(value: &Value) -> Reduced {
    if is_blank(value) {
        return Reduced::default();
    }
    let parsed = value.as_str().map(parse_lenient);
    let value = match &parsed {
        Some(Some(json)) => json,
        _ => value,
    };
    let calls = match value {
        Value::Array(calls) => calls.as_slice(),
        Value::Object(_) => std::slice::from_ref(value),
        _ => &[],
    };
    if is_blank(value) {
        return Reduced::default();
    }
    if calls.is_empty() || !calls.iter().all(Value::is_object) {
        let mut part = Map::new();
        part.insert(
            "type".to_owned(),
            Value::String("unparsed_tool_calls".to_owned()),
        );
        part.insert("content".to_owned(), value.clone());
        return Reduced {
            items: vec![Value::Object(part)],
            damaged: true,
        };
    }
    Reduced {
        items: calls.iter().map(tool_call_part).collect(),
        damaged: false,
    }
}

fn tool_call_part(call: &Value) -> Value {
    let mut part = Map::new();
    part.insert("type".to_owned(), Value::String("tool_call".to_owned()));
    if let Some(id) = call.get("id").and_then(Value::as_str) {
        part.insert("id".to_owned(), Value::String(id.to_owned()));
    }
    // Some emitters put name and arguments directly on the call.
    let function = call.get("function").unwrap_or(call);
    let name = function.get("name").and_then(Value::as_str);
    if let Some(name) = name {
        part.insert("name".to_owned(), Value::String(name.to_owned()));
    }
    if let Some(arguments) = function.get("arguments") {
        let arguments = match arguments {
            Value::String(s) => exact_or_text(s),
            other => other.clone(),
        };
        part.insert("arguments".to_owned(), arguments);
    }
    if name.is_none() && !part.contains_key("arguments") {
        // An unknown call shape is kept whole rather than reduced to its id.
        part.insert("raw".to_owned(), call.clone());
    }
    Value::Object(part)
}
