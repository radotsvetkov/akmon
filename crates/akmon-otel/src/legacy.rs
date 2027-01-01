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

use crate::content::{
    Slot, SlotState, body_lacks_content, exact_or_text, is_blank, message_lacks_content,
    part_has_content,
};
use crate::json_text::{looks_cut_off, parse_lenient};
use crate::otlp::{NormalizedEvent, NormalizedSpan};
use crate::semconv;
use crate::value::AnyValue;
use serde_json::{Map, Value};
use std::collections::HashMap;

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
pub(crate) struct Reduced {
    pub(crate) items: Vec<Value>,
    damaged: bool,
    /// An event was recorded without the content it is about.
    content_missing: bool,
}

impl Reduced {
    fn append(&mut self, other: Self) {
        self.items.extend(other.items);
        self.damaged |= other.damaged;
        self.content_missing |= other.content_missing;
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
            content_missing: self.content_missing,
            value: (!self.items.is_empty()).then_some(Value::Array(self.items)),
        }
    }
}

/// A message event with the slot it belongs to.
pub(crate) struct Routed<'a> {
    pub(crate) event: &'a NormalizedEvent,
    /// True for the response of the call, false for its request.
    pub(crate) is_output: bool,
    /// The position among the choices of the call.
    pub(crate) rank: usize,
    /// How many earlier events of the span have the same name.
    pub(crate) occurrence: usize,
}

/// The message events of one source (the span, or the log records joined to it), in
/// the order of the sealed messages: history first, then the choices by index.
pub(crate) fn routed_events(
    span: &NormalizedSpan,
    failed: bool,
    from_log: bool,
) -> Vec<Routed<'_>> {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let numbered = span.events.iter().map(|event| {
        let count = seen.entry(event.name.as_str()).or_default();
        *count += 1;
        (event, *count - 1)
    });
    let (mut choices, history): (Vec<(&NormalizedEvent, usize)>, Vec<_>) = numbered
        .filter(|(e, _)| {
            e.from_log == from_log && semconv::SUPPORTED_LEGACY_EVENTS.contains(&e.name.as_str())
        })
        .partition(|(e, _)| e.name == semconv::EVENT_CHOICE);
    choices.sort_by_key(|(e, _)| e.attr_i64(semconv::BODY_INDEX).unwrap_or(0));
    let has_choice = span.events_named(semconv::EVENT_CHOICE).next().is_some();
    let response = history
        .iter()
        .rposition(|(e, _)| e.name != semconv::EVENT_SYSTEM_MESSAGE)
        .filter(|&last| {
            !has_choice
                && !failed
                && history
                    .get(last)
                    .is_some_and(|(e, _)| e.name == semconv::EVENT_ASSISTANT_MESSAGE)
        });
    let history = history
        .into_iter()
        .enumerate()
        .map(|(i, (event, occurrence))| Routed {
            event,
            occurrence,
            is_output: response == Some(i),
            rank: 0,
        });
    let choices = choices
        .into_iter()
        .enumerate()
        .map(|(rank, (event, occurrence))| Routed {
            event,
            occurrence,
            is_output: true,
            rank,
        });
    history.chain(choices).collect()
}

/// Reduces the legacy events of a span: those on the span itself, then those
/// joined from log records.
pub(crate) fn reduce(span: &NormalizedSpan, failed: bool) -> [LegacyMessages; 2] {
    [false, true].map(|from_log| reduce_events(&routed_events(span, failed, from_log)))
}

/// Reduces one source's legacy events.
fn reduce_events(events: &[Routed<'_>]) -> LegacyMessages {
    let mut system = Reduced::default();
    let mut input = Reduced::default();
    let mut output = Reduced::default();
    for Routed {
        event, is_output, ..
    } in events
    {
        let mut reduced = match event.name.as_str() {
            semconv::EVENT_SYSTEM_MESSAGE => body_parts(event, semconv::BODY_CONTENT),
            semconv::EVENT_USER_MESSAGE => {
                let role = event.attr_str(semconv::BODY_ROLE).unwrap_or("user");
                message(role, body_parts(event, semconv::BODY_CONTENT))
            }
            semconv::EVENT_TOOL_MESSAGE => tool_message(event),
            semconv::EVENT_ASSISTANT_MESSAGE => {
                let mut parts = body_parts(event, semconv::BODY_CONTENT);
                parts.append(tool_call_parts(
                    event.attributes.get(semconv::BODY_TOOL_CALLS),
                ));
                message("assistant", parts)
            }
            _ => choice_message(event),
        };
        reduced.content_missing = lacks_content(event);
        if event.name == semconv::EVENT_SYSTEM_MESSAGE {
            system.append(reduced);
        } else if *is_output {
            output.append(reduced);
        } else {
            input.append(reduced);
        }
    }
    LegacyMessages {
        system: system.into_slot(|_| true),
        input: input.into_slot(has_content),
        output: output.into_slot(has_content),
    }
}

/// True when an event, or a part of its content, was recorded without what it says. An
/// empty text is content that was recorded.
fn lacks_content(event: &NormalizedEvent) -> bool {
    // A value that could not be read is damaged, which is reported as such.
    let body = |key: &str| {
        let value = event.attributes.get(key)?;
        (!matches!(value, AnyValue::Invalid)).then(|| value.to_json())
    };
    let damaged = event
        .attributes
        .values()
        .any(|value| matches!(value, AnyValue::Invalid));
    let is_tool = event.name == semconv::EVENT_TOOL_MESSAGE;
    let content = body(semconv::BODY_CONTENT);
    let content_lacks = content
        .as_ref()
        .is_none_or(|content| body_lacks_content(content, is_tool));
    if content_lacks && content.is_some_and(|content| !is_blank(&content)) {
        return true;
    }
    let has_calls = || {
        body(semconv::BODY_TOOL_CALLS)
            .is_some_and(|calls| !tool_calls_value_parts(&calls).items.is_empty())
    };
    let in_message = || body(semconv::BODY_MESSAGE).is_some_and(|m| !nested_lacks_content(m));
    content_lacks && !damaged && !has_calls() && !in_message()
}

/// The same for the `message` of a choice: an object, its JSON text, or the answer itself.
fn nested_lacks_content(message: Value) -> bool {
    let parsed = message.as_str().and_then(parse_lenient);
    let message = match parsed {
        Some(object @ Value::Object(_)) => object,
        _ => message,
    };
    match message.as_object() {
        Some(object) if MESSAGE_BODY.iter().any(|key| object.contains_key(*key)) => {
            message_lacks_content(&message)
        }
        // Anything but a message is an answer that happens to be JSON.
        Some(object) => nested_message(object).is_some(),
        None => body_lacks_content(&message, false),
    }
}

/// The id of the call that a `gen_ai.tool.message` event answers.
pub(crate) fn answered_call(event: &NormalizedEvent) -> Option<&AnyValue> {
    [semconv::BODY_ID, semconv::TOOL_CALL_ID]
        .iter()
        .filter_map(|key| event.attributes.get(*key))
        .find(|id| !is_blank(&id.to_json()))
}

/// True when a reduced message holds real content. The legacy conventions always
/// record a tool call's name and id but make its arguments opt-in, so a tool call
/// without arguments is what content capture *off* looks like, in the response as
/// well as in the history.
fn has_content(message: &Value) -> bool {
    let parts = message.get("parts").and_then(Value::as_array);
    parts.is_some_and(|parts| {
        parts.iter().any(|part| {
            if part.get("type").and_then(Value::as_str) == Some("tool_call") {
                let recorded = |v: &Value| !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty());
                part.get("arguments").is_some_and(recorded) || part.get("raw").is_some()
            } else {
                part_has_content(part)
            }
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
        ..Reduced::default()
    }
}

/// Reduces a `gen_ai.tool.message` event to a tool message object. Without content the
/// message still says which call was answered, but has no `response`.
fn tool_message(event: &NormalizedEvent) -> Reduced {
    let content = event.attributes.get(semconv::BODY_CONTENT);
    let mut part = Map::new();
    if let Some(id) = answered_call(event) {
        part.insert("id".to_owned(), id.to_json());
    }
    let mut damaged = content.is_some_and(AnyValue::has_invalid);
    let response = match content {
        None | Some(AnyValue::Empty | AnyValue::Invalid) => None,
        Some(AnyValue::String(raw)) if raw.trim().is_empty() => None,
        Some(AnyValue::String(raw)) => {
            damaged |= looks_cut_off(raw);
            Some(exact_or_text(raw))
        }
        Some(other) => Some(other.to_json()),
    };
    if let Some(response) = response {
        part.insert("response".to_owned(), response);
    }
    let mut parts = Reduced {
        damaged,
        ..Reduced::default()
    };
    if !part.is_empty() {
        let kind = Value::String("tool_call_response".to_owned());
        part.insert("type".to_owned(), kind);
        parts.items.push(Value::Object(part));
    }
    message("tool", parts)
}

/// Reduces a `gen_ai.choice` event to an assistant message object matching the
/// structured `gen_ai.output.messages` element shape.
///
/// The body is either flat (`content` / `tool_calls`) or nested under `message`,
/// as an object, as its JSON text, or as the plain answer text.
fn choice_message(event: &NormalizedEvent) -> Reduced {
    let mut parts = match event.attributes.get(semconv::BODY_MESSAGE) {
        None | Some(AnyValue::Empty) => Reduced::default(),
        Some(AnyValue::Invalid) => Reduced {
            damaged: true,
            ..Reduced::default()
        },
        Some(AnyValue::String(raw)) => match parse_lenient(raw) {
            // Any other JSON object is an answer that happens to be JSON.
            Some(Value::Object(object)) if is_message(&object) => {
                let text = Value::String(raw.clone());
                nested_message(&object).unwrap_or_else(|| value_parts(&text))
            }
            _ => value_parts(&Value::String(raw.clone())),
        },
        Some(other) => {
            let json = other.to_json();
            let nested = json.as_object().and_then(nested_message);
            let mut parts = nested.unwrap_or_else(|| Reduced {
                // An object that is not a message is kept whole, but not understood.
                damaged: json.is_object() && !is_blank(&json),
                ..value_parts(&json)
            });
            parts.damaged |= other.has_invalid();
            parts
        }
    };
    if parts.items.is_empty() {
        parts.append(body_parts(event, semconv::BODY_CONTENT));
        parts.append(tool_call_parts(
            event.attributes.get(semconv::BODY_TOOL_CALLS),
        ));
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

/// The keys by which a JSON object is recognised as a chat message.
const MESSAGE_KEYS: [&str; 4] = [
    semconv::BODY_ROLE,
    semconv::BODY_CONTENT,
    semconv::BODY_TOOL_CALLS,
    PARTS,
];
/// The fields of a message that hold its content.
const MESSAGE_BODY: [&str; 3] = [semconv::BODY_CONTENT, semconv::BODY_TOOL_CALLS, PARTS];
/// The fields of a message that say nothing about its content.
const MESSAGE_METADATA: [&str; 3] = [
    semconv::BODY_ROLE,
    semconv::BODY_INDEX,
    semconv::BODY_FINISH_REASON,
];
/// The parts of a message in the structured form.
const PARTS: &str = "parts";

/// True when a JSON object looks like a chat message.
pub(crate) fn is_message(object: &Map<String, Value>) -> bool {
    MESSAGE_KEYS.iter().any(|key| object.contains_key(*key))
}

/// Reads the parts of a message object: provider style (`content` / `tool_calls`) or
/// structured (`parts`). `None` when it has none of them, but does hold something
/// other than its role, index and finish reason, or a role that no answer has: then it
/// is an answer that happens to have such a field.
fn nested_message(object: &Map<String, Value>) -> Option<Reduced> {
    let mut parts = Reduced::default();
    for key in [PARTS, semconv::BODY_CONTENT] {
        if let Some(value) = object.get(key) {
            parts.append(value_parts(value));
        }
    }
    if let Some(calls) = object.get(semconv::BODY_TOOL_CALLS) {
        parts.append(tool_calls_value_parts(calls));
    }
    let has_more = || {
        object.iter().any(|(key, value)| match key.as_str() {
            semconv::BODY_ROLE => {
                !value.is_null() && !matches!(value.as_str(), Some("assistant" | "model"))
            }
            key => !MESSAGE_METADATA.contains(&key) && !is_blank(value),
        })
    };
    (!parts.items.is_empty() || !has_more()).then_some(parts)
}

/// Reads a body attribute as message parts, whatever OTLP type carries it.
fn body_parts(event: &NormalizedEvent, key: &str) -> Reduced {
    match event.attributes.get(key) {
        None => Reduced::default(),
        Some(AnyValue::Invalid) => Reduced {
            damaged: true,
            ..Reduced::default()
        },
        Some(value) => {
            let mut parts = value_parts(&value.to_json());
            parts.damaged |= value.has_invalid();
            parts
        }
    }
}

/// Converts a message body into structured parts. Text becomes a `text` part; an
/// array of typed parts (also as JSON text) is used as it is; any other value is
/// kept whole as the content of one text part. JSON text that was cut off is kept, but
/// damaged.
pub(crate) fn value_parts(value: &Value) -> Reduced {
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
        damaged: value.as_str().is_some_and(looks_cut_off),
        ..Reduced::default()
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
        Some(value) => {
            let mut parts = tool_calls_value_parts(&value.to_json());
            parts.damaged |= value.has_invalid();
            parts
        }
    }
}

/// Converts an OpenAI-style `tool_calls` value into structured `tool_call` parts
/// (`{"type":"tool_call","id":..,"name":..,"arguments":..}`). A value that is not
/// a list of calls is kept verbatim and marks the slot as damaged.
pub(crate) fn tool_calls_value_parts(value: &Value) -> Reduced {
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
            ..Reduced::default()
        };
    }
    Reduced {
        items: calls.iter().map(tool_call_part).collect(),
        ..Reduced::default()
    }
}

fn tool_call_part(call: &Value) -> Value {
    let mut part = Map::new();
    part.insert("type".to_owned(), Value::String("tool_call".to_owned()));
    if let Some(id) = call.get("id").and_then(Value::as_str) {
        part.insert("id".to_owned(), Value::String(id.to_owned()));
    }
    // Some emitters put name and arguments directly on the call.
    let function = call.get("function").filter(|f| f.is_object());
    let function = function.unwrap_or(call);
    if let Some(name) = function.get("name").and_then(Value::as_str) {
        part.insert("name".to_owned(), Value::String(name.to_owned()));
    }
    if let Some(arguments) = function.get("arguments") {
        let arguments = match arguments {
            Value::String(s) => exact_or_text(s),
            other => other.clone(),
        };
        part.insert("arguments".to_owned(), arguments);
    }
    if !is_standard_call(call) {
        // Whatever an unknown call shape says is kept next to what was understood.
        part.insert("raw".to_owned(), call.clone());
    }
    Value::Object(part)
}

/// True when a call holds nothing but the fields [`tool_call_part`] reads.
fn is_standard_call(call: &Value) -> bool {
    let known = |key: &str, value: &Value| match key {
        "id" | "name" => value.is_string(),
        "type" => matches!(value.as_str(), Some("function" | "tool_call")),
        "arguments" => true,
        "index" => value.is_number(),
        _ => false,
    };
    let only_known = |object: &Map<String, Value>| {
        object.iter().all(|(key, value)| {
            let optional = matches!(key.as_str(), "id" | "name" | "type" | "index" | "function");
            (optional && is_blank(value))
                || known(key, value)
                || (key == "function" && value.is_object())
        })
    };
    let function = call.get("function").and_then(Value::as_object);
    // Next to a `function` object, a name or arguments on the call itself are not read.
    let unread = function.is_some() && ["name", "arguments"].iter().any(|k| call.get(k).is_some());
    call.as_object().is_some_and(only_known)
        && function.is_none_or(|f| !f.contains_key("function") && only_known(f))
        && !unread
}
