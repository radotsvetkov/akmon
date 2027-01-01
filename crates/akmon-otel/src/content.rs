//! Content extraction: structured attributes, the inference-details event, and
//! the legacy (<= v1.36) message events.
//!
//! Per span, each content slot (system instructions, input messages, output
//! messages) is resolved exactly once (OTEL-9) with this precedence:
//!
//! 1. the structured span attribute (`gen_ai.system_instructions`,
//!    `gen_ai.input.messages`, `gen_ai.output.messages`);
//! 2. the same attribute on a `gen_ai.client.inference.operation.details` event
//!    (a span event, or a log record joined to the span);
//! 3. the value synthesized from the legacy message events (see [`crate::legacy`]),
//!    span events before log records.
//!
//! The first source with *usable* content wins, unless it has messages without their content and
//! a later one does not. A source that is present but
//! damaged (truncated JSON, an unreducible body) never counts as captured: it is
//! kept as evidence in the slot only when no other source supplies it. Content of
//! the other sources that the winner lacks is recorded by [`crate::coverage`].
//!
//! All routes produce the same canonical role+parts JSON for the same logical
//! content, so their content-object hashes match.

use crate::json_text::{looks_cut_off, parse_exact, parse_lenient};
use crate::legacy;
use crate::otlp::NormalizedSpan;
use crate::semconv;
use crate::value::AnyValue;
use serde_json::{Map, Value};

/// Where a span's content came from (recorded in the config object).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ContentSources {
    /// A structured span attribute supplied at least one slot.
    pub(crate) attributes: bool,
    /// An inference-details event supplied at least one slot.
    pub(crate) details_event: bool,
    /// Legacy message events supplied at least one slot.
    pub(crate) legacy_events: bool,
    /// At least one slot came from an OTLP log record instead of the span.
    pub(crate) log_records: bool,
}

/// How much of a content slot the source telemetry supplied, worst first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SlotState {
    /// Nothing was recorded.
    #[default]
    Absent,
    /// Messages were recorded, but none of them holds any content.
    Hollow,
    /// Something was recorded that is not readable message content, for example
    /// JSON cut off by an attribute length limit.
    Unparseable,
    /// Real content was captured.
    Captured,
}

/// One content slot: its state and the value to seal, if any.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Slot {
    pub(crate) state: SlotState,
    pub(crate) value: Option<Value>,
    /// A message of the slot was recorded without the content it is about.
    pub(crate) content_missing: bool,
}

impl Slot {
    /// True when the slot counts as captured content.
    pub(crate) fn is_captured(&self) -> bool {
        self.state == SlotState::Captured
    }

    /// Orders slots by how much they supply: of two captured ones, the one that lacks nothing.
    fn rank(&self) -> (SlotState, bool) {
        (self.state, self.is_captured() && !self.content_missing)
    }

    /// True when the slot holds only damaged content.
    pub(crate) fn is_unparseable(&self) -> bool {
        self.state == SlotState::Unparseable
    }
}

/// The resolved content slots of one provider span.
#[derive(Debug, Default)]
pub(crate) struct SpanContent {
    pub(crate) system_instructions: Slot,
    pub(crate) input_messages: Slot,
    pub(crate) output_messages: Slot,
    pub(crate) sources: ContentSources,
}

impl SpanContent {
    /// The request content object (system instructions + input messages), or
    /// `None` when neither slot carries a value.
    pub(crate) fn request(&self) -> Option<Value> {
        let mut obj = Map::new();
        if let Some(system) = &self.system_instructions.value {
            obj.insert("system_instructions".to_owned(), system.clone());
        }
        if let Some(input) = &self.input_messages.value {
            obj.insert("input_messages".to_owned(), input.clone());
        }
        (!obj.is_empty()).then_some(Value::Object(obj))
    }

    /// The input messages as a slice (empty when absent or not an array).
    pub(crate) fn input_slice(&self) -> &[Value] {
        self.input_messages
            .value
            .as_ref()
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

/// Reads a `gen_ai.input.messages` / `gen_ai.output.messages` value.
///
/// Only an array of message objects is usable. Blank strings, `null`, `[]`, `{}`
/// and `""` are absent (OTEL-1); anything else, including a string that is not
/// valid JSON, is kept verbatim but marked unparseable.
pub(crate) fn read_messages(value: Option<&AnyValue>) -> Slot {
    let json = match value {
        None | Some(AnyValue::Empty) => return Slot::default(),
        Some(AnyValue::Invalid) => {
            return Slot {
                state: SlotState::Unparseable,
                ..Slot::default()
            };
        }
        Some(AnyValue::String(raw)) if raw.trim().is_empty() => return Slot::default(),
        Some(AnyValue::String(raw)) => match parse_lenient(raw) {
            Some(json) => json,
            None => {
                return Slot {
                    state: SlotState::Unparseable,
                    value: Some(Value::String(raw.clone())),
                    ..Slot::default()
                };
            }
        },
        Some(other) => other.to_json(),
    };
    if is_blank(&json) {
        return Slot::default();
    }
    let content_missing = json
        .as_array()
        .is_some_and(|messages| messages.iter().any(message_lacks_content));
    let state = match json.as_array() {
        _ if value.is_some_and(AnyValue::has_invalid) => SlotState::Unparseable,
        Some(messages) if messages.iter().all(Value::is_object) => {
            if messages.iter().any(message_has_content) {
                SlotState::Captured
            } else {
                SlotState::Hollow
            }
        }
        _ => SlotState::Unparseable,
    };
    Slot {
        state,
        value: Some(json),
        content_missing,
    }
}

/// Reads a `gen_ai.system_instructions` value: an array of parts, or plain text.
fn read_system(value: Option<&AnyValue>) -> Slot {
    let cut_off = value.is_some_and(|v| v.has_invalid() || v.as_str().is_some_and(looks_cut_off));
    match json_or_text(value) {
        None if cut_off => Slot {
            state: SlotState::Unparseable,
            ..Slot::default()
        },
        None => Slot::default(),
        Some(json) => Slot {
            state: if cut_off {
                SlotState::Unparseable
            } else {
                SlotState::Captured
            },
            content_missing: body_lacks_content(&json, false),
            value: Some(json),
        },
    }
}

/// Converts an attribute into JSON: a string is parsed when it is a JSON structure and
/// kept verbatim otherwise, so that the text `1.10` stays `1.10`. Values without
/// content are `None`.
pub(crate) fn json_or_text(value: Option<&AnyValue>) -> Option<Value> {
    let json = match value? {
        AnyValue::String(raw) => parse_lenient(raw)
            .filter(|json| !json.is_number() && !json.is_boolean())
            .unwrap_or_else(|| Value::String(raw.clone())),
        other => other.to_json(),
    };
    (!is_blank(&json)).then_some(json)
}

/// Reads tool-call arguments or a tool-call result.
///
/// A string holding a JSON object or array is parsed, unless that would change it
/// (see [`parse_exact`]); every other string is kept verbatim, so `"1.10"` stays
/// `"1.10"`. An explicit `{}` or `[]` is a real (empty) value; only a missing
/// attribute, `null` and a blank string are absent. JSON that an attribute length
/// limit cut off is kept verbatim but is not captured content; plain text that was
/// cut off cannot be told apart from a complete one.
pub(crate) fn read_tool_value(value: Option<&AnyValue>) -> Slot {
    let (state, value) = match value {
        None | Some(AnyValue::Empty) => return Slot::default(),
        Some(AnyValue::Invalid) => (SlotState::Unparseable, None),
        Some(AnyValue::String(raw)) if matches!(raw.trim(), "" | "null") => {
            return Slot::default();
        }
        Some(AnyValue::String(raw)) if looks_cut_off(raw) => {
            (SlotState::Unparseable, Some(Value::String(raw.clone())))
        }
        Some(AnyValue::String(raw)) => (SlotState::Captured, Some(exact_or_text(raw))),
        Some(other) => (readable(other), Some(other.to_json())),
    };
    Slot {
        state,
        value,
        ..Slot::default()
    }
}

/// A structured value counts as captured unless part of it could not be read.
fn readable(value: &AnyValue) -> SlotState {
    if value.has_invalid() {
        SlotState::Unparseable
    } else {
        SlotState::Captured
    }
}

/// Parses an object or array exactly, falling back to the verbatim string.
pub(crate) fn exact_or_text(raw: &str) -> Value {
    parse_exact(raw).unwrap_or_else(|| Value::String(raw.to_owned()))
}

/// True for JSON values that carry no content: `null`, blank strings, `[]`, `{}`.
pub(crate) fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// True when a message object holds at least one part with content. Messages in the
/// provider's own shape (`content` / `tool_calls` instead of `parts`) also count.
pub(crate) fn message_has_content(message: &Value) -> bool {
    match message.get("parts") {
        Some(Value::Array(parts)) => parts.iter().any(part_has_content),
        Some(other) if !is_blank(other) => true,
        _ => ["content", "tool_calls"].iter().any(|key| {
            message.get(*key).is_some_and(|value| match value {
                // A list of parts that only name their type holds nothing.
                Value::Array(parts) => parts.iter().any(|part| !part_lacks_content(part)),
                other => !is_blank(other),
            })
        }),
    }
}

/// True when a message part carries content rather than only describing its type.
pub(crate) fn part_has_content(part: &Value) -> bool {
    let Some(object) = part.as_object() else {
        return !is_blank(part);
    };
    match object.get("type").and_then(Value::as_str) {
        // An empty response is a response; a part without one only names the call.
        Some("tool_call_response") => ["response", "result", "content"]
            .iter()
            .any(|key| object.get(*key).is_some_and(|v| !v.is_null())),
        None | Some("text" | "reasoning" | "transcription" | "compaction" | "blob") => {
            ["content", "text"]
                .iter()
                .any(|key| object.get(*key).is_some_and(|v| !is_blank(v)))
        }
        Some(_) => object.iter().any(|(key, value)| {
            !matches!(
                key.as_str(),
                "type" | "type_original" | "mime_type" | "modality"
            ) && !is_blank(value)
        }),
    }
}

/// The fields that hold what a message says, besides `parts` and `content`.
const SPOKEN: [&str; 6] = [
    semconv::BODY_TOOL_CALLS,
    "function_call",
    "refusal",
    "reasoning",
    "reasoning_content",
    "audio",
];

/// True when a message object was recorded without what it says, as by a source that strips the
/// content of some messages. An empty text is content that was recorded.
pub(crate) fn message_lacks_content(message: &Value) -> bool {
    let Some(object) = message.as_object() else {
        return false;
    };
    let is_tool = matches!(
        object.get(semconv::BODY_ROLE).and_then(Value::as_str),
        Some("tool" | "function")
    );
    let bodies = [
        object.get("parts").map(|v| (v, false)),
        object.get(semconv::BODY_CONTENT).map(|v| (v, is_tool)),
    ];
    let mut bodies = bodies.into_iter().flatten().peekable();
    let has_body = bodies.peek().is_some();
    let mut recorded = false;
    for (body, is_tool) in bodies {
        let lacks = body_lacks_content(body, is_tool);
        if lacks && !is_blank(body) {
            return true;
        }
        recorded |= !lacks;
    }
    !recorded
        && !object.iter().any(|(key, value)| {
            let spoken = SPOKEN.contains(&key.as_str());
            // Without a body, a field that is not known may be what this producer calls it.
            (spoken || (!has_body && !is_message_label(key))) && !is_blank(value)
        })
}

/// True for the fields that say which message it is, not what it says.
fn is_message_label(key: &str) -> bool {
    matches!(
        key,
        semconv::BODY_ROLE
            | semconv::BODY_INDEX
            | semconv::BODY_FINISH_REASON
            | semconv::BODY_ID
            | "type"
            | "name"
            | "tool_call_id"
            | "call_id"
            | "status"
            | "timestamp"
    )
}

/// True when the body of a message (its `parts` or `content`) was recorded without content: it is
/// `null`, `[]` or `{}`, or a list in which any part lacks its content. A list can also be given as
/// JSON text. What a tool returned (`is_tool`) can be any JSON, so there only `null` and typed parts
/// are judged: an empty result is a result.
pub(crate) fn body_lacks_content(body: &Value, is_tool: bool) -> bool {
    let typed = |item: &Value| item.get("type").is_some_and(Value::is_string);
    let item_lacks = |item: &Value| (!is_tool || typed(item)) && part_lacks_content(item);
    match body {
        Value::Null => true,
        Value::String(text) if text.trim_start().starts_with('[') => match parse_lenient(text) {
            Some(Value::Array(items)) if items.is_empty() => !is_tool,
            Some(Value::Array(items)) => {
                items.iter().all(typed) && items.iter().any(part_lacks_content)
            }
            _ => false,
        },
        Value::Array(items) => (!is_tool && items.is_empty()) || items.iter().any(item_lacks),
        Value::Object(object) if object.is_empty() => !is_tool,
        // An object without a type is an answer that happens to be JSON.
        Value::Object(_) => typed(body) && part_lacks_content(body),
        _ => false,
    }
}

/// True when one part of a message was recorded without its content.
fn part_lacks_content(part: &Value) -> bool {
    let Some(object) = part.as_object() else {
        return part.is_null();
    };
    let any_of = |keys: &[&str], recorded: fn(&Value) -> bool| {
        keys.iter()
            .any(|key| object.get(*key).is_some_and(recorded))
    };
    // An empty text is recorded content; `{}` and `[]` are not a text.
    let is_text = |v: &Value| v.is_string() || !is_blank(v);
    match object.get("type").and_then(Value::as_str) {
        Some("tool_call_response" | "tool_result" | "function_call_output") => {
            !any_of(&["response", "result", "content", "output"], |v| {
                !v.is_null()
            })
        }
        Some(
            "text" | "input_text" | "output_text" | "reasoning" | "transcription" | "compaction"
            | "blob",
        ) => !any_of(&["content", "text"], is_text),
        Some(_) => !part_has_content(part),
        None => {
            !any_of(&["content", "text"], is_text)
                && !object
                    .iter()
                    .any(|(key, value)| !is_message_label(key) && !is_blank(value))
        }
    }
}

/// Resolves the content slots of a span once (see the module docs). `failed` says
/// whether the span records a failure, which decides how the legacy events route.
pub(crate) fn span_content(span: &NormalizedSpan, failed: bool) -> SpanContent {
    let mut sources = ContentSources::default();
    let legacy = legacy::reduce(span, failed);
    let mut resolve = |key: &str, read: fn(Option<&AnyValue>) -> Slot, legacy: [Slot; 2]| {
        let attributes = ContentSources {
            attributes: true,
            ..ContentSources::default()
        };
        let mut best = (read(span.attributes.get(key)), attributes);
        let mut offer = |slot: Slot, source: ContentSources| {
            if slot.rank() > best.0.rank() {
                best = (slot, source);
            } else if best.0.state == SlotState::Absent {
                best.0.content_missing |= slot.content_missing;
            }
        };
        for event in span.events_named(semconv::EVENT_INFERENCE_DETAILS) {
            let source = ContentSources {
                details_event: true,
                log_records: event.from_log,
                ..ContentSources::default()
            };
            offer(read(event.attributes.get(key)), source);
        }
        for (slot, from_log) in legacy.into_iter().zip([false, true]) {
            let source = ContentSources {
                legacy_events: true,
                log_records: from_log,
                ..ContentSources::default()
            };
            offer(slot, source);
        }
        if best.0.value.is_some() {
            sources.merge(best.1);
        }
        best.0
    };
    let [from_span, from_logs] = legacy;
    let system_instructions = resolve(
        semconv::SYSTEM_INSTRUCTIONS,
        read_system,
        [from_span.system, from_logs.system],
    );
    let input_messages = resolve(
        semconv::INPUT_MESSAGES,
        read_messages,
        [from_span.input, from_logs.input],
    );
    let output_messages = resolve(
        semconv::OUTPUT_MESSAGES,
        read_messages,
        [from_span.output, from_logs.output],
    );
    SpanContent {
        system_instructions,
        input_messages,
        output_messages,
        sources,
    }
}

impl ContentSources {
    /// Adds the sources of another span or slot.
    pub(crate) fn merge(&mut self, other: Self) {
        self.attributes |= other.attributes;
        self.details_event |= other.details_event;
        self.legacy_events |= other.legacy_events;
        self.log_records |= other.log_records;
    }
}

/// One assistant turn extracted from the output messages (OTEL-12).
#[derive(Debug)]
pub(crate) struct AssistantContent {
    /// Text parts only (an array, possibly empty).
    pub(crate) message: Value,
    /// `tool_call` parts, when present.
    pub(crate) tool_calls: Option<Value>,
    /// Number of non-text, non-tool-call parts (reasoning, uri, blob, file, ...)
    /// that are kept only in the provider-call response object, not in the turn.
    pub(crate) parts_not_in_turn: u64,
}

impl AssistantContent {
    /// True when the turn carries real assistant content: at least one non-empty
    /// text part, or at least one tool call. A choice holding only reasoning, uri,
    /// blob or file parts (or nothing) is not a real assistant turn.
    pub(crate) fn has_real_content(&self) -> bool {
        if self.tool_calls.is_some() {
            return true;
        }
        self.message.as_array().is_some_and(|parts| {
            parts
                .iter()
                .any(|p| p.get("content").is_some_and(|c| !is_blank(c)))
        })
    }
}

/// Extracts one [`AssistantContent`] per assistant message (choice) in the output.
///
/// A message without a role is the model's own output: conventions after v0.1.0
/// leave the role unset when the API does not supply one.
///
/// Only `text` parts (and untyped parts) become the turn's message; `tool_call`
/// parts become its tool calls; any other part type (v1.38 `reasoning`, `uri`,
/// `blob`, `file`, ...) is not hashed as assistant text. Those parts remain in the
/// provider call's response object, which holds the full output verbatim.
pub(crate) fn assistant_contents(output: Option<&Value>) -> Vec<AssistantContent> {
    let Some(messages) = output.and_then(Value::as_array) else {
        return Vec::new();
    };
    messages
        .iter()
        .filter(|m| match m.get("role") {
            None | Some(Value::Null) => true,
            Some(role) => role.as_str() == Some("assistant"),
        })
        .map(|assistant| {
            let mut text_parts = Vec::new();
            let mut tool_call_parts = Vec::new();
            let mut parts_not_in_turn = 0_u64;
            let parts = assistant
                .get("parts")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            for part in parts {
                match part.get("type").and_then(Value::as_str) {
                    Some("tool_call") => tool_call_parts.push(part.clone()),
                    Some("text") | None => text_parts.push(part.clone()),
                    Some(_) => parts_not_in_turn += 1,
                }
            }
            AssistantContent {
                message: Value::Array(text_parts),
                tool_calls: if tool_call_parts.is_empty() {
                    None
                } else {
                    Some(Value::Array(tool_call_parts))
                },
                parts_not_in_turn,
            }
        })
        .collect()
}

/// True when a message object has `role == "user"`.
pub(crate) fn is_user(message: &Value) -> bool {
    message.get("role").and_then(Value::as_str) == Some("user")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn text(raw: &str) -> AnyValue {
        AnyValue::String(raw.to_owned())
    }

    #[test]
    fn empty_messages_are_absent() {
        for v in [
            text(""),
            text("   "),
            text("[]"),
            text("null"),
            text("{}"),
            AnyValue::Array(Vec::new()),
            AnyValue::Empty,
        ] {
            assert_eq!(read_messages(Some(&v)), Slot::default(), "{v:?}");
        }
    }

    #[test]
    fn empty_tool_values_are_captured_but_missing_ones_are_not() {
        for v in [text(""), text("  "), text("null"), AnyValue::Empty] {
            assert_eq!(read_tool_value(Some(&v)), Slot::default(), "{v:?}");
        }
        let read = |v: AnyValue| {
            let slot = read_tool_value(Some(&v));
            assert!(slot.is_captured(), "{v:?}");
            slot.value
        };
        assert_eq!(read(text("{}")), Some(json!({})));
        assert_eq!(read(text("[]")), Some(json!([])));
        assert_eq!(read(AnyValue::Kvlist(Vec::new())), Some(json!({})));
        assert_eq!(read(text("rainy")), Some(json!("rainy")));
        assert_eq!(read(text("1.10")), Some(json!("1.10")));
    }

    #[test]
    fn message_slots_need_a_part_with_content() {
        let state = |raw: &str| read_messages(Some(&text(raw))).state;
        for hollow in [
            r#"[{"role":"user","parts":[]}]"#,
            r#"[{"role":"assistant","parts":[{"type":"text","content":" "}]}]"#,
            r#"[{"role":"user","parts":[{"type":"blob","modality":"image"}]}]"#,
        ] {
            assert_eq!(state(hollow), SlotState::Hollow, "{hollow}");
        }
        for real in [
            r#"[{"role":"assistant","parts":[{"type":"tool_call","name":"t"}]}]"#,
            r#"[{"role":"tool","parts":[{"type":"tool_call_response","response":""}]}]"#,
            r#"[{"role":"user","parts":[{"type":"uri","uri":"https://x"}]}]"#,
            r#"[{"role":"user","parts":[{"type":"acme.widget","payload":1}]}]"#,
            r#"[{"role":"user","content":"hi"}]"#,
        ] {
            assert_eq!(state(real), SlotState::Captured, "{real}");
        }
        for bad in [r#"[{"role": "us"#, "hello", "[1,2]", r#"{"role":"user"}"#] {
            assert_eq!(state(bad), SlotState::Unparseable, "{bad}");
        }
    }

    #[test]
    fn reasoning_parts_are_not_assistant_text() {
        let output = json!([
            {"role":"assistant","parts":[
                {"type":"reasoning","content":"thinking"},
                {"type":"text","content":"answer"}
            ]},
            {"role":"assistant","parts":[{"type":"text","content":"alt"}]}
        ]);
        let turns = assistant_contents(Some(&output));
        assert_eq!(turns.len(), 2);
        assert_eq!(
            turns[0].message,
            json!([{"type":"text","content":"answer"}])
        );
        assert_eq!(turns[0].parts_not_in_turn, 1);
        assert!(turns[0].tool_calls.is_none());
    }
}
