//! Messages reduced to what they say, so that two records of one call can be compared
//! whatever form each of them uses.
//!
//! The reduction here is only used to compare; it never decides what is sealed. It
//! keeps everything it does not know, so an unknown field makes two messages differ
//! instead of disappearing.

use crate::content::is_blank;
use crate::json_text::parse_lenient;
use crate::legacy;
use crate::semconv;
use serde_json::{Map, Value};
use std::cell::Cell;
use std::collections::HashSet;

/// Where a message records which call a tool response answers, in the provider form.
const TOOL_CALL_ID_FIELD: &str = "tool_call_id";

/// Fields that provider messages often have without a value. The name of any other
/// empty field may be all it says, so that one is kept.
const OPTIONAL_FIELDS: [&str; 9] = [
    semconv::BODY_ROLE,
    semconv::BODY_FINISH_REASON,
    semconv::BODY_INDEX,
    "name",
    "refusal",
    "audio",
    "annotations",
    "function_call",
    TOOL_CALL_ID_FIELD,
];

/// One message: who said it, its parts, and every other field.
#[derive(Debug, Default, Clone)]
pub(crate) struct Message {
    role: Option<String>,
    finish_reason: Option<String>,
    parts: Vec<Value>,
    rest: Map<String, Value>,
}

/// A position in a list of messages: the next part to compare.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Cursor {
    message: usize,
    part: usize,
}

/// How many message parts one import may compare before it stops searching. A trace can repeat its
/// content so that every copy would be compared with every message; real ones need far less.
const MAX_COMPARISONS: u64 = 50_000_000;

/// The comparisons an import has left. Without any, a value counts as not found and is reported,
/// because a repetition does less harm than a loss.
#[derive(Debug)]
pub(crate) struct Effort(Cell<u64>);

impl Default for Effort {
    fn default() -> Self {
        Self(Cell::new(MAX_COMPARISONS))
    }
}

impl Effort {
    /// Uses up one comparison; false when there is none left.
    fn spend(&self) -> bool {
        let left = self.0.get();
        self.0.set(left.saturating_sub(1));
        left > 0
    }
}

/// The finish reasons recorded as metadata of a call.
#[derive(Debug, Default)]
pub(crate) struct FinishReasons(HashSet<String>);

impl FinishReasons {
    pub(crate) fn of<'a>(reasons: impl Iterator<Item = &'a str>) -> Self {
        Self(reasons.map(|r| spelled(r).to_owned()).collect())
    }

    pub(crate) fn contain(&self, reason: &str) -> bool {
        self.0.contains(spelled(reason))
    }
}

impl Message {
    /// A message of the given parts, as the readers of the legacy events make them.
    pub(crate) fn of(role: &str, parts: &[Value]) -> Self {
        Self {
            role: Some(role.to_owned()),
            parts: parts.iter().filter_map(reduced_part).collect(),
            ..Self::default()
        }
    }

    /// A message whose only part is the whole value as text.
    pub(crate) fn whole(role: &str, value: &Value) -> Self {
        Self::of(role, &[text_part(value)])
    }

    /// Reads a message object of any form. Without a role it gets `default_role`.
    pub(crate) fn read(object: &Map<String, Value>, default_role: Option<&str>) -> Self {
        let mut out = Self::default();
        let mut content = Vec::new();
        let mut others = Vec::new();
        for (key, value) in object {
            match (key.as_str(), value) {
                (semconv::BODY_ROLE, Value::String(role)) => out.role = Some(role.clone()),
                (semconv::BODY_FINISH_REASON, Value::String(reason)) => {
                    out.finish_reason = Some(reason.clone());
                }
                (semconv::BODY_INDEX, Value::Number(_)) => {}
                ("type", Value::String(kind)) if kind == "message" => {}
                ("parts", _) => others.extend(legacy::value_parts(value).items),
                (semconv::BODY_CONTENT, _) => content = legacy::value_parts(value).items,
                (semconv::BODY_TOOL_CALLS, _) => {
                    others.extend(legacy::tool_calls_value_parts(value).items);
                }
                (known, _) if OPTIONAL_FIELDS.contains(&known) && is_blank(value) => {}
                _ => {
                    out.rest.insert(key.clone(), opened(value));
                }
            }
        }
        if out.role.is_none() {
            out.role = default_role.map(str::to_owned);
        }
        if out.role.as_deref() == Some("tool") && !content.is_empty() {
            let id = out.rest.remove(TOOL_CALL_ID_FIELD);
            content = content
                .into_iter()
                .map(|part| response_from_text(part, id.as_ref()))
                .collect();
        }
        out.parts = content
            .iter()
            .chain(&others)
            .filter_map(reduced_part)
            .collect();
        out
    }

    pub(crate) fn finish_reason(&self) -> Option<&str> {
        self.finish_reason.as_deref()
    }

    pub(crate) fn role(&self) -> Option<&str> {
        self.role.as_deref()
    }

    /// True when the message says nothing, apart from a role that is expected (or, if
    /// none is expected, that the conventions define).
    pub(crate) fn is_hollow(&self, expected_role: Option<&str>) -> bool {
        self.parts.is_empty()
            && self.rest.is_empty()
            && self
                .role()
                .is_none_or(|role| expected_role.map_or_else(|| is_known_role(role), |e| e == role))
    }

    /// True when `sealed` holds all of this message from part `start` on. Returns the
    /// position after the last part found.
    fn within(
        &self,
        sealed: &Self,
        start: usize,
        finish_reasons: &FinishReasons,
        effort: &Effort,
    ) -> Option<usize> {
        if !effort.spend() {
            return None;
        }
        let rest_kept = self
            .rest
            .iter()
            .all(|(key, value)| sealed.rest.get(key) == Some(value));
        let finish_kept = self.finish_reason().is_none_or(|reason| {
            sealed.finish_reason().map_or_else(
                || finish_reasons.contain(reason),
                |kept| same_finish_reason(kept, reason),
            )
        });
        if self.role != sealed.role || !rest_kept || !finish_kept {
            return None;
        }
        let mut next = start;
        for part in &self.parts {
            let later = sealed.parts.get(next..)?;
            let found = |kept: &Value| !effort.spend() || part_within(part, kept);
            next += later.iter().position(found)? + 1;
            if effort.0.get() == 0 {
                return None;
            }
        }
        Some(next)
    }
}

/// Reads a list of messages. Anything that is not a list of message objects becomes
/// a message with the whole value as its text.
pub(crate) fn read_list(value: &Value, default_role: Option<&str>) -> Vec<Message> {
    let value = opened_once(value);
    let read = |item: &Value| match item {
        Value::Object(object) => Message::read(object, default_role),
        other => Message {
            role: default_role.map(str::to_owned),
            parts: reduced_part(&text_part(other)).into_iter().collect(),
            ..Message::default()
        },
    };
    match &value {
        Value::Array(items) => items.iter().map(read).collect(),
        other => vec![read(other)],
    }
}

/// Finds the message at or after `cursor` that holds all of `message`, and moves the
/// cursor behind it. One sealed message may hold several consecutive ones.
pub(crate) fn find<'a>(
    message: &Message,
    sealed: &'a [Message],
    cursor: &mut Cursor,
    finish_reasons: &FinishReasons,
    effort: &Effort,
) -> Option<&'a Message> {
    for (index, candidate) in sealed.iter().enumerate().skip(cursor.message) {
        let start = if index == cursor.message {
            cursor.part
        } else {
            0
        };
        if let Some(part) = message.within(candidate, start, finish_reasons, effort) {
            *cursor = if message.parts.is_empty() {
                Cursor {
                    message: index + 1,
                    part: 0,
                }
            } else {
                Cursor {
                    message: index,
                    part,
                }
            };
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn same_finish_reason(a: &str, b: &str) -> bool {
    spelled(a) == spelled(b)
}

/// The message events spell one reason `tool_calls`, the structured form `tool_call`.
fn spelled(reason: &str) -> &str {
    match reason {
        "tool_calls" => "tool_call",
        other => other,
    }
}

fn is_known_role(role: &str) -> bool {
    matches!(
        role,
        "system" | "developer" | "user" | "assistant" | "tool" | "model"
    )
}

/// Nesting depth from which [`opened`] leaves strings as they are.
const MAX_OPENED_DEPTH: usize = 128;

/// The value with every string that holds a JSON structure replaced by that structure,
/// because some forms carry as text what others carry as structure.
///
/// Each string is a JSON document with a recursion limit of its own, so a hostile trace could hide
/// any number of documents inside each other and overflow the stack. Strings below
/// [`MAX_OPENED_DEPTH`] levels therefore stay text, which bounds the total depth.
pub(crate) fn opened(value: &Value) -> Value {
    opened_at(value, 0)
}

fn opened_at(value: &Value, depth: usize) -> Value {
    let value = if depth < MAX_OPENED_DEPTH {
        opened_once(value)
    } else {
        value.clone()
    };
    match value {
        Value::Array(items) => items.iter().map(|v| opened_at(v, depth + 1)).collect(),
        Value::Object(object) => object
            .iter()
            .map(|(key, field)| (key.clone(), opened_at(field, depth + 1)))
            .collect::<Map<String, Value>>()
            .into(),
        scalar => scalar,
    }
}

fn opened_once(value: &Value) -> Value {
    value
        .as_str()
        .filter(|text| text.trim_start().starts_with(['{', '[']))
        .and_then(parse_lenient)
        .unwrap_or_else(|| value.clone())
}

fn text_part(content: &Value) -> Value {
    let mut part = Map::new();
    part.insert("type".to_owned(), Value::from("text"));
    part.insert("content".to_owned(), content.clone());
    Value::Object(part)
}

/// The text of a tool message is the response to a call.
fn response_from_text(part: Value, id: Option<&Value>) -> Value {
    let Some(content) = part
        .as_object()
        .filter(|p| p.len() == 2 && p.get("type").and_then(Value::as_str) == Some("text"))
        .and_then(|p| p.get("content"))
    else {
        return part;
    };
    tool_response(id, Some(content))
}

/// A `tool_call_response` part.
pub(crate) fn tool_response(id: Option<&Value>, response: Option<&Value>) -> Value {
    let mut part = Map::new();
    part.insert("type".to_owned(), Value::from("tool_call_response"));
    for (key, value) in [("id", id), ("response", response)] {
        if let Some(value) = value {
            part.insert(key.to_owned(), value.clone());
        }
    }
    Value::Object(part)
}

/// A part with its fields under one name whatever the form, or `None` when it says
/// nothing. Below the fields of the part, every key and every empty value counts.
fn reduced_part(part: &Value) -> Option<Value> {
    let Some(object) = part.as_object().filter(|o| o.contains_key("type")) else {
        return reduced_part(&text_part(part));
    };
    let kind = object.get("type").and_then(Value::as_str).unwrap_or("");
    let (known, aliases): (&[&str], &[&str]) = match kind {
        "text" => (&["content"], &["text"]),
        "tool_call" => (&["id", "name", "arguments"], &[]),
        "tool_call_response" => (&["id", "response"], &["result", "content"]),
        _ => (&[], &[]),
    };
    let target = known.last().copied().unwrap_or_default();
    let has_target = object.contains_key(target);
    let mut aliased = false;
    let mut out = Map::new();
    for (key, value) in object {
        // An empty text or id says nothing, but empty arguments and responses do.
        let says_nothing = match value {
            Value::Null => true,
            Value::String(text) => text.trim().is_empty(),
            _ => false,
        };
        let is_alias = aliases.contains(&key.as_str());
        if says_nothing && (is_alias || known.contains(&key.as_str())) {
            continue;
        }
        let name = if is_alias && !has_target && !aliased {
            aliased = true;
            target
        } else {
            key.as_str()
        };
        out.insert(name.to_owned(), opened(value));
    }
    (out.len() > 1 || known.is_empty()).then_some(Value::Object(out))
}

/// True when every field of `part` is in `kept` with the same value.
fn part_within(part: &Value, kept: &Value) -> bool {
    match (part.as_object(), kept.as_object()) {
        (Some(part), Some(kept)) => part.iter().all(|(key, value)| kept.get(key) == Some(value)),
        _ => part == kept,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn covered(sealed: &Value, source: &Value) -> bool {
        let sealed = read_list(sealed, None);
        let (reasons, effort) = (FinishReasons::default(), Effort::default());
        let mut cursor = Cursor::default();
        read_list(source, None)
            .iter()
            .all(|message| find(message, &sealed, &mut cursor, &reasons, &effort).is_some())
    }

    #[test]
    fn messages_are_covered_by_any_spelling_but_not_in_another_order() {
        let text = |role: &str, text: &str| json!({"role": role, "content": text});
        let parts = |role: &str, text: &str| json!({"role": role, "parts": [{"type": "text", "content": text}], "finish_reason": "stop"});
        let history = json!([parts("user", "yes"), parts("assistant", "no")]);
        for same in [
            json!([text("user", "yes"), text("assistant", "no")]),
            json!([text("user", "yes")]),
            Value::String(history.to_string()),
        ] {
            assert!(covered(&history, &same), "{same}");
        }
        for other in [
            json!([text("user", "no"), text("assistant", "yes")]),
            json!([text("assistant", "no"), text("user", "yes")]),
            json!([text("user", "maybe")]),
            json!([text("assistant", "yes")]),
            json!([text("user", "yes"), text("user", "yes")]),
            json!([{"role": "user", "content": "yes", "note": "n"}]),
        ] {
            assert!(!covered(&history, &other), "{other}");
        }
    }

    #[test]
    fn tool_parts_compare_keys_and_values() {
        let call = |arguments: Value| json!([{"role": "assistant", "parts": [{"type": "tool_call", "id": "1", "name": "t", "arguments": arguments}]}]);
        let sealed = call(json!({"a": 1, "b": null}));
        assert!(covered(&sealed, &call(json!(r#"{"b":null,"a":1}"#))));
        for other in [json!({"a": 1}), json!({"b": 1, "a": null}), json!({})] {
            assert!(!covered(&sealed, &call(other.clone())), "{other}");
        }
        let structured = json!([{"role": "tool", "parts": [{"type": "tool_call_response", "id": "1", "result": "r"}]}]);
        let provider = json!([{"role": "tool", "tool_call_id": "1", "content": "r"}]);
        assert!(covered(&structured, &provider));
        assert!(covered(&provider, &structured));
    }

    #[test]
    fn only_messages_without_any_statement_are_hollow() {
        let hollow = |value: Value, role| {
            read_list(&value, None)
                .first()
                .is_some_and(|m| m.is_hollow(role))
        };
        assert!(hollow(
            json!({"role": "user", "index": 0, "refusal": null}),
            None
        ));
        assert!(!hollow(json!({"DROPTABLE": null}), None));
        assert!(!hollow(json!({"role": "admin"}), None));
        assert!(!hollow(json!({"role": "user"}), Some("assistant")));
        assert!(!hollow(json!({"role": "user", "name": "x"}), None));
    }
}
