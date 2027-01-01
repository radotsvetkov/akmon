//! The safety net behind the content readers: whatever a span recorded that did not
//! end up in the objects of its call.
//!
//! Every content slot takes one value, but a trace may hold several: messages on the
//! span and on an event that do not say the same, tool arguments on a model call, a
//! message body with fields nobody defined, an attribute given twice. The readers in
//! [`crate::content`] and [`crate::legacy`] pick and translate; this module compares
//! what they produced with what was there and returns the rest, so that it can be
//! recorded (`content_variants` and `differing_attributes` in the config object)
//! instead of vanishing.
//!
//! A value is compared with the slot it belongs to and with nothing else: an answer
//! that repeats an earlier turn is still not the sealed answer. Messages are compared
//! in order, by role, keys and values (see [`crate::messages`]). When in doubt a value
//! is reported, because a repetition does less harm than a loss.

use crate::calls::{attr, insert_str, is_named_metadata, is_recorded_metadata};
use crate::content::{is_blank, read_tool_value};
use crate::json_text::Texts;
use crate::legacy;
use crate::messages::{self, Cursor, Effort, FinishReasons, Message};
use crate::otlp::{NormalizedEvent, NormalizedSpan};
use crate::semconv::{self, CONTENT_KEYS, GenAiEventClass, classify_event};
use crate::value::AnyValue;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

/// Attributes every SDK or logger may add to an event; they are not content.
const AMBIENT_PREFIXES: [&str; 5] = ["event.", "log.", "thread.", "code.", "exception."];

/// The fields of a message event that describe the message.
const DESCRIBING: [&str; 4] = [
    semconv::BODY_ROLE,
    semconv::BODY_ID,
    semconv::BODY_INDEX,
    semconv::BODY_FINISH_REASON,
];

/// The fields of a message event that carry its content.
const CONTENT_FIELDS: [&str; 3] = [
    semconv::BODY_MESSAGE,
    semconv::BODY_CONTENT,
    semconv::BODY_TOOL_CALLS,
];

/// Most attributes of one message event that are repeated with its variants, over all of them.
const MAX_REPEATED_ATTRIBUTES: usize = 10_000;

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
    /// What the message event said about the value (role, call id, ...).
    pub(crate) event_attributes: Map<String, Value>,
}

/// What a span recorded that is not in the objects of its call.
#[derive(Debug, Default)]
pub(crate) struct Missing {
    pub(crate) variants: Vec<Variant>,
    /// Metadata of message events that the call does not have, as entries of
    /// `differing_attributes`.
    pub(crate) metadata: Vec<Map<String, Value>>,
}

impl Missing {
    fn variant(&mut self, source: &Source<'_>, event_attributes: Map<String, Value>) {
        self.variants.push(Variant {
            source: source.place.to_owned(),
            key: source.key.to_owned(),
            value: source.value.to_json(),
            event_attributes,
        });
    }
}

/// What was sealed for one call.
#[derive(Default)]
pub(crate) struct Sealed<'a> {
    /// The sealed value by content attribute key.
    slots: Vec<(&'static str, &'a Value)>,
    /// Whether the call failed, which decides where a last assistant message belongs.
    pub(crate) failed: bool,
}

impl<'a> Sealed<'a> {
    /// Adds the value that fills the slot of a content attribute.
    pub(crate) fn slot(&mut self, key: &'static str, value: Option<&'a Value>) {
        if let Some(value) = value {
            self.slots.push((key, value));
        }
    }

    fn get(&self, key: &str) -> Option<&'a Value> {
        let slot = self.slots.iter().find(|(k, _)| *k == key);
        slot.map(|(_, value)| *value)
    }
}

/// The attributes of a span and its details events, the first value of each (see [`attr`]).
struct Attributes<'a>(HashMap<&'a str, &'a AnyValue>);

impl<'a> Attributes<'a> {
    fn of(span: &'a NormalizedSpan) -> Self {
        let mut first = HashMap::new();
        let details = span.events_named(semconv::EVENT_INFERENCE_DETAILS);
        for attributes in std::iter::once(&span.attributes).chain(details.map(|e| &e.attributes)) {
            for (key, value) in attributes.iter().filter(|(_, v)| !v.is_missing()) {
                first.entry(key.as_str()).or_insert(value);
            }
        }
        Self(first)
    }

    /// True when the metadata of the call holds the value of this attribute. The provider
    /// has an old and a new name.
    fn hold(&self, key: &str, value: &AnyValue) -> bool {
        let keys: &[&str] = match key {
            semconv::SYSTEM_DEPRECATED | semconv::PROVIDER_NAME => {
                &[semconv::SYSTEM_DEPRECATED, semconv::PROVIDER_NAME]
            }
            _ => &[key],
        };
        keys.iter().any(|key| self.0.get(key) == Some(&value))
    }
}

/// The sealed messages of a call, prepared for comparison.
struct Conversation<'a> {
    system: Vec<Message>,
    input: Vec<Message>,
    output: Vec<Message>,
    /// Every sealed value, opened (see [`messages::opened`]).
    opened: Vec<(&'static str, Value)>,
    finish_reasons: FinishReasons,
    attributes: Attributes<'a>,
    effort: &'a Effort,
}

impl<'a> Conversation<'a> {
    fn of(span: &'a NormalizedSpan, sealed: &Sealed<'_>, effort: &'a Effort) -> Self {
        let read = |key: &str| {
            sealed
                .get(key)
                .map_or_else(Vec::new, |value| read_slot(key, value))
        };
        let reasons = attr(span, semconv::FINISH_REASONS).and_then(AnyValue::as_array);
        Self {
            system: read(semconv::SYSTEM_INSTRUCTIONS),
            input: read(semconv::INPUT_MESSAGES),
            output: read(semconv::OUTPUT_MESSAGES),
            opened: sealed
                .slots
                .iter()
                .map(|(key, value)| (*key, messages::opened(value)))
                .collect(),
            finish_reasons: FinishReasons::of(
                reasons
                    .unwrap_or_default()
                    .iter()
                    .filter_map(AnyValue::as_str),
            ),
            attributes: Attributes::of(span),
            effort,
        }
    }

    /// True when all messages are there, in this order.
    fn holds(&self, sealed: &[Message], messages: &[Message]) -> bool {
        let mut cursor = Cursor::default();
        messages.iter().all(|message| {
            is_recorded_hollow(message, &self.finish_reasons)
                || messages::find(
                    message,
                    sealed,
                    &mut cursor,
                    &self.finish_reasons,
                    self.effort,
                )
                .is_some()
        })
    }
}

/// True for a message without content whose finish reason is known elsewhere.
fn is_recorded_hollow(message: &Message, finish_reasons: &FinishReasons) -> bool {
    message.is_hollow(None)
        && message
            .finish_reason()
            .is_none_or(|reason| finish_reasons.contain(reason))
}

/// Reads the value of a message attribute. The system instructions are the parts of
/// one message.
fn read_slot(key: &str, value: &Value) -> Vec<Message> {
    match key {
        semconv::SYSTEM_INSTRUCTIONS => {
            vec![Message::of("system", &legacy::value_parts(value).items)]
        }
        semconv::OUTPUT_MESSAGES => messages::read_list(value, Some("assistant")),
        _ => messages::read_list(value, None),
    }
}

/// What is recorded on `span` but missing from `sealed`.
pub(crate) fn missing_content(
    span: &NormalizedSpan,
    sealed: &Sealed<'_>,
    effort: &Effort,
) -> Missing {
    let conversation = Conversation::of(span, sealed, effort);
    let mut missing = Missing::default();
    structured_content(span, sealed, &conversation, &mut missing);
    for from_log in [false, true] {
        let mut cursors = Cursors::default();
        for routed in legacy::routed_events(span, sealed.failed, from_log) {
            let record = EventRecord {
                span,
                sealed,
                conversation: &conversation,
                event: routed.event,
                is_output: routed.is_output,
                rank: routed.rank,
                occurrence: routed.occurrence,
            };
            record.compare(&mut cursors, &mut missing);
        }
    }
    let mut seen: HashSet<(String, String, String, String)> = HashSet::new();
    missing.variants.retain(|v| {
        seen.insert((
            v.source.clone(),
            v.key.clone(),
            v.value.to_string(),
            Value::Object(v.event_attributes.clone()).to_string(),
        ))
    });
    missing
}

/// Compares the content attributes of the span and of its details events. A cut-off
/// copy of another recorded value is not reported.
fn structured_content(
    span: &NormalizedSpan,
    sealed: &Sealed<'_>,
    conversation: &Conversation<'_>,
    missing: &mut Missing,
) {
    let sources = structured_sources(span);
    let mut texts: HashMap<&str, Vec<&str>> = HashMap::new();
    for source in &sources {
        if let Some(text) = source.value.as_str() {
            texts.entry(source.key).or_default().push(text);
        }
    }
    let texts: HashMap<&str, Texts<'_>> = texts
        .into_iter()
        .map(|(key, texts)| (key, Texts::new(texts.into_iter())))
        .collect();
    let is_fragment = |source: &Source<'_>| {
        CONTENT_KEYS.contains(&source.key)
            && source.value.as_str().is_some_and(|cut| {
                texts
                    .get(source.key)
                    .is_some_and(|texts| texts.hold_more_than(cut))
            })
    };
    for source in &sources {
        if is_unknown_and_empty(source) {
            let entry = metadata_entry(span, source.place, source.key, source.value);
            missing.metadata.push(entry);
        } else if !covers(sealed, conversation, source) && !is_fragment(source) {
            missing.variant(source, Map::new());
        }
    }
}

/// True for a field that the conventions do not define and that has no value. Its name
/// is all it says, so that is recorded, but it is no content that differs.
fn is_unknown_and_empty(source: &Source<'_>) -> bool {
    !CONTENT_KEYS.contains(&source.key)
        && !is_recorded_metadata(source.key)
        && !CONTENT_FIELDS.contains(&source.key)
        && *source.value != AnyValue::Invalid
        && is_blank(&messages::opened(&source.value.to_json()))
}

/// An entry of `differing_attributes`.
fn metadata_entry(
    span: &NormalizedSpan,
    place: &str,
    key: &str,
    value: &AnyValue,
) -> Map<String, Value> {
    let mut entry = Map::new();
    insert_str(&mut entry, "span_id", Some(&span.span_id));
    insert_str(&mut entry, "source", Some(place));
    insert_str(&mut entry, "key", Some(key));
    entry.insert("value".to_owned(), value.to_json());
    entry
}

/// True when nothing of a structured source is missing from its slot.
fn covers(sealed: &Sealed<'_>, conversation: &Conversation<'_>, source: &Source<'_>) -> bool {
    let key = source.key;
    let json = source.value.to_json();
    if is_blank(&json) && !matches!(json, Value::Object(_) | Value::Array(_)) {
        return true;
    }
    let slot = sealed.get(key);
    match (key, slot) {
        (semconv::TOOL_CALL_ARGUMENTS | semconv::TOOL_CALL_RESULT, Some(slot)) => {
            return read_tool_value(Some(source.value))
                .value
                .is_none_or(|value| value == *slot);
        }
        _ if is_blank(&json) => return true,
        (_, Some(_))
            if conversation
                .opened
                .iter()
                .any(|(k, slot)| *k == key && *slot == messages::opened(&json)) =>
        {
            return true;
        }
        _ if is_recorded_metadata(key) => return conversation.attributes.hold(key, source.value),
        _ => {}
    }
    let kept = match key {
        semconv::SYSTEM_INSTRUCTIONS => &conversation.system,
        semconv::INPUT_MESSAGES => &conversation.input,
        semconv::OUTPUT_MESSAGES => &conversation.output,
        _ => return is_blank(&messages::opened(&json)),
    };
    conversation.holds(kept, &read_slot(key, &json))
}

/// How far the events of one source have been found in the sealed messages.
#[derive(Default)]
struct Cursors {
    system: Cursor,
    input: Cursor,
    output: Cursor,
}

/// One message event and the call it belongs to.
struct EventRecord<'a> {
    span: &'a NormalizedSpan,
    sealed: &'a Sealed<'a>,
    conversation: &'a Conversation<'a>,
    event: &'a NormalizedEvent,
    is_output: bool,
    /// The position among the choices of the call.
    rank: usize,
    /// How many earlier events of the span have the same name.
    occurrence: usize,
}

impl EventRecord<'_> {
    /// Adds what the event says and the call does not have to `missing`.
    fn compare(&self, cursors: &mut Cursors, missing: &mut Missing) {
        let event = self.event;
        let mut found: Option<&Message> = None;
        let mut lost: Vec<Source<'_>> = Vec::new();
        let mut in_result = false;
        for source in event_sources(&self.conversation.attributes, event) {
            if is_unknown_and_empty(&source) {
                let entry = self.metadata_entry(source.key, source.value);
                missing.metadata.push(entry);
                continue;
            }
            let readings = self.readings(source.key, source.value);
            if readings.is_empty() {
                continue;
            }
            if self.is_tool_result(&source) {
                in_result = true;
                continue;
            }
            match readings.iter().find_map(|m| self.find(m, cursors)) {
                Some(message) => found = Some(message),
                None => lost.push(source),
            }
        }
        if let Some(reference) = self.bare_reference() {
            found = self.find(&reference, cursors);
        }
        for (key, value) in &event.shadowed {
            let source = self.source(key, value);
            let is_metadata = DESCRIBING.contains(&key.as_str()) || is_recorded_metadata(key);
            if is_metadata && !value.is_missing() && !self.call_has(key, value) {
                lost.push(source);
            }
        }
        let describing = event.attributes.iter().filter(|(key, value)| {
            !value.is_missing() && (DESCRIBING.contains(&key.as_str()) || is_event_metadata(key))
        });
        if lost.is_empty() {
            for (key, value) in describing {
                if !self.is_recorded(key, value, found, in_result) {
                    missing.metadata.push(self.metadata_entry(key, value));
                }
            }
            return;
        }
        let attributes: Map<String, Value> = describing
            .map(|(key, value)| (key.clone(), value.to_json()))
            .collect();
        // Repeating them with every variant would let a small event fill the memory.
        let repeats = lost.len().saturating_mul(attributes.len()) <= MAX_REPEATED_ATTRIBUTES;
        let mut attributes = Some(attributes);
        for source in &lost {
            let attributes = if repeats {
                attributes.clone()
            } else {
                attributes.take()
            };
            missing.variant(source, attributes.unwrap_or_default());
        }
    }

    fn call_has(&self, key: &str, value: &AnyValue) -> bool {
        self.conversation.attributes.hold(key, value)
    }

    fn source<'s>(&'s self, key: &'s str, value: &'s AnyValue) -> Source<'s> {
        Source {
            place: &self.event.name,
            key,
            value,
        }
    }

    fn metadata_entry(&self, key: &str, value: &AnyValue) -> Map<String, Value> {
        let mut entry = metadata_entry(self.span, &self.event.name, key, value);
        // Tells apart the events of one name.
        entry.insert("occurrence".to_owned(), Value::from(self.occurrence));
        entry
    }

    /// The ways to read one value of the event as a message. Each of them keeps the
    /// whole value; there is none when the value says nothing.
    fn readings(&self, key: &str, value: &AnyValue) -> Vec<Message> {
        readings(self.event, key, &value.to_json())
    }

    /// The message of a tool event that only says which call was answered.
    fn bare_reference(&self) -> Option<Message> {
        let event = self.event;
        let recorded = |key: &str| event.attributes.get(key).is_some_and(|v| !v.is_missing());
        if event.name != semconv::EVENT_TOOL_MESSAGE || recorded(semconv::BODY_CONTENT) {
            return None;
        }
        let id = legacy::answered_call(event)?.to_json();
        Some(Message::of(
            "tool",
            &[messages::tool_response(Some(&id), None)],
        ))
    }

    /// True when the value is the result of the tool call this event belongs to.
    fn is_tool_result(&self, source: &Source<'_>) -> bool {
        let sealed = self.sealed.get(semconv::TOOL_CALL_RESULT);
        self.event.name == semconv::EVENT_TOOL_MESSAGE
            && source.key == semconv::BODY_CONTENT
            && sealed.is_some_and(|s| read_tool_value(Some(source.value)).value.as_ref() == Some(s))
    }

    fn find(&self, message: &Message, cursors: &mut Cursors) -> Option<&Message> {
        let conversation = self.conversation;
        let search = |sealed, cursor: &mut Cursor| {
            messages::find(
                message,
                sealed,
                cursor,
                &conversation.finish_reasons,
                conversation.effort,
            )
        };
        if self.is_output {
            return search(&conversation.output, &mut cursors.output);
        }
        // The structured form may have the system message in the history.
        let system = (self.event.name == semconv::EVENT_SYSTEM_MESSAGE)
            .then(|| search(&conversation.system, &mut cursors.system))
            .flatten();
        system.or_else(|| search(&conversation.input, &mut cursors.input))
    }

    /// True when the call, or the sealed message of this event, has the attribute.
    fn is_recorded(
        &self,
        key: &str,
        value: &AnyValue,
        found: Option<&Message>,
        in_result: bool,
    ) -> bool {
        let text = value.as_str();
        let tool = self.event.name == semconv::EVENT_TOOL_MESSAGE;
        let is_reference = tool && legacy::answered_call(self.event) == Some(value);
        match key {
            semconv::BODY_ROLE => {
                let kept = found.and_then(Message::role);
                text.is_some() && (text == Some(default_role(self.event)) || text == kept)
            }
            semconv::BODY_INDEX => {
                self.event.name == semconv::EVENT_CHOICE
                    && value.as_i64() == i64::try_from(self.rank).ok()
            }
            semconv::BODY_FINISH_REASON => text.is_some_and(|reason| {
                let kept = found.and_then(Message::finish_reason);
                kept.is_some_and(|kept| messages::same_finish_reason(kept, reason))
                    || self.conversation.finish_reasons.contain(reason)
            }),
            semconv::BODY_ID | semconv::TOOL_CALL_ID if is_reference => {
                (found.is_some() && !in_result) || self.call_has(semconv::TOOL_CALL_ID, value)
            }
            semconv::BODY_ID => false,
            _ => self.call_has(key, value),
        }
    }
}

/// The role that the name of a message event implies.
fn default_role(event: &NormalizedEvent) -> &'static str {
    match event.name.as_str() {
        semconv::EVENT_SYSTEM_MESSAGE => "system",
        semconv::EVENT_USER_MESSAGE => "user",
        semconv::EVENT_TOOL_MESSAGE => "tool",
        _ => "assistant",
    }
}

/// See [`EventRecord::readings`].
fn readings(event: &NormalizedEvent, key: &str, json: &Value) -> Vec<Message> {
    let default = default_role(event);
    if event.name == semconv::EVENT_TOOL_MESSAGE && key == semconv::BODY_CONTENT {
        // An empty object is a response too, but no value or a blank text is not.
        if matches!(json, Value::Null) || json.as_str().is_some_and(|t| t.trim().is_empty()) {
            return Vec::new();
        }
        let id = legacy::answered_call(event).map(AnyValue::to_json);
        return vec![Message::of(
            default,
            &[messages::tool_response(id.as_ref(), Some(json))],
        )];
    }
    let opened = messages::opened(json);
    if is_blank(&opened) {
        return Vec::new();
    }
    let role = match event.attr_str(semconv::BODY_ROLE) {
        Some(role) if event.name == semconv::EVENT_USER_MESSAGE => role,
        _ => default,
    };
    if key == semconv::BODY_TOOL_CALLS {
        let calls = legacy::tool_calls_value_parts(json).items;
        return vec![Message::of(role, &calls)];
    }
    let mut out = Vec::new();
    if let Some(object) = opened.as_object().filter(|o| legacy::is_message(o)) {
        let message = Message::read(object, Some(role));
        if message.is_hollow(Some(role)) && message.finish_reason().is_none() {
            return Vec::new();
        }
        out.push(message);
    }
    out.push(Message::of(role, &legacy::value_parts(json).items));
    out.push(Message::whole(role, json));
    out
}

/// True when a span carries message or tool content in any form, readable or not.
pub(crate) fn carries_content(span: &NormalizedSpan) -> bool {
    let on_events = structured_sources(span).iter().any(|source| {
        let json = source.value.to_json();
        source.value.has_invalid()
            || match source.key {
                _ if is_blank(&messages::opened(&json)) => false,
                key @ (semconv::INPUT_MESSAGES | semconv::OUTPUT_MESSAGES) => {
                    read_slot(key, &json).iter().any(|m| !m.is_hollow(None))
                }
                _ => true,
            }
    });
    let attributes = Attributes::of(span);
    let on_messages = span
        .events
        .iter()
        .filter(|event| classify_event(&event.name) == GenAiEventClass::SupportedLegacy)
        .any(|event| {
            event_sources(&attributes, event).iter().any(|source| {
                source.value.has_invalid()
                    || !readings(event, source.key, &source.value.to_json()).is_empty()
            })
        });
    on_events
        || on_messages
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
            GenAiEventClass::SupportedLegacy | GenAiEventClass::InferenceDetails => {
                let shadowed = event.shadowed.iter().map(|(k, v)| (k, v));
                event
                    .attributes
                    .iter()
                    .chain(shadowed)
                    .filter(|(key, value)| is_ambient(key) || **value == AnyValue::Invalid)
                    .count()
            }
            _ => 0,
        }
    });
    u64::try_from(on_span.count() + on_events.sum::<usize>()).unwrap_or(u64::MAX)
}

fn is_ambient(key: &str) -> bool {
    AMBIENT_PREFIXES.iter().any(|p| key.starts_with(p))
}

/// Metadata of a message event. Other `gen_ai.*` attributes may be content there.
fn is_event_metadata(key: &str) -> bool {
    is_named_metadata(key) || (is_recorded_metadata(key) && !key.starts_with("gen_ai."))
}

/// Every value of the span and its details events that is, or may be, content. The
/// metadata of both is recorded with the call, apart from values given twice.
fn structured_sources(span: &NormalizedSpan) -> Vec<Source<'_>> {
    const SPAN: &str = "span";
    let source = |place, (key, value)| Source { place, key, value };
    let mut out: Vec<Source<'_>> = Vec::new();
    let attributes = span.attributes.iter().map(|(k, v)| (k.as_str(), v));
    out.extend(
        attributes
            .filter(|(key, _)| CONTENT_KEYS.contains(key))
            .map(|entry| source(SPAN, entry)),
    );
    let shadowed = span.shadowed.iter().map(|(k, v)| (k.as_str(), v));
    out.extend(
        shadowed
            .filter(|(key, _)| is_content_key(key) || is_recorded_metadata(key))
            .map(|entry| source(SPAN, entry)),
    );
    for event in span.events_named(semconv::EVENT_INFERENCE_DETAILS) {
        let attributes = event.attributes.iter().map(|(k, v)| (k.as_str(), v));
        let shadowed = event.shadowed.iter().map(|(k, v)| (k.as_str(), v));
        out.extend(
            attributes
                .filter(|(key, _)| !is_recorded_metadata(key))
                .chain(shadowed)
                .filter(|(key, _)| !is_ambient(key))
                .map(|entry| source(event.name.as_str(), entry)),
        );
    }
    out
}

/// Every value of a message event that is, or may be, content, in the order in which
/// the reader of the event takes them.
fn event_sources<'a>(recorded: &Attributes<'_>, event: &'a NormalizedEvent) -> Vec<Source<'a>> {
    let attributes = event.attributes.iter().map(|(k, v)| (k.as_str(), v));
    let shadowed = event.shadowed.iter().map(|(k, v)| (k.as_str(), v));
    let mut out: Vec<Source<'a>> = attributes
        .chain(shadowed)
        .filter(|(key, value)| {
            let on_call = is_recorded_metadata(key) && recorded.hold(key, value);
            !DESCRIBING.contains(key) && !is_event_metadata(key) && !is_ambient(key) && !on_call
        })
        .map(|(key, value)| Source {
            place: event.name.as_str(),
            key,
            value,
        })
        .collect();
    out.sort_by_key(|source| match source.key {
        semconv::BODY_MESSAGE => 0,
        semconv::BODY_CONTENT => 1,
        semconv::BODY_TOOL_CALLS => 2,
        _ => 3,
    });
    out
}
