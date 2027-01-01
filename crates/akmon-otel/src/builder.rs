//! Turns ordered GenAI calls into planned AGEF events, counting content slots and
//! recording the metadata of every call.

use crate::calls::{
    Budget, add_differing, attr_str, call_metadata, content_ref, failure, insert_str,
    request_envelope, response_envelope, tool_definitions, tool_value,
};
use crate::content::{self, ContentSources, Slot, SpanContent, assistant_contents};
use crate::coverage::{Sealed, missing_content, unrecorded_items};
use crate::messages::Effort;
use crate::objects::{metadata_envelope_bytes, real_content_bytes, tool_error_bytes};
use crate::otlp::NormalizedSpan;
use crate::semconv::{self, CaptureLevel, Operation};
use crate::spans::SpanTimes;
use crate::structural::{Entries, insert_time};
use crate::tools::{Call, Emitting};
use akmon_journal::AttemptStatus;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;

/// Most calls whose metadata is recorded in the config object.
const MAX_CALLS: usize = 100_000;
/// Most content values recorded outside of the objects of their call.
const MAX_VARIANTS: usize = 10_000;
/// Most distinct sets of tool definitions recorded.
const MAX_TOOL_DEFINITIONS: usize = 1_000;

/// One event of the plan, with its object bytes pre-computed.
#[derive(Debug)]
pub(crate) enum PlannedEvent {
    SessionStart {
        cwd: Vec<u8>,
        config: Vec<u8>,
    },
    UserTurn {
        prompt: Vec<u8>,
    },
    ProviderCall {
        provider_id: String,
        started_at: OffsetDateTime,
        ended_at: OffsetDateTime,
        status: AttemptStatus,
        error_message: Option<String>,
        request: Vec<u8>,
        response: Vec<u8>,
    },
    AssistantTurn {
        message: Vec<u8>,
        tool_calls: Option<Vec<u8>>,
    },
    ToolCall {
        tool_id: String,
        input: Vec<u8>,
        output: Vec<u8>,
    },
    SessionEnd,
}

/// Counters describing what the plan contains.
#[derive(Debug, Clone, Default)]
pub(crate) struct PlanStats {
    pub(crate) provider_calls: u64,
    pub(crate) tool_calls: u64,
    pub(crate) failed_calls: u64,
    pub(crate) turns_emitted: u64,
    pub(crate) turns_suppressed_no_content: u64,
    pub(crate) user_messages_omitted: u64,
    pub(crate) non_text_parts_omitted: u64,
    pub(crate) content_slots_real: u64,
    pub(crate) content_slots_total: u64,
    pub(crate) content_slots_unparseable: u64,
    pub(crate) content_slots_referenced: u64,
    pub(crate) tool_spans_merged: u64,
    pub(crate) unrecorded_items: u64,
}

/// Accumulates planned events across calls.
#[derive(Default)]
pub(crate) struct Builder {
    /// The events between `SessionStart` and `SessionEnd`.
    pub(crate) events: Vec<PlannedEvent>,
    pub(crate) stats: PlanStats,
    pub(crate) sources: ContentSources,
    /// The `calls` entries of the config object.
    pub(crate) calls: Entries,
    /// Content that is not in the objects of its call (`content_variants`).
    pub(crate) variants: Entries,
    /// Distinct tool definitions, referenced by index from `calls`.
    pub(crate) tool_definitions: Vec<Value>,
    /// True when content is known to be missing although every slot is filled.
    pub(crate) incomplete: bool,
    /// Earliest start and latest end of the emitted calls.
    pub(crate) window: Option<SpanTimes>,
    /// Size budget shared by all metadata of the config object.
    pub(crate) budget: Budget,
    /// Comparisons left for finding content that is missing from the objects.
    effort: Effort,
    definition_index: HashMap<String, usize>,
    /// The previous provider span's input history (for trailing-user detection).
    prev_input: Vec<Value>,
    /// Canonical bytes of every user message already emitted as a `UserTurn`.
    emitted_users: HashSet<Vec<u8>>,
    last_user: Option<Vec<u8>>,
}

impl Builder {
    /// Plans one call.
    pub(crate) fn call(&mut self, call: &Call<'_>) {
        let Some(outermost) = call.spans.first() else {
            return;
        };
        if outermost.op == Operation::ExecuteTool {
            self.tool_call(call, outermost);
        } else {
            self.provider_call(outermost);
        }
    }

    /// Plans a provider call (plus its user and assistant turns).
    ///
    /// Embeddings spans emit a provider call but add NO content slots: the semantic
    /// conventions define no input/output message content for embeddings, so such
    /// slots could never be filled and would pin every RAG trace at `partial`. For
    /// the same reason `fetch_response`, which sends no messages, has only a
    /// response slot.
    fn provider_call(&mut self, call: &Emitting<'_>) {
        let span = call.span;
        let is_embeddings = call.op == Operation::Embeddings;
        let failed = failure(span);
        let content = content::span_content(span, failed.is_some());
        self.sources.merge(content.sources);
        self.user_turns(&content);

        if !is_embeddings {
            // System instructions alone do not make the request slot real: the
            // user/input side of the conversation must have been captured.
            if call.op != Operation::FetchResponse {
                self.count_message_slot(&content.input_messages, span, semconv::INPUT_MESSAGES);
            }
            self.count_message_slot(&content.output_messages, span, semconv::OUTPUT_MESSAGES);
            if content.system_instructions.is_unparseable() {
                self.stats.content_slots_unparseable += 1;
                self.incomplete = true;
            }
            self.incomplete |= content.sources.legacy_events && legacy_events_dropped(span);
            self.incomplete |= [
                &content.system_instructions,
                &content.input_messages,
                &content.output_messages,
            ]
            .iter()
            .any(|slot| slot.content_missing);
        }
        let request = content
            .request()
            .map_or_else(|| request_envelope(span), |v| real_content_bytes(&v));
        let response = content
            .output_messages
            .value
            .as_ref()
            .map_or_else(|| response_envelope(span), real_content_bytes);
        let mut metadata = call_metadata(&[span], &mut self.budget);
        let definitions = tool_definitions(span);
        let mut sealed = Sealed::default();
        sealed.failed = failed.is_some();
        for (key, value) in [
            (
                semconv::SYSTEM_INSTRUCTIONS,
                &content.system_instructions.value,
            ),
            (semconv::INPUT_MESSAGES, &content.input_messages.value),
            (semconv::OUTPUT_MESSAGES, &content.output_messages.value),
            (semconv::TOOL_DEFINITIONS, &definitions),
        ] {
            sealed.slot(key, value.as_ref());
        }
        let differing = self.keep_missing_content(&[span], &sealed);
        add_differing(&mut metadata, differing, &mut self.budget);
        if let Some(index) = definitions.and_then(|d| self.definition_index(d)) {
            metadata.insert("tool_definitions_index".to_owned(), Value::from(index));
        }
        self.record_call("provider_call", span, call.times, metadata);

        let (status, error_message) = match failed {
            None => (AttemptStatus::Success, None),
            Some(f) => {
                self.stats.failed_calls += 1;
                (AttemptStatus::Other(f.label), f.message)
            }
        };
        let provider_id = attr_str(span, semconv::PROVIDER_NAME)
            .or_else(|| attr_str(span, semconv::SYSTEM_DEPRECATED))
            .unwrap_or("unknown")
            .to_owned();
        self.events.push(PlannedEvent::ProviderCall {
            provider_id,
            started_at: call.times.start,
            ended_at: call.times.end,
            status,
            error_message,
            request,
            response,
        });
        self.stats.provider_calls += 1;
        if !is_embeddings {
            self.assistant_turns(&content);
        }
    }

    /// Plans one `AssistantTurn` per response choice with real content.
    fn assistant_turns(&mut self, content: &SpanContent) {
        let (turns, empty): (Vec<_>, Vec<_>) =
            assistant_contents(content.output_messages.value.as_ref())
                .into_iter()
                .partition(content::AssistantContent::has_real_content);
        // A choice with no text and no tool calls (only reasoning/uri/blob/file
        // parts, or nothing) is not emitted as an AssistantTurn; its parts stay in
        // the provider call's response object.
        for turn in &empty {
            self.stats.non_text_parts_omitted += turn.parts_not_in_turn;
        }
        if turns.is_empty() {
            self.stats.turns_suppressed_no_content += 1;
        }
        for turn in turns {
            self.stats.non_text_parts_omitted += turn.parts_not_in_turn;
            self.events.push(PlannedEvent::AssistantTurn {
                message: real_content_bytes(&turn.message),
                tool_calls: turn.tool_calls.as_ref().map(real_content_bytes),
            });
            self.stats.turns_emitted += 1;
        }
    }

    /// Plans `UserTurn`s for user messages that are new in this span (OTEL-12).
    ///
    /// When the previous provider span's input history is a prefix of this one
    /// (the usual multi-turn shape), every user message in the new suffix is
    /// emitted. Otherwise only the trailing user message is emitted (unless it
    /// repeats the last one emitted), and earlier user messages never emitted
    /// before are counted in `user_messages_omitted`. User messages without any
    /// content are not turns.
    fn user_turns(&mut self, content: &SpanContent) {
        let input = content.input_slice();
        if input.is_empty() {
            return;
        }
        let is_turn = |m: &&Value| content::is_user(m) && content::message_has_content(m);
        let new_users: Vec<&Value> = if input.starts_with(&self.prev_input) {
            input[self.prev_input.len()..]
                .iter()
                .filter(is_turn)
                .collect()
        } else {
            let users: Vec<&Value> = input.iter().filter(is_turn).collect();
            let Some((last, earlier)) = users.split_last() else {
                self.prev_input = input.to_vec();
                return;
            };
            let omitted = earlier
                .iter()
                .filter(|m| !self.emitted_users.contains(&real_content_bytes(m)))
                .count();
            self.stats.user_messages_omitted += u64::try_from(omitted).unwrap_or(u64::MAX);
            let last_bytes = real_content_bytes(last);
            if self.last_user.as_ref() == Some(&last_bytes) {
                Vec::new()
            } else {
                vec![*last]
            }
        };
        for user in new_users {
            let prompt = real_content_bytes(user);
            self.emitted_users.insert(prompt.clone());
            self.last_user = Some(prompt.clone());
            self.events.push(PlannedEvent::UserTurn { prompt });
            self.stats.turns_emitted += 1;
        }
        self.prev_input = input.to_vec();
    }

    /// Plans a tool call from the spans that describe it, outermost first.
    fn tool_call(&mut self, call: &Call<'_>, outermost: &Emitting<'_>) {
        let spans: Vec<&NormalizedSpan> = call.spans.iter().map(|e| e.span).collect();
        let first = |key: &str| spans.iter().find_map(|s| s.attr_str(key));
        let tool_name = first(semconv::TOOL_NAME).unwrap_or("unknown");
        let (args, args_source) = tool_value(&spans, semconv::TOOL_CALL_ARGUMENTS);
        let (result, result_source) = tool_value(&spans, semconv::TOOL_CALL_RESULT);
        let failed = spans.iter().find_map(|s| failure(s));
        let mut sealed = Sealed::default();
        for (slot, source, key) in [
            (&args, args_source, semconv::TOOL_CALL_ARGUMENTS),
            (&result, result_source, semconv::TOOL_CALL_RESULT),
        ] {
            sealed.slot(key, slot.value.as_ref());
            let referenced = spans.iter().any(|s| content_ref(s, key).is_some());
            self.count_slot(slot, referenced);
            if slot.value.is_some() {
                self.sources.merge(source);
            }
        }
        let differing = self.keep_missing_content(&spans, &sealed);

        let input = args.value.as_ref().map_or_else(
            || {
                let mut attrs = Map::new();
                insert_str(&mut attrs, "tool_name", Some(tool_name));
                insert_str(&mut attrs, "tool_call_id", first(semconv::TOOL_CALL_ID));
                metadata_envelope_bytes("tool_input", attrs)
            },
            real_content_bytes,
        );
        let output = if let Some(f) = failed {
            self.stats.failed_calls += 1;
            let mut error = Map::new();
            insert_str(&mut error, "tool_name", Some(tool_name));
            insert_str(&mut error, "error_type", Some(&f.label));
            error.insert(
                "message".to_owned(),
                f.message.map_or(Value::Null, Value::String),
            );
            error.insert(
                "status_error".to_owned(),
                Value::Bool(spans.iter().any(|s| s.status.is_error)),
            );
            let level = match (result.is_captured(), &result.value) {
                (true, _) => CaptureLevel::Full,
                (false, Some(_)) => CaptureLevel::Partial,
                (false, None) => CaptureLevel::Structural,
            };
            tool_error_bytes(error, result.value, level)
        } else {
            result.value.as_ref().map_or_else(
                || {
                    let mut attrs = Map::new();
                    insert_str(&mut attrs, "tool_name", Some(tool_name));
                    metadata_envelope_bytes("tool_output", attrs)
                },
                real_content_bytes,
            )
        };

        let mut metadata = call_metadata(&spans, &mut self.budget);
        add_differing(&mut metadata, differing, &mut self.budget);
        if let Some(merged) = spans.get(1..).filter(|rest| !rest.is_empty()) {
            let count = u64::try_from(merged.len()).unwrap_or(u64::MAX);
            self.stats.tool_spans_merged += count;
            metadata.insert("merged_spans".to_owned(), Value::from(count));
            let ids = merged.iter().map(|s| Value::String(s.span_id.clone()));
            metadata.insert("merged_span_ids".to_owned(), ids.collect());
        }
        insert_str(
            &mut metadata,
            "enclosing_tool_span_id",
            call.enclosing_tool.as_deref(),
        );
        let times = call.spans.iter().fold(outermost.times, widen);
        self.record_call("tool_call", outermost.span, times, metadata);
        self.events.push(PlannedEvent::ToolCall {
            tool_id: tool_name.to_owned(),
            input,
            output,
        });
        self.stats.tool_calls += 1;
    }

    /// Records the content of the spans that is missing from the objects of the call
    /// whose event is pushed next. Content that cannot be recorded lowers the level.
    /// Returns the missing metadata, which belongs to the `calls` entry.
    fn keep_missing_content(
        &mut self,
        spans: &[&NormalizedSpan],
        sealed: &Sealed<'_>,
    ) -> Vec<Map<String, Value>> {
        let mut metadata = Vec::new();
        let sequence = self.events.len() + 1;
        for span in spans {
            self.stats.unrecorded_items += unrecorded_items(span);
            let missing = missing_content(span, sealed, &self.effort);
            metadata.extend(missing.metadata);
            for variant in missing.variants {
                let omitted = (self.variants.omitted, self.budget.omitted);
                let budget = &mut self.budget;
                self.variants.push(MAX_VARIANTS, || {
                    let mut entry = Map::new();
                    entry.insert("sequence".to_owned(), Value::from(sequence));
                    insert_str(&mut entry, "span_id", Some(&span.span_id));
                    insert_str(&mut entry, "source", Some(&variant.source));
                    insert_str(&mut entry, "key", Some(&variant.key));
                    entry.insert("value".to_owned(), budget.admit_content(variant.value));
                    if !variant.event_attributes.is_empty() {
                        let attributes = budget.admit_all(variant.event_attributes);
                        entry.insert("event_attributes".to_owned(), Value::Object(attributes));
                    }
                    entry
                });
                self.incomplete |= omitted != (self.variants.omitted, self.budget.omitted);
            }
        }
        metadata
    }

    /// Records the metadata of the call whose event is pushed next.
    fn record_call(
        &mut self,
        kind: &str,
        span: &NormalizedSpan,
        times: SpanTimes,
        metadata: Map<String, Value>,
    ) {
        self.window = Some(match self.window {
            None => times,
            Some(window) => SpanTimes {
                start: window.start.min(times.start),
                end: window.end.max(times.end),
            },
        });
        // `SessionStart` is event 0.
        let sequence = self.events.len() + 1;
        self.calls.push(MAX_CALLS, || {
            let mut entry = metadata;
            entry.insert("sequence".to_owned(), Value::from(sequence));
            insert_str(&mut entry, "kind", Some(kind));
            insert_str(&mut entry, "span_id", Some(&span.span_id));
            insert_time(&mut entry, "started_at", times.start);
            insert_time(&mut entry, "ended_at", times.end);
            entry
        });
    }

    /// Index of a set of tool definitions in [`Builder::tool_definitions`]. The same
    /// definitions are usually sent with every call, so they are recorded once.
    fn definition_index(&mut self, definitions: Value) -> Option<usize> {
        let key = definitions.to_string();
        if let Some(&index) = self.definition_index.get(&key) {
            return Some(index);
        }
        let index = self.tool_definitions.len();
        if index >= MAX_TOOL_DEFINITIONS {
            self.budget.omitted += 1;
            return None;
        }
        self.tool_definitions.push(self.budget.admit(definitions));
        self.definition_index.insert(key, index);
        Some(index)
    }

    fn count_message_slot(&mut self, slot: &Slot, span: &NormalizedSpan, key: &str) {
        let referenced = content_ref(span, key).is_some();
        self.count_slot(slot, referenced);
    }

    /// Counts one content slot. `referenced` matters only when it is not captured.
    fn count_slot(&mut self, slot: &Slot, referenced: bool) {
        self.stats.content_slots_total += 1;
        if slot.is_captured() {
            self.stats.content_slots_real += 1;
        } else if referenced {
            self.stats.content_slots_referenced += 1;
        }
        if slot.is_unparseable() {
            self.stats.content_slots_unparseable += 1;
        }
    }
}

/// True when the producer dropped events of the span, or attributes of one of its
/// legacy message events: with that form, either is a lost message body.
fn legacy_events_dropped(span: &NormalizedSpan) -> bool {
    span.dropped_events > 0
        || span.events.iter().any(|e| {
            e.dropped_attributes > 0 && semconv::SUPPORTED_LEGACY_EVENTS.contains(&e.name.as_str())
        })
}

/// Extends a time range over the spans of one call.
fn widen(range: SpanTimes, call: &Emitting<'_>) -> SpanTimes {
    SpanTimes {
        start: range.start.min(call.times.start),
        end: range.end.max(call.times.end),
    }
}
