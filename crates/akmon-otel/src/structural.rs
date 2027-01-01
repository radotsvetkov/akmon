//! Evidence without an AGEF event kind: structural events, retrieval / memory /
//! plan spans, and the account of every span the importer skipped.

use crate::calls::{Budget, failure};
use crate::coverage::{carries_content, is_content_carrier};
use crate::otlp::{NormalizedEvent, NormalizedSpan};
use crate::semconv::{self, GenAiEventClass, classify_event};
use crate::spans::{SpanRole, span_times};
use crate::value::AnyValue;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Most structural events, and most structural spans, recorded one by one.
const MAX_ENTRIES: usize = 10_000;
/// Most distinct skipped operations recorded by name.
const MAX_OPERATIONS: usize = 64;
/// Collects the skipped operations beyond [`MAX_OPERATIONS`].
const OTHER_OPERATIONS: &str = "(other)";

/// Spans of one operation that produced neither an event nor a structural entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedOperation {
    /// The `gen_ai.operation.name`; `mcp:<method>` for an MCP span without one;
    /// `(none)` for another GenAI span without one.
    pub operation: String,
    /// Number of spans.
    pub spans: u64,
    /// How many of them carried message or tool content, which was not imported.
    pub with_content: u64,
}

/// A bounded list of entries and how many did not fit.
#[derive(Debug, Default)]
pub(crate) struct Entries {
    pub(crate) items: Vec<Value>,
    pub(crate) omitted: u64,
}

impl Entries {
    /// Adds the entry unless the list already holds `max`.
    pub(crate) fn push(&mut self, max: usize, entry: impl FnOnce() -> Map<String, Value>) {
        if self.items.len() < max {
            self.items.push(Value::Object(entry()));
        } else {
            self.omitted += 1;
        }
    }
}

/// Everything skipped, by operation, and whether content of an operation the
/// importer does not know was among it.
#[derive(Debug, Default)]
pub(crate) struct Skipped {
    pub(crate) operations: Vec<SkippedOperation>,
    pub(crate) unrecognised_content: bool,
}

/// Counts the GenAI spans that are neither events nor structural entries.
pub(crate) fn skipped_operations(spans: &[(&NormalizedSpan, SpanRole)]) -> Skipped {
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut unrecognised_content = false;
    for (span, role) in spans {
        if role.emitting().is_some() || role.is_structural_entry() || *role == SpanRole::NotGenAi {
            continue;
        }
        let has_content = carries_content(span);
        let label = match role {
            SpanRole::Unrecognised(label) => {
                unrecognised_content |= has_content;
                label.as_str()
            }
            _ => span.attr_str(semconv::OPERATION_NAME).unwrap_or("(none)"),
        };
        let label = if counts.contains_key(label) || counts.len() < MAX_OPERATIONS {
            label
        } else {
            OTHER_OPERATIONS
        };
        let count = counts.entry(label.to_owned()).or_default();
        count.0 += 1;
        count.1 += u64::from(has_content);
    }
    Skipped {
        operations: counts
            .into_iter()
            .map(|(operation, (spans, with_content))| SkippedOperation {
                operation,
                spans,
                with_content,
            })
            .collect(),
        unrecognised_content,
    }
}

/// Non-legacy `gen_ai.*` events (e.g. `gen_ai.evaluation.result`), and other events
/// that carry GenAI content, recorded as structural metadata in span source order.
pub(crate) fn structural_events(spans: &[NormalizedSpan], budget: &mut Budget) -> Entries {
    let mut out = Entries::default();
    for span in spans {
        for event in &span.events {
            if classify_event(&event.name) == GenAiEventClass::StructuralMetadata
                || is_content_carrier(event)
            {
                out.push(MAX_ENTRIES, || {
                    let mut obj = event_entry(event, budget);
                    obj.insert("span_id".to_owned(), Value::String(span.span_id.clone()));
                    obj
                });
            }
        }
    }
    out
}

/// An event with all its attributes.
fn event_entry(event: &NormalizedEvent, budget: &mut Budget) -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert("name".to_owned(), Value::String(event.name.clone()));
    obj.insert(
        "attributes".to_owned(),
        Value::Object(budget.admit_all(event.attributes_json())),
    );
    insert_repeated(&mut obj, &event.shadowed, budget);
    obj
}

/// Inserts the further values of attributes that were given more than once.
pub(crate) fn insert_repeated(
    obj: &mut Map<String, Value>,
    shadowed: &[(String, AnyValue)],
    budget: &mut Budget,
) {
    if !shadowed.is_empty() {
        let values = shadowed
            .iter()
            .map(|(key, value)| json!({"key": key, "value": budget.admit(value.to_json())}));
        obj.insert("repeated_attributes".to_owned(), values.collect());
    }
}

/// Retrieval, memory and plan spans with all their attributes, by start time.
pub(crate) fn structural_spans(
    spans: &[(&NormalizedSpan, SpanRole)],
    budget: &mut Budget,
) -> Entries {
    let mut selected: Vec<&NormalizedSpan> = spans
        .iter()
        .filter(|(_, role)| role.is_structural_entry())
        .map(|(span, _)| *span)
        .collect();
    selected.sort_by_cached_key(|s| {
        (
            span_times(s).ok().map(|t| t.start.unix_timestamp_nanos()),
            s.span_id.clone(),
        )
    });
    let mut out = Entries::default();
    for span in selected {
        out.push(MAX_ENTRIES, || {
            let mut obj = Map::new();
            let text = |s: &str| Value::String(s.to_owned());
            obj.insert("span_id".to_owned(), text(&span.span_id));
            if !span.parent_span_id.is_empty() {
                obj.insert("parent_span_id".to_owned(), text(&span.parent_span_id));
            }
            if let Some(operation) = span.attr_str(semconv::OPERATION_NAME) {
                obj.insert("operation".to_owned(), text(operation));
            }
            // These spans emit no event, so a bad timestamp is omitted, not fatal.
            if let Ok(times) = span_times(span) {
                insert_time(&mut obj, "started_at", times.start);
                insert_time(&mut obj, "ended_at", times.end);
            }
            if let Some(failure) = failure(span) {
                obj.insert("error_type".to_owned(), Value::String(failure.label));
                if let Some(message) = failure.message {
                    obj.insert("error_message".to_owned(), Value::String(message));
                }
            }
            let attributes: Map<String, Value> = span
                .attributes
                .iter()
                .filter(|(key, _)| *key != semconv::OPERATION_NAME)
                .map(|(key, value)| (key.clone(), value.to_json()))
                .collect();
            obj.insert(
                "attributes".to_owned(),
                Value::Object(budget.admit_all(attributes)),
            );
            insert_repeated(&mut obj, &span.shadowed, budget);
            // The other GenAI events of any span are structural events already.
            let events: Vec<Value> = span
                .events
                .iter()
                .filter(|event| {
                    matches!(
                        classify_event(&event.name),
                        GenAiEventClass::SupportedLegacy
                            | GenAiEventClass::InferenceDetails
                            | GenAiEventClass::Exception
                    )
                })
                .map(|event| Value::Object(event_entry(event, budget)))
                .collect();
            if !events.is_empty() {
                obj.insert("events".to_owned(), Value::Array(events));
            }
            obj
        });
    }
    out
}

/// Inserts an RFC 3339 timestamp.
pub(crate) fn insert_time(obj: &mut Map<String, Value>, key: &str, time: OffsetDateTime) {
    if let Ok(text) = time.format(&Rfc3339) {
        obj.insert(key.to_owned(), Value::String(text));
    }
}
