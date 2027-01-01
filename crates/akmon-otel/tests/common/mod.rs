//! Helpers shared by the importer's integration tests.

use std::sync::Arc;

use akmon_journal::{
    Event, EventKind, Hash, HashAlgorithm, MemoryObjectStore, MemorySessionGraph, ObjectStore,
    SessionGraph,
};
use akmon_otel::{ImportReport, OtelImportError, import_otel_genai};
use serde_json::{Value, json};
use uuid::Uuid;

/// A successful import with every object it wrote resolved.
pub struct Imported {
    pub report: ImportReport,
    pub events: Vec<Event>,
    store: Arc<MemoryObjectStore>,
}

impl Imported {
    pub fn object(&self, hash: &Hash) -> Value {
        let bytes = self.store.get(hash).expect("store").expect("object");
        serde_json::from_slice(&bytes).expect("json object")
    }

    pub fn config(&self) -> Value {
        match &self.events[0].kind {
            EventKind::SessionStart { config_hash, .. } => self.object(config_hash),
            other => panic!("first event must be SessionStart, got {other:?}"),
        }
    }

    /// The (request, response) objects of every provider call, in order.
    pub fn provider_objects(&self) -> Vec<(Value, Value)> {
        self.events
            .iter()
            .filter_map(|e| match &e.kind {
                EventKind::ProviderCall { attempts, .. } => Some((
                    self.object(&attempts[0].request_hash),
                    self.object(attempts[0].response_hash.as_ref().expect("response")),
                )),
                _ => None,
            })
            .collect()
    }

    /// The (input, output) objects of every tool call, in order.
    pub fn tool_objects(&self) -> Vec<(Value, Value)> {
        self.events
            .iter()
            .filter_map(|e| match &e.kind {
                EventKind::ToolCall {
                    input_hash,
                    output_hash,
                    ..
                } => Some((self.object(input_hash), self.object(output_hash))),
                _ => None,
            })
            .collect()
    }

    /// The kinds of all events, in order.
    pub fn kinds(&self) -> Vec<&'static str> {
        self.events
            .iter()
            .map(|e| match &e.kind {
                EventKind::SessionStart { .. } => "start",
                EventKind::UserTurn { .. } => "user",
                EventKind::AssistantTurn { .. } => "assistant",
                EventKind::ProviderCall { .. } => "provider_call",
                EventKind::ToolCall { .. } => "tool_call",
                EventKind::SessionEnd { .. } => "end",
                _ => "other",
            })
            .collect()
    }

    pub fn notices(&self) -> String {
        self.report.notices().join("\n")
    }

    pub fn slots(&self) -> (u64, u64) {
        (
            self.report.content_slots_real,
            self.report.content_slots_total,
        )
    }
}

pub fn try_import(input: &str) -> Result<Imported, OtelImportError> {
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let mut graph = MemorySessionGraph::open_new(Arc::clone(&store), Uuid::new_v4());
    let report = import_otel_genai(input.as_bytes(), store.as_ref(), &mut graph)?;
    assert!(graph.verify().expect("verify").is_clean());
    let events = graph.history().expect("history");
    Ok(Imported {
        report,
        events: events.into_iter().map(|(_, e)| e).collect(),
        store,
    })
}

pub fn import(input: &str) -> Imported {
    try_import(input).unwrap_or_else(|e| panic!("import failed: {e}"))
}

pub const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

/// An OTLP attribute with a string value.
pub fn s(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

/// An OTLP attribute with an integer value.
pub fn n(key: &str, value: i64) -> Value {
    json!({"key": key, "value": {"intValue": value.to_string()}})
}

/// A JSON value as an OTLP `AnyValue`.
pub fn any(value: &Value) -> Value {
    match value {
        Value::String(text) => json!({"stringValue": text}),
        Value::Bool(b) => json!({"boolValue": b}),
        Value::Number(i) => json!({"intValue": i.to_string()}),
        Value::Array(items) => {
            json!({"arrayValue": {"values": items.iter().map(any).collect::<Vec<_>>()}})
        }
        Value::Object(map) => json!({"kvlistValue": {"values": map
            .iter()
            .map(|(k, v)| json!({"key": k, "value": any(v)}))
            .collect::<Vec<_>>()}}),
        Value::Null => json!({}),
    }
}

/// An OTLP attribute with a structured value.
pub fn a(key: &str, value: &Value) -> Value {
    json!({"key": key, "value": any(value)})
}

/// A span with second-based times. An empty `op` sets no operation name.
pub fn span(id: &str, op: &str, seconds: (u64, u64), extra: Vec<Value>) -> Value {
    let mut attributes = extra;
    if !op.is_empty() {
        attributes.push(s("gen_ai.operation.name", op));
    }
    let nanos = |t: u64| format!("{}", (1_748_000_000 + t) * 1_000_000_000);
    json!({
        "traceId": TRACE, "spanId": id, "parentSpanId": "",
        "startTimeUnixNano": nanos(seconds.0), "endTimeUnixNano": nanos(seconds.1),
        "attributes": attributes
    })
}

pub fn child(parent: &str, mut span: Value) -> Value {
    span["parentSpanId"] = json!(parent);
    span
}

pub fn event(name: &str, attributes: Vec<Value>) -> Value {
    json!({"name": name, "attributes": attributes})
}

pub fn with_events(mut span: Value, events: Vec<Value>) -> Value {
    span["events"] = Value::Array(events);
    span
}

pub fn trace(spans: &[Value]) -> Value {
    json!({"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]})
}

pub fn logs(records: &[Value]) -> Value {
    json!({"resourceLogs": [{"scopeLogs": [{"logRecords": records}]}]})
}

pub fn message(role: &str, text: &str) -> Value {
    json!({"role": role, "parts": [{"type": "text", "content": text}]})
}

/// Input and output message attributes as JSON strings.
pub fn qa(question: &str, answer: &str) -> Vec<Value> {
    vec![
        s(
            "gen_ai.input.messages",
            &json!([message("user", question)]).to_string(),
        ),
        s(
            "gen_ai.output.messages",
            &json!([message("assistant", answer)]).to_string(),
        ),
    ]
}
