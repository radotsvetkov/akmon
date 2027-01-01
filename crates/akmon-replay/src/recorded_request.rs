//! Facts a replay needs that are only recorded inside provider request bodies.

use std::collections::{BTreeSet, HashMap};

use akmon_journal::{Event, EventKind, Hash, ObjectStore};
use serde_json::Value;

/// Model id and tool argument schemas the source session sent to its provider.
///
/// Both are best effort: a body that is missing, redacted or of an unknown shape adds nothing.
#[derive(Debug, Default)]
pub(crate) struct RecordedRequestFacts {
    /// Model id, which token cost (and so a spending cap) depends on.
    pub(crate) model: Option<String>,
    /// JSON Schema by tool name. Calls with invalid arguments are rejected before policy, so
    /// without the schema a replay would try to gate them.
    pub(crate) schemas: HashMap<String, Value>,
}

/// Collects facts from the request bodies in `history`, reading no more of them than needed to
/// cover `tools`.
pub(crate) fn recorded_request_facts<S: ObjectStore>(
    history: &[(Hash, Event)],
    store: &S,
    tools: &BTreeSet<String>,
) -> RecordedRequestFacts {
    let mut facts = RecordedRequestFacts::default();
    for (_, event) in history {
        let EventKind::ProviderCall { attempts, .. } = &event.kind else {
            continue;
        };
        let Some(body) = attempts
            .first()
            .and_then(|a| store.get(&a.request_hash).ok().flatten())
            .and_then(|b| ciborium::de::from_reader::<Value, _>(b.as_ref()).ok())
        else {
            continue;
        };
        if facts.model.is_none() {
            facts.model = body
                .get("model")
                .and_then(Value::as_str)
                .filter(|m| !m.is_empty())
                .map(str::to_owned);
        }
        for (name, schema) in tool_schemas(&body) {
            facts.schemas.entry(name).or_insert(schema);
        }
        if tools.iter().all(|t| facts.schemas.contains_key(t)) {
            break;
        }
    }
    facts
}

/// Tool definitions in any of the recorded shapes: OpenAI and Ollama (`tools[].function`),
/// Anthropic and Bedrock (`tools[].input_schema`), and Akmon's own (`config.tools[]`).
fn tool_schemas(body: &Value) -> impl Iterator<Item = (String, Value)> + '_ {
    body.get("tools")
        .or_else(|| body.pointer("/config/tools"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tool| {
            let tool = tool.get("function").unwrap_or(tool);
            let name = tool.get("name")?.as_str()?.to_owned();
            let schema = tool
                .get("parameters")
                .or_else(|| tool.get("input_schema"))?;
            schema.is_object().then(|| (name, schema.clone()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schemas_are_found_in_every_recorded_request_shape() {
        let schema = json!({"type": "object"});
        for body in [
            json!({"tools": [{"type": "function", "function": {"name": "t", "parameters": schema}}]}),
            json!({"tools": [{"name": "t", "input_schema": schema}]}),
            json!({"config": {"tools": [{"name": "t", "parameters": schema}]}}),
        ] {
            let found: Vec<_> = tool_schemas(&body).collect();
            assert_eq!(found, [("t".to_owned(), schema.clone())], "{body}");
        }
        assert_eq!(tool_schemas(&json!({"tools": "redacted"})).count(), 0);
    }
}
