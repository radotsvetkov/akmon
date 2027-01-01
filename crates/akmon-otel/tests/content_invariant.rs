//! The importer's basic promise, checked over generated traces: every text in the
//! input is in some stored object, or the report says that content is missing.
//!
//! Every case puts one value shape at one place of a trace. The texts inside carry a
//! marker (`MARK0`, `MARK1`, ...), so losing one is visible whatever form it took.

#[allow(dead_code)]
mod common;

use akmon_journal::EventKind;
use akmon_otel::CaptureLevel;
use common::*;
use serde_json::{Value, json};

const DETAILS: &str = "gen_ai.client.inference.operation.details";
const CONTENT_KEYS: [&str; 6] = [
    "gen_ai.system_instructions",
    "gen_ai.input.messages",
    "gen_ai.output.messages",
    "gen_ai.tool.call.arguments",
    "gen_ai.tool.call.result",
    "gen_ai.tool.definitions",
];
const LEGACY: [&str; 5] = [
    "gen_ai.system.message",
    "gen_ai.user.message",
    "gen_ai.assistant.message",
    "gen_ai.tool.message",
    "gen_ai.choice",
];

/// Value shapes as OTLP `AnyValue`s, each holding at least `MARK0`.
fn shapes() -> Vec<(String, Value)> {
    let values = [
        ("text", json!("MARK0 [INST] {x}")),
        ("object", json!({"temp": "MARK0"})),
        (
            "nested",
            json!({"a": [{"b": "MARK0"}, {"c": {"d": "MARK1"}}]}),
        ),
        ("content", json!({"content": "MARK0"})),
        (
            "content and more",
            json!({"content": "MARK0", "extra": "MARK1"}),
        ),
        ("only unknown role", json!({"role": "MARK0"})),
        ("id and more", json!({"id": "MARK0", "value": "MARK1"})),
        ("message", message("user", "MARK0")),
        (
            "messages",
            json!([message("user", "MARK0"), message("assistant", "MARK1")]),
        ),
        (
            "provider messages",
            json!([{"role": "user", "content": "MARK0", "refusal": "MARK1"}]),
        ),
        (
            "parts and content",
            json!({"role": "assistant", "parts": [{"type": "text", "content": "MARK0"}], "content": "MARK1"}),
        ),
        (
            "refusal",
            json!({"role": "assistant", "content": null, "refusal": "MARK0"}),
        ),
        (
            "nested message",
            json!({"message": {"role": "assistant", "content": [{"type": "text", "text": "MARK0"}]}, "index": 0}),
        ),
        (
            "nested parts",
            json!({"message": {"parts": [{"type": "MARK0", "data": "MARK1"}]}}),
        ),
        (
            "typed parts",
            json!([{"type": "text", "text": "MARK0"}, {"type": "image", "url": "MARK1"}]),
        ),
        (
            "mixed parts",
            json!(["MARK0", {"type": "text", "text": "MARK1"}, 7]),
        ),
        ("texts", json!(["MARK0", "", "MARK1"])),
        (
            "tool calls",
            json!([{"id": "MARK0", "type": "function", "function": {"name": "MARK1", "arguments": "{\"q\":\"MARK2\"}"}}]),
        ),
        (
            "odd tool calls",
            json!([{"id": 7, "name": "MARK0", "input": {"q": "MARK1"}}, {"id": "MARK2", "function": {"name": "n", "arguments": {}, "note": "MARK3"}}]),
        ),
        (
            "both call forms",
            json!([{"function": {"name": "MARK0"}, "name": "MARK1", "arguments": "MARK2"}]),
        ),
        ("scalar calls", json!(["MARK0"])),
        ("only keys", json!({"MARK0": {}, "MARK1": null})),
        (
            "keys of an argument",
            json!([{"id": "1", "type": "function", "function": {"name": "t", "arguments": {"MARK0": null, "MARK1": []}}}]),
        ),
        (
            "empty field of a call",
            json!([{"id": "1", "name": "t", "MARK0": null}]),
        ),
        (
            "content and an empty field",
            json!({"content": "MARK0", "MARK1": null}),
        ),
        ("id only", json!({"id": "MARK0"})),
        ("role of a message", json!([message("MARK0", "MARK1")])),
    ];
    let mut out: Vec<(String, Value)> = Vec::new();
    for (name, value) in values {
        if !value.is_string() {
            let text = value.to_string();
            let cut = text[..text.find("MARK0").expect("marker") + 5].to_owned();
            out.push((format!("{name} as cut JSON"), json!({"stringValue": cut})));
            out.push((format!("{name} as JSON"), json!({"stringValue": text})));
        }
        out.push((name.to_owned(), any(&value)));
    }
    let twice = json!({"kvlistValue": {"values": [s("content", "MARK0"), s("content", "MARK1")]}});
    out.push((
        "repeated key".to_owned(),
        json!({"arrayValue": {"values": [twice.clone()]}}),
    ));
    out.push(("repeated top key".to_owned(), twice));
    out.push((
        "repeated JSON key".to_owned(),
        json!({"stringValue": r#"{"content":"MARK0","content":"MARK1"}"#}),
    ));
    out.push(("bytes".to_owned(), json!({"bytesValue": "MARK0"})));
    out.push((
        "unreadable neighbour".to_owned(),
        json!({"arrayValue": {"values": [{"stringValue": "MARK0"}, {"intValue": "x"}]}}),
    ));
    out
}

fn attr(key: &str, value: &Value) -> Value {
    json!({"key": key, "value": value})
}

fn details(attributes: Vec<Value>) -> Value {
    event(DETAILS, attributes)
}

fn record(name: &str, attributes: Vec<Value>) -> Value {
    json!({"traceId": TRACE, "spanId": "c1", "eventName": name, "attributes": attributes})
}

/// One trace per place of a span with operation `op` that can hold `value`.
fn places(op: &str, value: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut add = |place: String, span: Value, records: &[Value]| {
        let mut document = trace(&[span]);
        if !records.is_empty() {
            document["resourceLogs"] = logs(records)["resourceLogs"].clone();
        }
        out.push((place, document.to_string()));
    };
    let empty = |op: &str| span("c1", op, (0, 1), vec![]);
    // `complete` calls have all their slots filled already, so they may be `full`.
    let complete = |op: &str| {
        let attributes = match op {
            "execute_tool" => vec![
                s("gen_ai.tool.call.arguments", "x"),
                s("gen_ai.tool.call.result", "y"),
            ],
            _ => qa("q", "a"),
        };
        span("c1", op, (0, 1), attributes)
    };
    for key in CONTENT_KEYS {
        let field = || vec![attr(key, value)];
        add(format!("{op} {key}"), span("c1", op, (0, 1), field()), &[]);
        add(
            format!("{op} {key} on details"),
            with_events(empty(op), vec![details(field())]),
            &[],
        );
        add(
            format!("{op} {key} on details of a complete call"),
            with_events(complete(op), vec![details(field())]),
            &[],
        );
        add(
            format!("{op} {key} on a details record"),
            complete(op),
            &[record(DETAILS, field())],
        );
        add(
            format!("{op} {key} on an unnamed record"),
            empty(op),
            &[record("", field())],
        );
        add(
            format!("{op} {key} on a foreign event"),
            with_events(complete(op), vec![event("app.log", field())]),
            &[],
        );
        for repeated in [
            [attr(key, value), s(key, "other")],
            [s(key, "other"), attr(key, value)],
        ] {
            add(
                format!("{op} {key} given twice"),
                span("c1", op, (0, 1), repeated.to_vec()),
                &[],
            );
        }
    }
    if op == "embeddings" || op == "fetch_response" {
        // Their legacy events take the path of `chat`.
        return out;
    }
    for name in LEGACY {
        for key in [
            "content",
            "message",
            "tool_calls",
            "parts",
            "note",
            "gen_ai.event.content",
        ] {
            let field = || vec![attr(key, value), s("gen_ai.system", "openai")];
            add(
                format!("{op} {name} {key}"),
                with_events(empty(op), vec![event(name, field())]),
                &[],
            );
            add(
                format!("{op} {name} {key} of a complete call"),
                with_events(complete(op), vec![event(name, field())]),
                &[],
            );
            let mut both = field();
            both.push(s("content", "other"));
            add(
                format!("{op} {name} {key} next to content"),
                with_events(empty(op), vec![event(name, both)]),
                &[],
            );
            add(
                format!("{op} {name} {key} on a record"),
                empty(op),
                &[record(name, field())],
            );
        }
        for attributes in [vec![], vec![s("id", "c7")], vec![s("content", "other")]] {
            let mut body = record(name, attributes);
            body["body"] = value.clone();
            add(format!("{op} {name} body"), empty(op), &[body]);
        }
    }
    let mut body = record(DETAILS, vec![]);
    body["body"] = value.clone();
    add(format!("{op} details body"), complete(op), &[body]);
    out
}

/// The text of every object of the session.
fn stored(got: &Imported) -> String {
    let mut hashes = Vec::new();
    for event in &got.events {
        match &event.kind {
            EventKind::SessionStart { config_hash, .. } => hashes.push(config_hash),
            EventKind::ProviderCall { attempts, .. } => {
                hashes.push(&attempts[0].request_hash);
                hashes.extend(attempts[0].response_hash.as_ref());
            }
            EventKind::ToolCall {
                input_hash,
                output_hash,
                ..
            } => hashes.extend([input_hash, output_hash]),
            _ => {}
        }
    }
    let objects = hashes.into_iter().map(|hash| got.object(hash).to_string());
    objects.collect::<Vec<_>>().join("\n")
}

/// Checks one trace and returns whether it was `full`.
fn check(case: &str, input: &str) -> Result<bool, String> {
    let got = match try_import(input) {
        Ok(got) => got,
        // A trace may always be refused, but never for a harmless reason.
        Err(err) => return Err(format!("{case}: refused: {err}")),
    };
    let stored = stored(&got);
    let full = got.report.capture_level == CaptureLevel::Full;
    for mark in ["MARK0", "MARK1", "MARK2", "MARK3"] {
        if input.contains(mark) && !stored.contains(mark) {
            return Err(format!(
                "{case}: {mark} is gone ({:?}, notices {:?})",
                got.report.capture_level,
                got.report.notices()
            ));
        }
    }
    Ok(full)
}

/// Checks every shape at every place of a span with operation `op`.
fn check_operation(op: &str) {
    let mut failures = Vec::new();
    let (mut cases, mut full) = (0, 0);
    for (shape, value) in shapes() {
        for (place, mut input) in places(op, &value) {
            if op == "plan" {
                // A plan span is no call; the trace needs one.
                let chat = trace(&[span("c9", "chat", (0, 1), qa("q", "a"))]);
                input = format!("{input}\n{chat}");
            }
            cases += 1;
            match check(&format!("{shape} / {place}"), &input) {
                Ok(is_full) => full += usize::from(is_full),
                Err(failure) => failures.push(failure),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {cases} cases lose content:\n{}",
        failures.len(),
        failures[..failures.len().min(40)].join("\n")
    );
    if op != "embeddings" {
        assert!(full > 100, "only {full} of {cases} cases reach full");
    }
}

/// True when `wanted` is somewhere in the value, also inside of JSON text.
fn holds(value: &Value, wanted: &Value) -> bool {
    value == wanted
        || match value {
            Value::String(text) => serde_json::from_str::<Value>(text)
                .is_ok_and(|json| (json.is_object() || json.is_array()) && holds(&json, wanted)),
            Value::Array(items) => items.iter().any(|item| holds(item, wanted)),
            Value::Object(object) => object.values().any(|field| holds(field, wanted)),
            _ => false,
        }
}

/// The markers above are unique. Here the second record of a call uses the values of
/// the first one again, so only a comparison of whole values finds the difference.
#[test]
fn a_second_record_with_the_same_values_in_other_places_does_not_disappear() {
    let sealed = json!({"from": "A", "to": "B", "n": {"x": "C"}});
    let others = [
        json!({"from": "B", "to": "A", "n": {"x": "C"}}),
        json!({"payer": "A", "payee": "B", "n": {"x": "C"}}),
        json!({"from": "A", "to": "B", "x": "C", "n": {}}),
        json!({"from": "A", "to": "B", "n": {"x": "C"}, "force": null}),
        json!({"from": "A", "to": "B", "n": ["x", "C"]}),
        json!({"from": "A", "to": "B"}),
        json!({"from": "A"}),
        json!({"to": {}}),
        json!({"id": "A"}),
        json!({"role": "B"}),
    ];
    let call = json!({"type": "tool_call", "id": "1", "name": "t", "arguments": sealed});
    let answered = json!({"type": "tool_call_response", "id": "1", "response": sealed});
    let chat = vec![
        a(
            "gen_ai.system_instructions",
            &json!([{"type": "text", "content": sealed.to_string()}]),
        ),
        a(
            "gen_ai.input.messages",
            &json!([message("user", &sealed.to_string()), {"role": "tool", "parts": [answered]}]),
        ),
        a(
            "gen_ai.output.messages",
            &json!([{"role": "assistant", "parts": [
                {"type": "text", "content": sealed.to_string()}, call]}]),
        ),
        a(
            "gen_ai.tool.definitions",
            &json!([{"name": "t", "parameters": sealed}]),
        ),
    ];
    let tool = vec![
        a("gen_ai.tool.call.arguments", &sealed),
        a("gen_ai.tool.call.result", &sealed),
    ];
    let mut cases = 0;
    for other in &others {
        let calls =
            json!([{"id": "1", "type": "function", "function": {"name": "t", "arguments": other}}]);
        let parts = json!([{"type": "tool_call", "id": "1", "name": "t", "arguments": other}]);
        let values = [
            other.clone(),
            calls.clone(),
            json!({"role": "assistant", "content": null, "tool_calls": calls}),
            json!([{"role": "assistant", "parts": parts}]),
            json!([{"role": "tool", "tool_call_id": "1", "content": other.to_string()}]),
            json!([message("user", &other.to_string())]),
            json!([message("assistant", &other.to_string())]),
        ];
        for value in &values {
            for form in [any(value), any(&json!(value.to_string()))] {
                for (op, attributes) in [("chat", &chat), ("execute_tool", &tool)] {
                    let call = || span("c1", op, (0, 1), attributes.clone());
                    let mut inputs = Vec::new();
                    for key in CONTENT_KEYS {
                        let second = details(vec![attr(key, &form)]);
                        inputs.push((key, with_events(call(), vec![second]), vec![]));
                    }
                    for name in LEGACY {
                        for key in ["content", "message", "tool_calls", "gen_ai.event.content"] {
                            let second = event(name, vec![attr(key, &form)]);
                            inputs.push((name, with_events(call(), vec![second]), vec![]));
                        }
                        let mut second = record(name, vec![s("id", "1")]);
                        second["body"] = form.clone();
                        inputs.push((name, call(), vec![second]));
                    }
                    for (place, span, records) in inputs {
                        cases += 1;
                        let got = import(&format!("{}\n{}", trace(&[span]), logs(&records)));
                        let objects = std::iter::once(got.config())
                            .chain(got.provider_objects().into_iter().flat_map(|(a, b)| [a, b]))
                            .chain(got.tool_objects().into_iter().flat_map(|(a, b)| [a, b]));
                        assert!(
                            objects.into_iter().any(|object| holds(&object, other)),
                            "{op} {place}: {form} is gone under {:?}: {}",
                            got.report.capture_level,
                            got.config()
                        );
                    }
                }
            }
        }
    }
    assert!(cases > 8000, "{cases}");
}

#[test]
fn no_content_of_a_chat_span_disappears() {
    check_operation("chat");
}

#[test]
fn no_content_of_a_tool_span_disappears() {
    check_operation("execute_tool");
}

#[test]
fn no_content_of_other_provider_calls_disappears() {
    check_operation("fetch_response");
    check_operation("embeddings");
}

#[test]
fn no_content_of_a_structural_span_disappears() {
    check_operation("plan");
}

#[test]
fn content_of_spans_that_are_not_imported_is_reported() {
    let chat = span("c9", "chat", (0, 1), qa("q", "a"));
    for (shape, value) in shapes() {
        for op in ["invoke_agent", "create_agent", "responses", ""] {
            let on_span = CONTENT_KEYS.map(|key| {
                let skipped = span("c1", op, (0, 1), vec![attr(key, &value)]);
                (key, skipped)
            });
            let on_details = CONTENT_KEYS.map(|key| {
                let skipped = span("c1", op, (0, 1), vec![]);
                (
                    key,
                    with_events(skipped, vec![details(vec![attr(key, &value)])]),
                )
            });
            let on_legacy = LEGACY.map(|name| {
                let skipped = span("c1", op, (0, 1), vec![]);
                let event = event(name, vec![attr("content", &value)]);
                (name, with_events(skipped, vec![event]))
            });
            let prompt = span("c1", op, (0, 1), vec![attr("gen_ai.prompt", &value)]);
            let all = on_span
                .into_iter()
                .chain(on_details)
                .chain(on_legacy)
                .chain([("gen_ai.prompt", prompt)]);
            for (key, skipped) in all {
                let got = import(&trace(&[chat.clone(), skipped]).to_string());
                let notices = got.notices();
                let case = format!("{shape} / {op:?} {key}: {notices}");
                assert!(
                    notices.contains("with content that was not imported"),
                    "{case}"
                );
                if matches!(op, "responses" | "") {
                    assert_eq!(got.report.capture_level, CaptureLevel::Partial, "{case}");
                }
            }
        }
    }
}

#[test]
fn the_same_content_in_several_forms_is_recorded_once_and_silently() {
    let call = json!([{"id": "1", "type": "function", "function": {"name": "t", "arguments": "{\"q\":1}"}}]);
    let output = json!([{"role": "assistant", "finish_reason": "tool_calls", "parts": [
        {"type": "text", "content": "a"},
        {"type": "tool_call", "id": "1", "name": "t", "arguments": {"q": 1}}]}]);
    let messages = |as_text: bool| {
        let input = json!([message("user", "q")]);
        [
            ("gen_ai.input.messages", input),
            ("gen_ai.output.messages", output.clone()),
        ]
        .map(|(key, v)| {
            if as_text {
                s(key, &v.to_string())
            } else {
                a(key, &v)
            }
        })
        .to_vec()
    };
    let choice = json!({"role": "assistant", "content": [{"type": "text", "text": "a"}], "tool_calls": call});
    let chat = with_events(
        span("c1", "chat", (0, 1), messages(true)),
        vec![
            details(messages(false)),
            event(
                "gen_ai.user.message",
                vec![
                    s("gen_ai.system", "x"),
                    s("role", "user"),
                    s("content", "q"),
                ],
            ),
            event(
                "gen_ai.choice",
                vec![
                    n("index", 0),
                    s("finish_reason", "tool_calls"),
                    a("message", &choice),
                ],
            ),
        ],
    );
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert!(got.notices().is_empty(), "{}", got.notices());
    assert!(got.config().get("content_variants").is_none());
}

#[test]
fn a_second_different_answer_is_recorded_with_its_source() {
    let chat = with_events(
        span("c1", "chat", (0, 1), qa("q", "first")),
        vec![details(qa("q", "second"))],
    );
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.content_variants_recorded, 1);
    assert!(
        got.notices().contains("content_variants"),
        "{}",
        got.notices()
    );
    let variant = &got.config()["content_variants"][0];
    assert_eq!(variant["source"], DETAILS);
    assert_eq!(variant["key"], "gen_ai.output.messages");
    assert_eq!(variant["span_id"], "c1");
    assert!(variant["value"].to_string().contains("second"));
    // `sequence` is the event of the call the value belongs to.
    let sequence = variant["sequence"].as_u64().expect("sequence");
    assert_eq!(
        got.kinds()[usize::try_from(sequence).expect("index")],
        "provider_call"
    );
}

#[test]
fn metadata_and_exceptions_that_lose_a_conflict_are_listed() {
    let tool = |id: &str, seconds, extra: Vec<Value>| {
        let mut attributes = vec![s("gen_ai.tool.name", "t"), s("gen_ai.tool.call.id", "c")];
        attributes.extend(extra);
        span(id, "execute_tool", seconds, attributes)
    };
    let mut inner = child("e1", tool("e2", (1, 2), vec![s("mcp.session.id", "inner")]));
    inner["status"] = json!({"code": 2, "message": "denied"});
    let exception = event(
        "exception",
        vec![
            s("exception.message", "why"),
            s("exception.stacktrace", "where"),
        ],
    );
    let outer = tool(
        "e1",
        (0, 3),
        vec![s("mcp.session.id", "outer"), s("http.route", "/x")],
    );
    let got = import(&trace(&[outer, with_events(inner, vec![exception])]).to_string());
    assert_eq!(got.report.tool_calls, 1);
    let call = &got.config()["calls"][0];
    assert_eq!(call["attributes"]["mcp.session.id"], "outer");
    assert_eq!(
        call["differing_attributes"],
        json!([{"span_id": "e2", "key": "mcp.session.id", "value": "inner"}])
    );
    assert_eq!(call["exceptions"][0]["exception.stacktrace"], "where");
    // What the importer does not record at all is at least counted.
    assert_eq!(got.report.unrecorded_items, 1);
    assert_eq!(got.config()["unrecorded_items"], 1);
}

#[test]
fn content_over_the_size_limits_is_reported() {
    let big = "x".repeat(300 * 1024);
    let mut attributes = qa("q", "a");
    attributes.push(s("gen_ai.prompt", &big));
    let got = import(&trace(&[span("c1", "chat", (0, 1), attributes)]).to_string());
    assert_eq!(got.report.oversized_values_omitted, 1);
    assert!(got.notices().contains("size limit"), "{}", got.notices());
}

#[test]
fn log_records_of_another_trace_are_reported_unless_one_was_selected() {
    let chat = trace(&[span("c1", "chat", (0, 1), qa("q", "a"))]);
    let mut foreign = record(DETAILS, qa("q", "a"));
    foreign["traceId"] = json!("ffffffffffffffffffffffffffffffff");
    let input = format!("{chat}\n{}", logs(&[foreign]));
    let got = import(&input);
    assert_eq!(got.report.other_trace_log_records, 1);
    assert_eq!(got.report.unjoined_log_records, 0);
    assert!(got.notices().contains("belong to a trace"));
}

/// `levels` JSON texts inside each other, each below 120 arrays and under serde_json's private
/// raw-value key. Every level used to start a new parse with a fresh recursion limit
/// (RUSTSEC-2026-0650). `\u` escapes keep the growth per level small.
fn nested_raw_values(levels: usize) -> String {
    (0..levels).fold("1".to_owned(), |inner, _| {
        let text = format!("{}{inner}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#)
    })
}

#[test]
fn nested_private_raw_value_content_does_not_overflow_the_stack() {
    let nested = nested_raw_values(200);
    // As message content: a well-formed trace whose attribute text is hostile.
    let messages = format!(r#"[{{"role":"user","parts":[{{"type":"text","content":{nested}}}]}}]"#);
    let attributes = vec![
        s("gen_ai.input.messages", &messages),
        s("gen_ai.tool.call.arguments", &nested),
    ];
    let hostile = trace(&[
        span("c1", "chat", (0, 1), attributes),
        span("c2", "chat", (1, 2), qa("q", "a")),
    ]);
    let got = import(&hostile.to_string());
    assert!(got.kinds().contains(&"provider_call"));
    // As the trace itself: refused or ignored, but never a crash.
    let _ = try_import(&nested);
    let _ = try_import(&format!(r#"{{"resourceSpans":[],"extra":{nested}}}"#));
}
