//! The importer must not seal less, or something other, than the trace carried
//! without saying so: metadata, routing, truncation, drops and skipped spans.

#[allow(dead_code)]
mod common;

use akmon_otel::{CaptureLevel, ImportOptions, plan_otel_import};
use common::*;
use serde_json::{Value, json};

// ------------------------------------------------------- per-call metadata ----

#[test]
fn captured_calls_keep_their_metadata() {
    let mut first = qa("q1", "a1");
    first.extend([
        s("gen_ai.request.model", "model-A"),
        s("gen_ai.response.id", "resp-A1"),
        n("gen_ai.usage.input_tokens", 4242),
        n("gen_ai.usage.cache_write.input_tokens", 7),
        json!({"key": "gen_ai.request.temperature", "value": {"doubleValue": 0.2}}),
        a("gen_ai.response.finish_reasons", &json!(["stop"])),
        a(
            "gen_ai.tool.definitions",
            &json!([{"type": "function", "name": "t"}]),
        ),
        n("gen_ai.request.seed", 99),
    ]);
    let mut second = qa("q2", "a2");
    second.extend([
        s("gen_ai.request.model", "model-B"),
        n("gen_ai.usage.cache_creation.input_tokens", 8),
        a(
            "gen_ai.tool.definitions",
            &json!([{"type": "function", "name": "t"}]),
        ),
    ]);
    let tool = span(
        "00000000000000c3",
        "execute_tool",
        (3, 4),
        vec![
            s("gen_ai.tool.name", "t"),
            s("gen_ai.tool.call.id", "CALLID9"),
            s("gen_ai.tool.call.arguments", "{\"x\":1}"),
            s("gen_ai.tool.call.result", "ok"),
        ],
    );
    let got = import(
        &trace(&[
            span("00000000000000c1", "chat", (0, 1), first),
            span("00000000000000c2", "chat", (1, 2), second),
            tool,
        ])
        .to_string(),
    );
    assert_eq!(got.report.capture_level, CaptureLevel::Full);

    let config = got.config();
    let calls = config["calls"].as_array().expect("calls");
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0]["request_model"], "model-A");
    assert_eq!(calls[0]["response_id"], "resp-A1");
    assert_eq!(calls[0]["input_tokens"], 4242);
    assert_eq!(calls[0]["cache_write_input_tokens"], 7);
    assert_eq!(calls[0]["temperature"], 0.2);
    assert_eq!(calls[0]["finish_reasons"], json!(["stop"]));
    assert_eq!(calls[0]["attributes"]["gen_ai.request.seed"], 99);
    assert_eq!(calls[1]["request_model"], "model-B");
    assert_eq!(calls[1]["cache_write_input_tokens"], 8);
    assert_eq!(calls[2]["tool_call_id"], "CALLID9");
    assert_eq!(calls[2]["span_id"], "00000000000000c3");
    // The definitions are sent with every call but recorded once.
    assert_eq!(
        config["tool_definitions"],
        json!([[{"type": "function", "name": "t"}]])
    );
    assert_eq!(calls[1]["tool_definitions_index"], 0);

    // Each entry points at the event it describes.
    let kinds = got.kinds();
    for call in calls {
        let sequence = call["sequence"].as_u64().expect("sequence");
        let index = usize::try_from(sequence).expect("index");
        assert_eq!(got.events[index].sequence, sequence);
        assert_eq!(call["kind"], kinds[index]);
    }
    assert_eq!(calls[0]["started_at"], "2025-05-23T11:33:20Z");
    assert_eq!(
        config["activity_window"],
        json!({"start": "2025-05-23T11:33:20Z", "end": "2025-05-23T11:33:24Z"})
    );
    // Message content is not repeated as metadata.
    assert!(
        !config["calls"]
            .to_string()
            .contains("gen_ai.input.messages")
    );
}

#[test]
fn a_complete_trace_reports_nothing_missing() {
    let got = import(&trace(&[span("c1", "chat", (0, 1), qa("q", "a"))]).to_string());
    assert!(got.report.notices().is_empty(), "{}", got.notices());
    let config = got.config();
    for key in [
        "skipped_operations",
        "unresolved_parent_spans",
        "dropped",
        "unparseable_content_slots",
        "referenced_content_slots",
        "unjoined_log_records",
        "structural_spans",
        "calls_omitted",
    ] {
        assert!(config.get(key).is_none(), "{key} must be omitted");
    }
}

// --------------------------------------------------------- legacy messages ----

fn legacy(role: &str, text: &str) -> Value {
    event(&format!("gen_ai.{role}.message"), vec![s("content", text)])
}

#[test]
fn a_failed_call_does_not_adopt_an_earlier_answer() {
    let mut chat = with_events(
        span("c1", "chat", (0, 1), vec![s("error.type", "429")]),
        vec![
            legacy("user", "q1"),
            legacy("assistant", "OLD"),
            legacy("user", "q2"),
        ],
    );
    chat["status"] = json!({"code": 2});
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
    assert_eq!(got.slots(), (1, 2));
    assert_eq!(
        got.kinds(),
        ["start", "user", "user", "provider_call", "end"]
    );
    let (request, response) = &got.provider_objects()[0];
    assert_eq!(
        request["input_messages"],
        json!([
            message("user", "q1"),
            message("assistant", "OLD"),
            message("user", "q2")
        ])
    );
    assert_eq!(response["akmon_otel_metadata"], true);
}

#[test]
fn a_trailing_assistant_message_is_the_response_only_of_a_successful_call() {
    let events = vec![legacy("user", "q"), legacy("assistant", "a")];
    let ok = with_events(span("c1", "chat", (0, 1), vec![]), events.clone());
    let got = import(&trace(&[ok]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(
        got.provider_objects()[0].1,
        json!([message("assistant", "a")])
    );

    let failed = with_events(
        span("c1", "chat", (0, 1), vec![s("error.type", "timeout")]),
        events,
    );
    let got = import(&trace(&[failed]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
}

#[test]
fn structured_legacy_bodies_are_read() {
    let content = json!({"text": "structured question"});
    let user = event("gen_ai.user.message", vec![a("content", &content)]);
    let answer = json!({"role": "assistant", "content": [{"type": "text", "text": "the answer"}],
        "tool_calls": [{"id": "1", "function": {"name": "t", "arguments": "{}"}}]});
    for choice in [
        event("gen_ai.choice", vec![a("message", &answer)]),
        event("gen_ai.choice", vec![s("message", &answer.to_string())]),
    ] {
        let chat = with_events(
            span("c1", "chat", (0, 1), vec![]),
            vec![legacy("user", "plain"), user.clone(), choice],
        );
        let got = import(&trace(&[chat]).to_string());
        assert_eq!(got.report.capture_level, CaptureLevel::Full);
        let (request, response) = &got.provider_objects()[0];
        assert_eq!(
            request["input_messages"][1]["parts"],
            json!([{"type": "text", "content": content}])
        );
        assert_eq!(
            response[0]["parts"],
            json!([
                {"type": "text", "content": "the answer"},
                {"type": "tool_call", "id": "1", "name": "t", "arguments": {}}
            ])
        );
    }
}

#[test]
fn a_plain_text_choice_is_kept_and_unreadable_bodies_are_not_full() {
    let plain = with_events(
        span("c1", "chat", (0, 1), vec![]),
        vec![
            legacy("user", "q"),
            event("gen_ai.choice", vec![s("message", "Paris")]),
        ],
    );
    let got = import(&trace(&[plain]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(
        got.provider_objects()[0].1,
        json!([message("assistant", "Paris")])
    );

    let damaged = with_events(
        span("c1", "chat", (0, 1), vec![]),
        vec![
            legacy("user", "q"),
            event(
                "gen_ai.choice",
                vec![s("content", "calling"), s("tool_calls", "[{\"id\": \"c")],
            ),
        ],
    );
    let got = import(&trace(&[damaged]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
    assert_eq!(got.report.unparseable_content_slots, 1);
    // The fragment is still sealed as evidence.
    assert!(
        got.provider_objects()[0]
            .1
            .to_string()
            .contains("[{\\\"id\\\": \\\"c")
    );
}

// ------------------------------------------------- truncated / empty content ----

#[test]
fn truncated_message_json_is_not_captured() {
    let cut = |mut attrs: Vec<Value>| {
        for attr in &mut attrs {
            let text = attr["value"]["stringValue"].as_str().expect("text");
            attr["value"]["stringValue"] = json!(text[..40]);
        }
        attrs
    };
    let got = import(&trace(&[span("c1", "chat", (0, 1), cut(qa("q", "a")))]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Structural);
    assert_eq!(got.slots(), (0, 2));
    assert_eq!(got.config()["unparseable_content_slots"], 2);
    assert!(got.notices().contains("truncated"), "{}", got.notices());
    // The fragments are kept verbatim.
    let (request, response) = &got.provider_objects()[0];
    assert_eq!(request["input_messages"].as_str().map(str::len), Some(40));
    assert!(response.is_string());

    // Another source with the whole message wins over the fragment.
    let chat = with_events(
        span("c1", "chat", (0, 1), cut(qa("q", "a"))),
        vec![event(
            "gen_ai.client.inference.operation.details",
            qa("q", "a"),
        )],
    );
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(got.report.unparseable_content_slots, 0);
}

#[test]
fn truncated_system_instructions_lower_full() {
    let mut attrs = qa("q", "a");
    attrs.push(s(
        "gen_ai.system_instructions",
        "[{\"type\":\"text\",\"cont",
    ));
    let got = import(&trace(&[span("c1", "chat", (0, 1), attrs)]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
    assert!(got.report.capture_lowered);
}

#[test]
fn messages_without_content_are_not_captured() {
    let attrs = vec![
        s("gen_ai.input.messages", r#"[{"role":"user","parts":[]}]"#),
        s(
            "gen_ai.output.messages",
            r#"[{"role":"assistant","parts":[{"type":"text","content":""}]}]"#,
        ),
    ];
    let got = import(&trace(&[span("c1", "chat", (0, 1), attrs)]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Structural);
    assert_eq!(got.kinds(), ["start", "provider_call", "end"]);
}

#[test]
fn a_parameterless_tool_call_is_captured() {
    let tool = span(
        "x1",
        "execute_tool",
        (1, 2),
        vec![
            s("gen_ai.tool.name", "now"),
            s("gen_ai.tool.call.arguments", "{}"),
            s("gen_ai.tool.call.result", "[]"),
        ],
    );
    let got = import(&trace(&[span("c1", "chat", (0, 1), qa("q", "a")), tool]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(got.tool_objects(), [(json!({}), json!([]))]);
}

#[test]
fn tool_values_are_not_altered_by_number_parsing() {
    let arguments = r#"{"account":123456789012345678901234567890}"#;
    let tool = |args: &str, result: &str| {
        let attrs = vec![
            s("gen_ai.tool.name", "t"),
            s("gen_ai.tool.call.arguments", args),
            s("gen_ai.tool.call.result", result),
        ];
        import(&trace(&[span("x1", "execute_tool", (0, 1), attrs)]).to_string()).tool_objects()
    };
    assert_eq!(tool(arguments, "1.10"), [(json!(arguments), json!("1.10"))]);
    assert_eq!(
        tool(r#"{"a":[1,2.5]}"#, "007"),
        [(json!({"a": [1, 2.5]}), json!("007"))]
    );

    // The legacy tool message takes the same path.
    let chat = with_events(
        span("c1", "chat", (0, 1), vec![]),
        vec![event(
            "gen_ai.tool.message",
            vec![s("id", "1"), s("content", "1.10")],
        )],
    );
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(
        got.provider_objects()[0].0["input_messages"][0]["parts"][0]["response"],
        "1.10"
    );
}

// --------------------------------------------------- skipped and cut traces ----

#[test]
fn skipped_spans_are_reported_and_unknown_content_lowers_full() {
    let chat = span("c1", "chat", (0, 1), qa("q", "a"));
    let agent = span("a1", "invoke_agent", (0, 3), qa("task", "done"));
    let known = import(&trace(&[chat.clone(), agent.clone()]).to_string());
    // Agent content usually repeats the chat spans: reported, but still full.
    assert_eq!(known.report.capture_level, CaptureLevel::Full);
    assert!(known.notices().contains("invoke_agent x1 (1 with content"));

    let unknown = span("u1", "responses", (1, 2), qa("q2", "a2"));
    let got = import(&trace(&[chat, agent, unknown]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
    assert_eq!(
        got.config()["skipped_operations"],
        json!([
            {"operation": "invoke_agent", "spans": 1, "with_content": 1},
            {"operation": "responses", "spans": 1, "with_content": 1}
        ])
    );
    assert_eq!(got.config()["capture_level"], "partial");
}

#[test]
fn skipped_operation_names_are_bounded() {
    let mut spans = vec![span("c1", "chat", (0, 1), vec![])];
    spans.extend((0..200).map(|i| span(&format!("{i:04x}"), &format!("op-{i}"), (0, 1), vec![])));
    spans.push(span("ffff", &"x".repeat(5000), (0, 1), vec![]));
    let got = import(&trace(&spans).to_string());
    let skipped = &got.report.skipped_operations;
    assert!(skipped.len() <= 65, "{}", skipped.len());
    assert_eq!(skipped.iter().map(|s| s.spans).sum::<u64>(), 201);
    assert!(skipped.iter().all(|s| s.operation.len() <= 128));
}

#[test]
fn a_missing_parent_span_is_reported() {
    let parent = span("00000000000000a1", "invoke_agent", (0, 5), vec![]);
    let chat = child(
        "00000000000000a1",
        span("00000000000000c1", "chat", (1, 2), qa("q", "a")),
    );
    let cut = import(&trace(&[chat.clone()]).to_string());
    assert_eq!(cut.report.capture_level, CaptureLevel::Full);
    assert_eq!(cut.config()["unresolved_parent_spans"], 1);
    assert!(cut.notices().contains("parent span"), "{}", cut.notices());

    // The same trace as two JSON lines is complete.
    let lines = format!("{}\n{}\n", trace(&[chat]), trace(&[parent]));
    let whole = import(&lines);
    assert_eq!(whole.report.unresolved_parent_spans, 0);
    assert_eq!(whole.report.skipped_operations.len(), 1);
}

#[test]
fn parent_ids_match_whatever_their_case_and_zero_means_none() {
    let chat = child(
        "00000000000000AB",
        span("00000000000000C1", "chat", (1, 2), vec![]),
    );
    let root = child(
        "0000000000000000",
        span("00000000000000ab", "invoke_agent", (0, 5), vec![]),
    );
    let got = import(&trace(&[chat, root]).to_string());
    assert_eq!(got.report.unresolved_parent_spans, 0);
    assert_eq!(got.config()["agent"], "00000000000000ab");
}

#[test]
fn json_lines_keep_trace_selection_and_duplicate_rules() {
    let chat = span("c1", "chat", (0, 1), qa("q", "a"));
    let mut other = span("c2", "chat", (0, 1), vec![]);
    other["traceId"] = json!("other");
    let lines = [trace(&[chat.clone()]), trace(&[chat]), trace(&[other])]
        .map(|d| d.to_string())
        .join("\n");
    assert!(try_import(&lines).is_err(), "two traces need a selector");
    let options = ImportOptions {
        trace_id: Some(TRACE.to_owned()),
        ..ImportOptions::default()
    };
    let plan = plan_otel_import(lines.as_bytes(), &options).expect("plan");
    assert_eq!(plan.provider_calls(), 1);
}

// ------------------------------------------------------------ dropped data ----

#[test]
fn dropped_events_lower_a_legacy_call_but_not_a_structured_one() {
    let mut chat = with_events(
        span("c1", "chat", (0, 1), vec![]),
        vec![
            legacy("user", "q"),
            event("gen_ai.choice", vec![s("message", "a")]),
        ],
    );
    chat["droppedEventsCount"] = json!(12);
    chat["droppedAttributesCount"] = json!("3");
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
    assert_eq!(
        got.config()["dropped"],
        json!({"attributes": 3, "events": 12})
    );
    assert!(got.notices().contains("3 attribute(s), 12 event(s)"));

    let mut chat = span("c1", "chat", (0, 1), qa("q", "a"));
    chat["droppedAttributesCount"] = json!(3);
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(got.report.dropped_attributes, 3);

    let mut user = legacy("user", "q");
    user["droppedAttributesCount"] = json!(1);
    let chat = with_events(
        span("c1", "chat", (0, 1), vec![]),
        vec![user, event("gen_ai.choice", vec![s("message", "a")])],
    );
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
}

#[test]
fn a_retry_that_differs_only_in_drop_counts_is_still_a_duplicate() {
    let chat = span("c1", "chat", (0, 1), qa("q", "a"));
    let mut retry = chat.clone();
    retry["droppedAttributesCount"] = json!(2);
    let got = import(&trace(&[chat, retry]).to_string());
    assert_eq!(got.report.duplicate_spans_dropped, 1);
    assert_eq!(got.report.dropped_attributes, 2);
}

// -------------------------------------------------------------- schema URLs ----

#[test]
fn source_semconv_comes_only_from_the_imported_calls() {
    let chat = span("c1", "chat", (0, 1), vec![]);
    let mut other = span("c2", "chat", (0, 1), vec![]);
    other["traceId"] = json!("aaaa");
    let doc = json!({"resourceSpans": [
        {"schemaUrl": "https://opentelemetry.io/schemas/1.28.0", "scopeSpans": [{"spans": [other]}]},
        {"scopeSpans": [{"spans": [chat]}]}
    ]});
    let config_semconv = |trace_id: &str| {
        let options = ImportOptions {
            trace_id: Some(trace_id.to_owned()),
            ..ImportOptions::default()
        };
        let store = akmon_journal::MemoryObjectStore::new(akmon_journal::HashAlgorithm::Sha256);
        let store = std::sync::Arc::new(store);
        let mut graph = akmon_journal::MemorySessionGraph::open_new(
            std::sync::Arc::clone(&store),
            uuid::Uuid::new_v4(),
        );
        plan_otel_import(doc.to_string().as_bytes(), &options)
            .and_then(|p| p.emit(store.as_ref(), &mut graph))
            .expect("import")
            .source_semconv
    };
    assert_eq!(config_semconv(TRACE), "undeclared");
    assert_eq!(config_semconv("aaaa"), "1.28.0");
}
