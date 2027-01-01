//! Standalone GenAI semantic conventions v0.1.0: log records, content references,
//! exception events, MCP tool calls and the newer operations.

#[allow(dead_code)]
mod common;

use akmon_otel::{CaptureLevel, OtelImportError};
use common::*;
use serde_json::{Value, json};

const CHAT: &str = "00000000000000c1";
const DETAILS: &str = "gen_ai.client.inference.operation.details";

/// A log record of the test trace.
fn record(span_id: &str, name: &str, attributes: Vec<Value>) -> Value {
    json!({"traceId": TRACE, "spanId": span_id, "eventName": name, "attributes": attributes})
}

/// Trace and log documents in one file, as JSON Lines.
fn with_logs(spans: &[Value], records: &[Value]) -> String {
    format!("{}\n{}\n", logs(records), trace(spans))
}

// ------------------------------------------------------------- log records ----

#[test]
fn inference_details_log_records_supply_the_content() {
    let chat = span(CHAT, "chat", (0, 1), vec![s("gen_ai.request.model", "m")]);
    let messages = vec![
        a("gen_ai.input.messages", &json!([message("user", "hi")])),
        a(
            "gen_ai.output.messages",
            &json!([message("assistant", "yo")]),
        ),
        s("gen_ai.response.id", "resp-1"),
    ];
    let details = record(CHAT, DETAILS, messages);

    let lines = import(&with_logs(&[chat.clone()], &[details.clone()]));
    assert_eq!(lines.report.capture_level, CaptureLevel::Full);
    assert_eq!(lines.report.log_records_joined, 1);
    assert_eq!(
        lines.report.source_form,
        "inference_details_event+log_records"
    );
    assert_eq!(lines.config()["calls"][0]["response_id"], "resp-1");

    // The same signals in one document, and as plain span attributes, give the
    // same content objects.
    let mut one = trace(&[chat]);
    one["resourceLogs"] = logs(&[details])["resourceLogs"].clone();
    let one = import(&one.to_string());
    let attributes = import(&trace(&[span(CHAT, "chat", (0, 1), qa("hi", "yo"))]).to_string());
    assert_eq!(one.provider_objects(), lines.provider_objects());
    assert_eq!(one.provider_objects(), attributes.provider_objects());
}

#[test]
fn legacy_message_log_records_are_joined_in_time_order() {
    let at = |seconds: u64, mut record: Value| {
        record["timeUnixNano"] = json!(format!("{}", (1_748_000_000 + seconds) * 1_000_000_000));
        record
    };
    let body = |name: &str, body: Value| {
        let mut r = record(CHAT, name, vec![s("gen_ai.system", "openai")]);
        r["body"] = any(&body);
        r
    };
    let choice = at(
        3,
        body(
            "gen_ai.choice",
            json!({"index": 0, "finish_reason": "stop",
                "message": {"role": "assistant", "content": "a2"}}),
        ),
    );
    let records = [
        choice.clone(),
        at(2, body("gen_ai.user.message", json!({"content": "q2"}))),
        at(
            1,
            body("gen_ai.assistant.message", json!({"content": "a1"})),
        ),
        at(0, body("gen_ai.user.message", json!({"content": "q1"}))),
        choice, // an export retry
    ];
    let got = import(&with_logs(&[span(CHAT, "chat", (0, 4), vec![])], &records));
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(got.report.duplicate_log_records_dropped, 1);
    let (request, response) = &got.provider_objects()[0];
    assert_eq!(
        request["input_messages"],
        json!([
            message("user", "q1"),
            message("assistant", "a1"),
            message("user", "q2")
        ])
    );
    assert_eq!(response[0]["parts"][0]["content"], "a2");
    assert_eq!(response[0]["finish_reason"], "stop");
}

#[test]
fn messages_on_both_the_span_and_the_logs_are_not_doubled() {
    let user = vec![s("content", "q")];
    let chat = with_events(
        span(CHAT, "chat", (0, 1), vec![]),
        vec![event("gen_ai.user.message", user.clone())],
    );
    let got = import(&with_logs(
        &[chat],
        &[record(CHAT, "gen_ai.user.message", user)],
    ));
    assert_eq!(
        got.provider_objects()[0].0["input_messages"],
        json!([message("user", "q")])
    );
}

#[test]
fn unjoined_log_records_are_counted_not_guessed() {
    let chat = span(CHAT, "chat", (0, 1), vec![]);
    let mut foreign = record(CHAT, DETAILS, qa("x", "y"));
    foreign["traceId"] = json!("ffffffffffffffffffffffffffffffff");
    let records = [
        record("", DETAILS, qa("q", "a")),
        record("00000000000000ff", DETAILS, qa("q", "a")),
        foreign,
        record("", "app.started", vec![]),
    ];
    let got = import(&with_logs(&[chat], &records));
    assert_eq!(got.report.capture_level, CaptureLevel::Structural);
    assert_eq!(got.config()["unjoined_log_records"], 2);
    assert!(got.notices().contains("log record(s)"));
}

#[test]
fn log_records_alone_are_not_a_trace() {
    let err = try_import(&logs(&[record(CHAT, DETAILS, qa("q", "a"))]).to_string());
    assert!(matches!(err, Err(OtelImportError::EmptyTrace)));
}

// -------------------------------------------------------------- exceptions ----

#[test]
fn every_genai_exception_event_is_a_failure() {
    let attrs = vec![
        s("exception.type", "Timeout"),
        s("exception.message", "slow"),
    ];
    let chat = with_events(
        span(CHAT, "chat", (0, 1), vec![]),
        vec![event("gen_ai.client.inference.exception", attrs.clone())],
    );
    assert_eq!(import(&trace(&[chat]).to_string()).report.failed_calls, 1);

    let tool = span(
        CHAT,
        "execute_tool",
        (0, 1),
        vec![s("gen_ai.tool.name", "t")],
    );
    let log = record(CHAT, "gen_ai.execute_tool.exception", attrs);
    let got = import(&with_logs(&[tool], &[log]));
    assert_eq!(got.report.failed_calls, 1);
    assert_eq!(got.tool_objects()[0].1["error"]["error_type"], "Timeout");
}

// -------------------------------------------------------------- references ----

#[test]
fn referenced_content_is_recorded_but_never_full() {
    let chat = span(
        CHAT,
        "chat",
        (0, 1),
        vec![
            s("gen_ai.input.messages_ref", "s3://bucket/in"),
            s("gen_ai.output.messages_ref", "s3://bucket/out"),
        ],
    );
    let mut attrs = qa("q", "a");
    attrs.push(s("gen_ai.input.messages_ref", "s3://bucket/copy"));
    let captured = span("00000000000000c2", "chat", (1, 2), attrs);
    let got = import(&trace(&[chat, captured]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
    assert_eq!(got.config()["referenced_content_slots"], 2);
    let calls = &got.config()["calls"];
    assert_eq!(
        calls[0]["content_refs"]["gen_ai.output.messages_ref"],
        "s3://bucket/out"
    );
    assert_eq!(
        calls[1]["content_refs"]["gen_ai.input.messages_ref"],
        "s3://bucket/copy"
    );
    assert!(got.notices().contains("referenced by URI"));
}

// -------------------------------------------------------------- operations ----

#[test]
fn realtime_and_fetched_responses_are_provider_calls() {
    let realtime = span(CHAT, "realtime_inference", (0, 1), qa("q", "a"));
    let fetched = span(
        "00000000000000c2",
        "fetch_response",
        (1, 2),
        vec![qa("q", "later").remove(1)],
    );
    let got = import(&trace(&[realtime, fetched]).to_string());
    assert_eq!(got.report.provider_calls, 2);
    // A fetch sends no messages, so it has no request slot to leave empty.
    assert_eq!(got.slots(), (3, 3));
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
}

#[test]
fn retrieval_memory_and_plan_spans_are_recorded_with_their_attributes() {
    let chat = span(CHAT, "chat", (0, 1), qa("q", "a"));
    let documents = json!([{"id": "doc-7", "content": "policy text"}]);
    let retrieval = child(
        CHAT,
        span(
            "00000000000000d1",
            "retrieval",
            (2, 3),
            vec![
                s("gen_ai.retrieval.query.text", "refund policy"),
                a("gen_ai.retrieval.documents", &documents),
            ],
        ),
    );
    let mut memory = span("00000000000000d2", "search_memory", (1, 2), vec![]);
    memory["startTimeUnixNano"] = json!(null);
    let plan = span("00000000000000d3", "plan", (3, 4), vec![]);
    let got = import(&trace(&[chat, retrieval, memory, plan]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(got.report.structural_spans_recorded, 3);
    assert!(got.report.skipped_operations.is_empty());
    let config = got.config();
    let spans = config["structural_spans"].as_array().expect("spans");
    // The memory span has no valid time: recorded without one, and not fatal.
    assert_eq!(spans[0]["operation"], "search_memory");
    assert!(spans[0].get("started_at").is_none());
    assert_eq!(spans[1]["parent_span_id"], CHAT);
    assert_eq!(spans[1]["started_at"], "2025-05-23T11:33:22Z");
    assert_eq!(
        spans[1]["attributes"],
        json!({"gen_ai.retrieval.query.text": "refund policy",
            "gen_ai.retrieval.documents": documents})
    );
    assert_eq!(spans[2]["operation"], "plan");
}

#[test]
fn structural_spans_are_bounded_in_number_and_size() {
    let big = "x".repeat(300 * 1024);
    let mut spans = vec![span(CHAT, "chat", (0, 1), vec![])];
    spans.extend((0..10_001).map(|i| {
        let extra = if i == 0 {
            vec![s("note", &big)]
        } else {
            vec![]
        };
        span(&format!("{:016x}", i + 1000), "plan", (0, 1), extra)
    }));
    let got = import(&trace(&spans).to_string());
    let config = got.config();
    assert_eq!(got.report.structural_spans_recorded, 10_000);
    assert_eq!(config["structural_spans_omitted"], 1);
    assert_eq!(
        config["structural_spans"][0]["attributes"]["note"],
        json!({"akmon_omitted_bytes": 300 * 1024 + 2})
    );
    assert!(got.notices().contains("recording limit"));
}

#[test]
fn a_response_without_a_role_is_an_assistant_turn() {
    let output = json!([{"parts": [{"type": "text", "content": "a"}]}]);
    let mut attrs = qa("q", "unused");
    attrs[1] = a("gen_ai.output.messages", &output);
    let got = import(&trace(&[span(CHAT, "chat", (0, 1), attrs)]).to_string());
    assert_eq!(
        got.kinds(),
        ["start", "user", "provider_call", "assistant", "end"]
    );
}

#[test]
fn the_genai_schema_family_is_recorded() {
    let mut doc = trace(&[span(CHAT, "chat", (0, 1), vec![])]);
    doc["resourceSpans"][0]["scopeSpans"][0]["schemaUrl"] =
        json!("https://opentelemetry.io/schemas/semconv-genai-dev/0.1.0-dev");
    let got = import(&doc.to_string());
    assert_eq!(got.report.source_semconv, "semconv-genai-dev/0.1.0-dev");
}

// --------------------------------------------------------------------- MCP ----

const OUTER: &str = "00000000000000e1";
const CLIENT: &str = "00000000000000e2";
const SERVER: &str = "00000000000000e3";

fn tool(id: &str, op: &str, seconds: (u64, u64), call_id: &str, extra: &[(&str, &str)]) -> Value {
    let mut attrs = vec![s("gen_ai.tool.name", "search")];
    if !call_id.is_empty() {
        attrs.push(s("gen_ai.tool.call.id", call_id));
    }
    attrs.extend(extra.iter().map(|(k, v)| s(k, v)));
    span(id, op, seconds, attrs)
}

const MCP: (&str, &str) = ("mcp.method.name", "tools/call");

#[test]
fn an_mcp_tool_call_without_an_operation_name_is_a_tool_call() {
    let call = tool(CLIENT, "", (0, 1), "", &[MCP, ("mcp.session.id", "sess-1")]);
    let list = span(SERVER, "", (0, 1), vec![s("mcp.method.name", "tools/list")]);
    let got = import(&trace(&[call, list]).to_string());
    assert_eq!(got.report.tool_calls, 1);
    assert_eq!(
        got.config()["calls"][0]["attributes"]["mcp.session.id"],
        "sess-1"
    );
    assert_eq!(got.report.skipped_operations[0].operation, "mcp:tools/list");
}

#[test]
fn nested_spans_of_one_tool_call_collapse_to_one() {
    let args = ("gen_ai.tool.call.arguments", "{\"q\":1}");
    let result = ("gen_ai.tool.call.result", "raw");
    let spans = [
        tool(OUTER, "execute_tool", (0, 5), "call-1", &[args]),
        child(
            OUTER,
            tool(CLIENT, "execute_tool", (1, 4), "call-1", &[MCP]),
        ),
        child(CLIENT, tool(SERVER, "", (2, 3), "", &[MCP, args, result])),
    ];
    let got = import(&trace(&spans).to_string());
    assert_eq!(got.report.tool_calls, 1);
    assert_eq!(got.report.tool_spans_merged, 2);
    // The result was recorded by the innermost span only.
    assert_eq!(got.tool_objects(), [(json!({"q": 1}), json!("raw"))]);
    let entry = &got.config()["calls"][0];
    assert_eq!(entry["span_id"], OUTER);
    assert_eq!(entry["merged_span_ids"], json!([CLIENT, SERVER]));
    assert_eq!(entry["attributes"]["mcp.method.name"], "tools/call");
    assert_eq!(got.report.spans_skipped, 0);
}

#[test]
fn a_failure_of_an_inner_tool_span_is_kept() {
    let mut inner = child(OUTER, tool(CLIENT, "execute_tool", (1, 2), "c", &[MCP]));
    inner["status"] = json!({"code": 2, "message": "denied"});
    let outer = tool(OUTER, "execute_tool", (0, 3), "c", &[]);
    let got = import(&trace(&[outer, inner]).to_string());
    assert_eq!((got.report.tool_calls, got.report.failed_calls), (1, 1));
}

#[test]
fn a_server_span_without_trace_context_collapses_by_call_id_and_time() {
    let client = tool(CLIENT, "execute_tool", (0, 5), "call-1", &[MCP]);
    let server = tool(SERVER, "execute_tool", (1, 4), "call-1", &[MCP]);
    let got = import(&trace(&[client, server]).to_string());
    assert_eq!(got.report.tool_calls, 1);
}

#[test]
fn separate_executions_are_never_collapsed() {
    let cases: [(&str, [Value; 2]); 4] = [
        (
            "a retry with the same call id",
            [
                tool(OUTER, "execute_tool", (0, 1), "call-1", &[MCP]),
                tool(CLIENT, "execute_tool", (2, 3), "call-1", &[MCP]),
            ],
        ),
        (
            "nested calls with different ids",
            [
                tool(OUTER, "execute_tool", (0, 5), "call-1", &[]),
                child(OUTER, tool(CLIENT, "execute_tool", (1, 2), "call-2", &[])),
            ],
        ),
        (
            "a recursive tool",
            [
                tool(
                    OUTER,
                    "execute_tool",
                    (0, 5),
                    "",
                    &[("gen_ai.tool.call.arguments", "5")],
                ),
                child(
                    OUTER,
                    tool(
                        CLIENT,
                        "execute_tool",
                        (1, 2),
                        "",
                        &[("gen_ai.tool.call.arguments", "4")],
                    ),
                ),
            ],
        ),
        (
            "parallel agents reusing a call id",
            [
                tool(OUTER, "execute_tool", (0, 5), "call_0", &[]),
                tool(CLIENT, "execute_tool", (1, 2), "call_0", &[]),
            ],
        ),
    ];
    for (name, spans) in cases {
        let got = import(&trace(&spans).to_string());
        assert_eq!(got.report.tool_calls, 2, "{name}");
    }

    // A sub-agent between two tool spans means the inner one is its own call.
    let spans = [
        tool(OUTER, "execute_tool", (0, 5), "call_0", &[]),
        child(OUTER, span(CHAT, "invoke_agent", (1, 4), vec![])),
        child(CHAT, tool(CLIENT, "execute_tool", (2, 3), "call_0", &[])),
    ];
    assert_eq!(import(&trace(&spans).to_string()).report.tool_calls, 2);
}

#[test]
fn a_parent_cycle_of_tool_spans_terminates() {
    let spans = [
        child(CLIENT, tool(OUTER, "execute_tool", (0, 5), "c", &[])),
        child(OUTER, tool(CLIENT, "execute_tool", (0, 5), "c", &[])),
    ];
    let got = import(&trace(&spans).to_string());
    assert_eq!(got.report.tool_calls + got.report.tool_spans_merged, 2);
}
