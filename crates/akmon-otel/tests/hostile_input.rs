//! Traces that are built to mislead about what was captured, or to keep the importer busy.

#[allow(dead_code)]
mod common;

use std::time::{Duration, Instant};

use akmon_otel::CaptureLevel;
use common::*;
use serde_json::{Value, json};

// ------------------------------------------------ messages without content ----

fn level_of(input: &Value, output: &Value) -> (CaptureLevel, String) {
    let got = import(
        &trace(&[span(
            "00000000000000c1",
            "chat",
            (0, 1),
            vec![
                s("gen_ai.input.messages", &input.to_string()),
                s("gen_ai.output.messages", &output.to_string()),
            ],
        )])
        .to_string(),
    );
    (got.report.capture_level, got.notices())
}

#[test]
fn a_message_without_its_content_lowers_the_level() {
    let whole = json!([message("user", "q")]);
    let answer = json!([message("assistant", "a")]);
    assert_eq!(level_of(&whole, &answer).0, CaptureLevel::Full);

    for stripped in [
        json!({"role": "user", "parts": []}),
        json!({"role": "user", "parts": [{"type": "text"}]}),
        json!({"role": "user", "parts": [{"type": "text", "content": null}]}),
        json!({"role": "user", "parts": [{"type": "text", "content": "q"}, {"type": "text"}]}),
        json!({"role": "user"}),
        json!({"role": "tool", "parts": [{"type": "tool_call_response", "id": "1"}]}),
        json!({"role": "tool", "parts": [{"type": "tool_call_response", "id": "1", "response": null}]}),
        json!({"role": "user", "parts": [{"type": "text", "content": "q"}, {"type": "text", "content": {}}]}),
        json!({"role": "user", "parts": [{"type": "text", "content": []}]}),
        json!({"role": "user", "parts": [null]}),
        json!({"role": "user", "parts": [], "timestamp": "2026-01-01T00:00:00Z"}),
        json!({"role": "user", "content": null}),
        json!({"role": "user", "content": []}),
        json!({"role": "user", "content": {}}),
        json!({"role": "user", "content": [{"type": "text"}]}),
        json!({"role": "user", "content": [{"type": "text", "text": "q"}, {"type": "text"}]}),
        json!({"role": "user", "content": "[{\"type\": \"text\"}]"}),
        json!({"role": "user", "content": null, "source": "web"}),
        json!({"role": "user", "name": "bob"}),
        json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "1"}]}),
        json!({"role": "assistant", "id": "msg_1", "content": null, "tool_calls": []}),
        json!({"role": "tool", "tool_call_id": "1", "name": "t", "content": null}),
    ] {
        let input = json!([message("user", "q"), stripped]);
        let (level, notices) = level_of(&input, &answer);
        assert_eq!(level, CaptureLevel::Partial, "{stripped}");
        assert!(
            notices.contains("lowered from full to partial"),
            "{notices}"
        );

        let output = json!([message("assistant", "a"), stripped]);
        assert_eq!(
            level_of(&whole, &output).0,
            CaptureLevel::Partial,
            "{stripped}"
        );
    }
}

#[test]
fn recorded_empty_text_and_bare_tool_calls_are_content() {
    for message in [
        json!({"role": "user", "parts": [{"type": "text", "content": ""}]}),
        json!({"role": "assistant", "parts": [{"type": "tool_call", "id": "1", "name": "t"}]}),
        json!({"role": "tool", "parts": [{"type": "tool_call_response", "id": "1", "response": ""}]}),
        json!({"role": "tool", "parts": [{"type": "tool_call_response", "id": "1", "response": []}]}),
        json!({"role": "user", "content": ""}),
        json!({"role": "user", "content": [{"type": "text", "text": ""}]}),
        json!({"role": "user", "content": [{"text": "q"}, {"image": {"format": "png"}}]}),
        json!({"role": "user", "content": "[see the note]"}),
        json!({"role": "assistant", "content": null, "tool_calls": [{"id": "1", "function": {"name": "t"}}]}),
        json!({"role": "assistant", "content": null, "refusal": "no"}),
        json!({"role": "tool", "tool_call_id": "1", "content": "[]"}),
        json!({"role": "tool", "tool_call_id": "1", "content": []}),
        json!({"role": "tool", "tool_call_id": "1", "content": {}}),
        json!({"role": "tool", "tool_call_id": "1", "content": [{"id": 3}]}),
    ] {
        let input = json!([common::message("user", "q"), message]);
        let (level, _) = level_of(&input, &json!([common::message("assistant", "a")]));
        assert_eq!(level, CaptureLevel::Full, "{message}");
    }
}

/// The capture level of a call with a complete exchange and one more message event.
fn level_with_event(name: &str, attributes: Vec<Value>) -> CaptureLevel {
    let events = vec![
        event("gen_ai.user.message", vec![s("content", "q")]),
        event(name, attributes),
        event(
            "gen_ai.choice",
            vec![s("message", r#"{"role":"assistant","content":"a"}"#)],
        ),
    ];
    let span = with_events(span("00000000000000c1", "chat", (0, 1), vec![]), events);
    import(&trace(&[span]).to_string()).report.capture_level
}

#[test]
fn a_message_event_without_its_content_lowers_the_level() {
    let (user, tool, choice) = (
        "gen_ai.user.message",
        "gen_ai.tool.message",
        "gen_ai.choice",
    );
    for (name, attributes) in [
        (user, vec![]),
        (user, vec![s("content", r#"[{"type":"text"}]"#)]),
        (user, vec![a("content", &json!([{"type": "text"}]))]),
        (user, vec![s("content", "[]")]),
        (user, vec![a("content", &json!([]))]),
        (user, vec![a("content", &Value::Null)]),
        (
            user,
            vec![s(
                "content",
                r#"[{"type":"text","text":"q"},{"type":"text"}]"#,
            )],
        ),
        (tool, vec![s("id", "1"), a("content", &Value::Null)]),
        (
            choice,
            vec![
                a("index", &json!(1)),
                s("message", r#"{"role":"assistant","id":"m","content":null}"#),
            ],
        ),
        (
            choice,
            vec![
                a("index", &json!(1)),
                s("message", r#"{"content":[{"type":"text"}]}"#),
            ],
        ),
    ] {
        let level = level_with_event(name, attributes.clone());
        assert_eq!(level, CaptureLevel::Partial, "{name} {attributes:?}");
    }
    for (name, attributes) in [
        (user, vec![s("content", "")]),
        (user, vec![s("content", "[see the note]")]),
        (tool, vec![s("id", "1"), s("content", "[]")]),
        (tool, vec![s("id", "1"), s("content", r#"[{"id":3}]"#)]),
        (
            choice,
            vec![a("index", &json!(1)), s("message", r#"{"verdict":"yes"}"#)],
        ),
    ] {
        let level = level_with_event(name, attributes.clone());
        assert_eq!(level, CaptureLevel::Full, "{name} {attributes:?}");
    }
}

// --------------------------------------------------------- repeated content ----

/// Copies of one content value. Comparing every copy with every other one took minutes.
const COPIES: usize = 60_000;
/// Far above what a linear import takes, even in a slow debug build.
const LIMIT: Duration = Duration::from_secs(60);

fn assert_bounded(name: &str, trace: &Value) {
    let text = trace.to_string();
    let start = Instant::now();
    let got = import(&text);
    let took = start.elapsed();
    assert!(took < LIMIT, "{name} took {took:?}");
    assert!(got.report.content_variants_omitted > 0, "{name}");
    assert_eq!(got.report.capture_level, CaptureLevel::Partial, "{name}");
}

#[test]
fn a_repeated_content_attribute_is_imported_in_linear_time() {
    let mut attributes = qa("q", "a");
    attributes.extend((0..COPIES).map(|i| {
        a(
            "gen_ai.input.messages",
            &json!([message("user", &format!("z{i}"))]),
        )
    }));
    let span = span("00000000000000c1", "chat", (0, 1), attributes);
    assert_bounded("attributes", &trace(&[span]));
}

#[test]
fn repeated_cut_off_details_events_are_imported_in_linear_time() {
    let events = (0..COPIES)
        .map(|i| {
            let cut =
                format!("[{{\"role\":\"user\",\"parts\":[{{\"type\":\"text\",\"content\":\"{i}");
            event(
                "gen_ai.client.inference.operation.details",
                vec![s("gen_ai.input.messages", &cut)],
            )
        })
        .collect();
    let span = with_events(
        span("00000000000000c1", "chat", (0, 1), qa("q", "a")),
        events,
    );
    assert_bounded("details events", &trace(&[span]));
}

#[test]
fn many_different_message_events_are_imported_in_linear_time() {
    let events = (0..COPIES)
        .map(|i| event("gen_ai.user.message", vec![s("content", &format!("m{i}"))]))
        .collect();
    let span = with_events(
        span("00000000000000c1", "chat", (0, 1), qa("q", "a")),
        events,
    );
    assert_bounded("message events", &trace(&[span]));
}
