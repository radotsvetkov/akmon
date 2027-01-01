//! Legacy message events (<= v1.36): whatever shape a body has, its content is sealed
//! or its slot does not count as captured.

#[allow(dead_code)]
mod common;

use akmon_otel::CaptureLevel;
use common::*;
use serde_json::{Value, json};

/// A chat span whose messages arrive as log records.
fn with_bodies(records: &[(&str, Vec<Value>, Value)]) -> Imported {
    let records: Vec<Value> = records
        .iter()
        .map(|(name, attributes, body)| {
            json!({"traceId": TRACE, "spanId": "c1", "eventName": name,
                "attributes": attributes, "body": any(body)})
        })
        .collect();
    let chat = span("c1", "chat", (0, 1), vec![]);
    import(&format!("{}\n{}", trace(&[chat]), logs(&records)))
}

/// A chat span with a user question and one `gen_ai.choice` event.
fn with_choice(attributes: Vec<Value>) -> Imported {
    let user = event("gen_ai.user.message", vec![s("content", "q")]);
    let choice = event("gen_ai.choice", attributes);
    let chat = with_events(span("c1", "chat", (0, 1), vec![]), vec![user, choice]);
    import(&trace(&[chat]).to_string())
}

#[test]
fn a_json_body_that_is_the_content_is_kept_whole() {
    let choice = || ("gen_ai.choice", vec![], json!({"message": "a"}));
    for result in [
        json!({"temp": "LOST20"}),
        json!({"message": "not found"}),
        json!({"id": 7, "temp": 20}),
    ] {
        for body in [json!(result.to_string()), result.clone()] {
            let got = with_bodies(&[
                ("gen_ai.user.message", vec![], json!("q")),
                ("gen_ai.tool.message", vec![s("id", "c1")], body),
                choice(),
            ]);
            assert_eq!(got.report.capture_level, CaptureLevel::Full, "{result}");
            assert_eq!(
                got.provider_objects()[0].0["input_messages"][1]["parts"],
                json!([{"type": "tool_call_response", "id": "c1", "response": result}])
            );
        }
    }
    let question = json!({"question": "LOSTQ"});
    for body in [json!(question.to_string()), question.clone()] {
        let got = with_bodies(&[("gen_ai.user.message", vec![], body.clone()), choice()]);
        assert_eq!(got.report.capture_level, CaptureLevel::Full);
        assert_eq!(
            got.provider_objects()[0].0["input_messages"][0]["parts"],
            json!([{"type": "text", "content": body}])
        );
    }
}

#[test]
fn a_choice_message_of_any_shape_keeps_the_answer() {
    // A structured-output answer is plain text that happens to be JSON.
    let answer = r#"{"city":"PARIS"}"#;
    let got = with_choice(vec![s("message", answer)]);
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(
        got.provider_objects()[0].1,
        json!([message("assistant", answer)])
    );

    // The structured message form, nested in a legacy event.
    let structured = message("assistant", "PARTSANS");
    for choice in [
        a("message", &structured),
        s("message", &structured.to_string()),
    ] {
        let got = with_choice(vec![choice]);
        assert_eq!(got.report.capture_level, CaptureLevel::Full);
        assert_eq!(got.provider_objects()[0].1, json!([structured]));
    }

    // An object nobody understands is sealed, and says so.
    let got = with_choice(vec![a("message", &json!({"city": "PARIS"}))]);
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
    assert_eq!(got.report.unparseable_content_slots, 1);
    assert!(got.provider_objects()[0].1.to_string().contains("PARIS"));

    // An empty nested message does not hide flat content.
    let got = with_choice(vec![
        a("message", &json!({"role": "assistant"})),
        s("content", "FLAT"),
    ]);
    assert_eq!(
        got.provider_objects()[0].1,
        json!([message("assistant", "FLAT")])
    );
}

#[test]
fn a_tool_call_of_an_unknown_shape_keeps_its_input() {
    let calls = json!([{"id": "1", "name": "t", "input": {"q": "ANTHROPIC"}}]);
    let got = with_choice(vec![a("tool_calls", &calls)]);
    let part = &got.provider_objects()[0].1[0]["parts"][0];
    assert_eq!(part["name"], "t");
    assert_eq!(part["raw"], calls[0]);
}

#[test]
fn cut_off_legacy_json_is_not_captured() {
    let tool = event("gen_ai.tool.message", vec![s("content", "[{\"type\":\"te")]);
    let chat = with_events(
        span("c1", "chat", (0, 1), vec![]),
        vec![tool, event("gen_ai.choice", vec![s("message", "a")])],
    );
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Partial);
    assert_eq!(got.report.unparseable_content_slots, 1);
}

#[test]
fn a_history_recorded_without_content_is_structural() {
    let call = json!([{"id": "call_1", "type": "function", "function": {"name": "t"}}]);
    let events = vec![
        event("gen_ai.user.message", vec![]),
        event("gen_ai.assistant.message", vec![a("tool_calls", &call)]),
        event("gen_ai.tool.message", vec![s("id", "call_1")]),
        event("gen_ai.choice", vec![s("finish_reason", "stop")]),
    ];
    let chat = with_events(span("c1", "chat", (0, 1), vec![]), events);
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Structural);
    assert_eq!(got.slots(), (0, 2));
    assert!(got.notices().is_empty(), "{}", got.notices());
    // What was recorded is still there: the call and which call was answered.
    let request = got.provider_objects()[0].0.to_string();
    assert_eq!(request.matches("call_1").count(), 2, "{request}");

    // With arguments the same history holds content.
    let call = json!([{"id": "1", "function": {"name": "t", "arguments": "{}"}}]);
    let chat = with_events(
        span("c1", "chat", (0, 1), vec![]),
        vec![event(
            "gen_ai.assistant.message",
            vec![a("tool_calls", &call)],
        )],
    );
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.slots(), (1, 2));
}

#[test]
fn text_that_looks_like_a_number_is_not_rewritten() {
    let mut attrs = qa("q", "a");
    attrs.push(s("gen_ai.system_instructions", "1.10"));
    let got = import(&trace(&[span("c1", "chat", (0, 1), attrs)]).to_string());
    assert_eq!(got.provider_objects()[0].0["system_instructions"], "1.10");
}
