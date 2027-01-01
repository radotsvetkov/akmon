//! Two records of one call that do not say the same: what the sealed one lacks is
//! recorded, also when its values occur elsewhere in the call.

#[allow(dead_code)]
mod common;

use akmon_otel::CaptureLevel;
use common::*;
use serde_json::{Value, json};

const DETAILS: &str = "gen_ai.client.inference.operation.details";

fn chat(attributes: Vec<Value>, events: Vec<Value>) -> Imported {
    let chat = with_events(span("c1", "chat", (0, 1), attributes), events);
    import(&trace(&[chat]).to_string())
}

fn chat_with_records(records: &[(&str, Vec<Value>, Value)]) -> Imported {
    let records: Vec<Value> = records
        .iter()
        .map(|(name, attributes, body)| {
            json!({"traceId": TRACE, "spanId": "c1", "eventName": name,
                "attributes": attributes, "body": body})
        })
        .collect();
    let chat = span("c1", "chat", (0, 1), vec![]);
    import(&format!("{}\n{}", trace(&[chat]), logs(&records)))
}

fn calls(arguments: &Value) -> Value {
    json!([{"id": "1", "type": "function",
        "function": {"name": "transfer", "arguments": arguments.to_string()}}])
}

fn answer_with_call(arguments: &Value) -> Vec<Value> {
    let output = json!([{"role": "assistant", "parts": [
        {"type": "tool_call", "id": "1", "name": "transfer", "arguments": arguments}]}]);
    let input = json!([message("user", "q")]);
    vec![
        a("gen_ai.input.messages", &input),
        a("gen_ai.output.messages", &output),
    ]
}

/// The recorded variants as (source, value text).
fn variants(got: &Imported) -> Vec<(String, String)> {
    let config = got.config();
    let list = config["content_variants"].as_array();
    list.map_or_else(Vec::new, |list| {
        list.iter()
            .map(|v| {
                let source = v["source"].as_str().expect("source").to_owned();
                (source, v["value"].to_string())
            })
            .collect()
    })
}

#[test]
fn a_tool_call_with_swapped_arguments_is_recorded() {
    let sealed = json!({"from": "ACC1", "to": "ACC2"});
    for other in [
        json!({"from": "ACC2", "to": "ACC1"}),
        json!({"to": "ACC1", "from": "ACC2"}),
        // The same values under other names, and information only in the names.
        json!({"PAYEE": "ACC1", "PAYER": "ACC2"}),
        json!({"from": "ACC1", "to": "ACC2", "DRYRUN": null}),
        json!({"from": "ACC1", "to": "ACC2", "FORCE": {}}),
        json!({"DROPTABLE": {}}),
    ] {
        let choice = event("gen_ai.choice", vec![a("tool_calls", &calls(&other))]);
        let got = chat(answer_with_call(&sealed), vec![choice]);
        assert_eq!(got.report.content_variants_recorded, 1, "{other}");
        let (source, value) = &variants(&got)[0];
        assert_eq!(source, "gen_ai.choice");
        for key in other.as_object().expect("object").keys() {
            assert!(value.contains(key), "{key} in {value}");
        }

        let got = chat(
            answer_with_call(&sealed),
            vec![event(DETAILS, answer_with_call(&other))],
        );
        assert_eq!(variants(&got).len(), 1, "{other}");
    }
    // The same call in the other form is no contradiction.
    let choice = event("gen_ai.choice", vec![a("tool_calls", &calls(&sealed))]);
    let got = chat(answer_with_call(&sealed), vec![choice]);
    assert!(variants(&got).is_empty());
    assert!(got.notices().is_empty(), "{}", got.notices());
}

#[test]
fn an_answer_that_repeats_an_earlier_turn_still_contradicts_the_sealed_answer() {
    let history = json!([
        message("user", "first"),
        message("assistant", "APPROVE"),
        message("user", "second")
    ]);
    let attributes = || {
        vec![
            a("gen_ai.input.messages", &history),
            a(
                "gen_ai.output.messages",
                &json!([message("assistant", "DENY")]),
            ),
        ]
    };
    for other in [
        event("gen_ai.choice", vec![s("message", "APPROVE")]),
        event("gen_ai.choice", vec![s("content", "second")]),
        event("gen_ai.assistant.message", vec![s("content", "APPROVE")]),
        event(
            DETAILS,
            vec![a(
                "gen_ai.output.messages",
                &json!([message("assistant", "APPROVE")]),
            )],
        ),
    ] {
        let got = chat(attributes(), vec![other.clone()]);
        assert_eq!(variants(&got).len(), 1, "{other}");
        assert!(got.notices().contains("content_variants"));
    }
    // A whole history repeated as events, in its order, is covered; out of it, not.
    let user = |text: &str| event("gen_ai.user.message", vec![s("content", text)]);
    let assistant = event("gen_ai.assistant.message", vec![s("content", "APPROVE")]);
    let choice = event("gen_ai.choice", vec![s("message", "DENY")]);
    let same = vec![
        user("first"),
        assistant.clone(),
        user("second"),
        choice.clone(),
    ];
    let got = chat(attributes(), same);
    assert!(variants(&got).is_empty(), "{:?}", variants(&got));
    let swapped = vec![user("second"), assistant, user("first"), choice];
    assert!(!variants(&chat(attributes(), swapped)).is_empty());
}

#[test]
fn messages_that_differ_only_in_role_or_number_are_recorded() {
    for input in [
        json!([message("system", "q")]),
        json!([message("user", "q"), message("user", "q")]),
    ] {
        let details = event(DETAILS, vec![a("gen_ai.input.messages", &input)]);
        let got = chat(qa("q", "a"), vec![details]);
        assert_eq!(variants(&got).len(), 1, "{input}");
    }
    // A second answer that says the same as the first is an answer of its own.
    let choice = || event("gen_ai.choice", vec![s("message", "a")]);
    let got = chat(qa("q", "a"), vec![choice(), choice()]);
    assert_eq!(variants(&got).len(), 1);
}

#[test]
fn content_without_a_slot_is_recorded_even_if_only_its_keys_say_something() {
    let value = json!({"DROPTABLE": {}, "LOSTKEY": null});
    let details = event(DETAILS, vec![a("gen_ai.tool.call.arguments", &value)]);
    let got = chat(qa("q", "a"), vec![details]);
    let variants = variants(&got);
    assert_eq!(variants.len(), 1);
    assert!(variants[0].1.contains("DROPTABLE") && variants[0].1.contains("LOSTKEY"));
}

#[test]
fn a_json_tool_result_is_the_response_and_not_event_metadata() {
    let user = || ("gen_ai.user.message", vec![], any(&json!("q")));
    let choice = || ("gen_ai.choice", vec![], any(&json!({"message": "a"})));
    let text = |v: &Value| json!({"stringValue": v.to_string()});
    let id = || vec![s("id", "c1")];
    let created = json!({"id": "ord_991"});
    let admin = json!({"role": "admin"});
    let user_role = json!({"role": "user"});
    for (attributes, body, result, call) in [
        (vec![], text(&created), &created, None),
        (id(), text(&created), &created, Some("c1")),
        (id(), any(&created), &created, Some("c1")),
        (vec![], text(&admin), &admin, None),
        (vec![], any(&admin), &admin, None),
        (vec![], text(&user_role), &user_role, None),
        (id(), text(&json!({})), &json!({}), Some("c1")),
    ] {
        let case = format!("{attributes:?} {body}");
        let tool = ("gen_ai.tool.message", attributes, body);
        let got = chat_with_records(&[user(), tool, choice()]);
        assert_eq!(got.report.capture_level, CaptureLevel::Full, "{case}");
        let part = &got.provider_objects()[0].0["input_messages"][1]["parts"][0];
        assert_eq!(part["response"], *result, "{case}");
        assert_eq!(part.get("id").and_then(Value::as_str), call, "{case}");
        assert!(variants(&got).is_empty(), "{case}");
    }

    // A structured answer.
    for body in [text(&admin), any(&admin)] {
        let got = chat_with_records(&[user(), ("gen_ai.choice", vec![], body)]);
        assert_eq!(got.report.capture_level, CaptureLevel::Full);
        let answer = got.provider_objects()[0].1[0]["parts"][0]["content"].to_string();
        assert!(answer.contains("admin"), "{answer}");
    }
    for nested in [s("message", &admin.to_string()), a("message", &admin)] {
        let got = chat(vec![], vec![event("gen_ai.choice", vec![nested])]);
        let answer = got.provider_objects()[0].1.to_string();
        assert!(answer.contains("admin"), "{answer}");
    }
}

#[test]
fn a_message_recorded_without_its_content_lowers_full() {
    let user = || ("gen_ai.user.message", vec![], any(&json!("q")));
    let choice = || ("gen_ai.choice", vec![], any(&json!({"message": "a"})));
    for body in [
        any(&json!({"id": "call_1"})),
        any(&json!({"role": "tool", "id": "call_1"})),
        json!({"stringValue": r#"{"role":"tool","id":"call_1"}"#}),
    ] {
        let tool = ("gen_ai.tool.message", vec![], body.clone());
        let got = chat_with_records(&[user(), tool, choice()]);
        let part = &got.provider_objects()[0].0["input_messages"][1]["parts"][0];
        assert_eq!(part["id"], "call_1", "{body}");
        assert!(part.get("response").is_none(), "{body}");
        assert_eq!(got.report.capture_level, CaptureLevel::Partial, "{body}");
        assert!(got.notices().contains("other content is missing"));
    }
    // Recorded, but empty: nothing is missing.
    let tool = (
        "gen_ai.tool.message",
        vec![],
        any(&json!({"id": "1", "content": ""})),
    );
    let got = chat_with_records(&[user(), tool, choice()]);
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
}

#[test]
fn every_failure_message_of_a_merged_tool_call_is_recorded() {
    let tool = |id: &str, seconds, reason: &str| {
        let attributes = vec![
            s("gen_ai.tool.name", "t"),
            s("gen_ai.tool.call.id", "c"),
            s("gen_ai.tool.call.arguments", "x"),
            s("gen_ai.tool.call.result", "y"),
        ];
        let mut span = span(id, "execute_tool", seconds, attributes);
        span["status"] = json!({"code": 2, "message": reason});
        span
    };
    let both = |inner: &str| {
        import(
            &trace(&[
                tool("e1", (0, 3), "tool failed"),
                child("e1", tool("e2", (1, 2), inner)),
            ])
            .to_string(),
        )
    };
    let got = both("disk full");
    assert_eq!(got.report.tool_calls, 1);
    assert_eq!(got.tool_objects()[0].1["error"]["message"], "tool failed");
    assert_eq!(
        got.config()["calls"][0]["status_messages"],
        json!([{"span_id": "e2", "message": "disk full"}])
    );
    let got = both("tool failed");
    assert!(got.config()["calls"][0].get("status_messages").is_none());

    // A status message of a call that did not fail.
    let mut chat = span("c1", "chat", (0, 1), qa("q", "a"));
    chat["status"] = json!({"code": 1, "message": "served from cache"});
    let got = import(&trace(&[chat]).to_string());
    assert_eq!(got.report.failed_calls, 0);
    assert_eq!(
        got.config()["calls"][0]["status_messages"][0]["message"],
        "served from cache"
    );
}

#[test]
fn metadata_of_message_events_is_recorded_when_the_call_does_not_have_it() {
    let tool = event(
        "gen_ai.tool.message",
        vec![
            s("content", "r"),
            s("gen_ai.tool.name", "lookup"),
            s("gen_ai.tool.call.id", "call_7"),
            s("gen_ai.system", "openai"),
        ],
    );
    let choice = event(
        "gen_ai.choice",
        vec![
            s("message", "a"),
            s("finish_reason", "length"),
            s("gen_ai.response.model", "m2"),
        ],
    );
    let metadata = || {
        vec![
            s("gen_ai.provider.name", "openai"),
            s("gen_ai.response.model", "m1"),
        ]
    };
    // The response is tied to its call.
    let got = chat(metadata(), vec![tool.clone(), choice.clone()]);
    assert_eq!(
        got.provider_objects()[0].0["input_messages"][0]["parts"],
        json!([{"type": "tool_call_response", "id": "call_7", "response": "r"}])
    );
    let differing = |got: &Imported| -> Vec<(String, Value)> {
        let config = got.config();
        let list = config["calls"][0]["differing_attributes"].as_array();
        list.expect("differing")
            .iter()
            .map(|e| {
                (
                    e["key"].as_str().expect("key").to_owned(),
                    e["value"].clone(),
                )
            })
            .collect()
    };
    let name = ("gen_ai.tool.name".to_owned(), json!("lookup"));
    let model = ("gen_ai.response.model".to_owned(), json!("m2"));
    assert_eq!(differing(&got), [name.clone(), model.clone()]);
    assert!(variants(&got).is_empty());

    // Sealed from the attributes, which know nothing of the finish reason either.
    let mut attributes = metadata();
    attributes.push(a(
        "gen_ai.input.messages",
        &json!([{"role": "tool", "parts": [
            {"type": "tool_call_response", "id": "call_7", "response": "r"}]}]),
    ));
    attributes.push(a(
        "gen_ai.output.messages",
        &json!([message("assistant", "a")]),
    ));
    let got = chat(attributes, vec![tool.clone(), choice]);
    let finish = ("finish_reason".to_owned(), json!("length"));
    assert_eq!(differing(&got), [name, finish, model]);
    assert!(variants(&got).is_empty());

    // A response that contradicts the sealed one keeps its event's attributes.
    let got = chat(qa("q", "a"), vec![tool]);
    let variant = &got.config()["content_variants"][0];
    assert_eq!(variant["value"], "r");
    assert_eq!(variant["event_attributes"]["gen_ai.tool.call.id"], "call_7");
    assert_eq!(variant["event_attributes"]["gen_ai.tool.name"], "lookup");
}

#[test]
fn one_call_recorded_in_every_form_is_recorded_once_and_silently() {
    // What an SDK in compatibility mode sends: the attributes and the older events.
    let call = json!({"q": 1});
    let attributes = vec![
        s("gen_ai.provider.name", "openai"),
        s("gen_ai.system", "openai"),
        a("gen_ai.response.finish_reasons", &json!(["tool_calls"])),
        a(
            "gen_ai.system_instructions",
            &json!([{"type": "text", "content": "be brief"}]),
        ),
        a(
            "gen_ai.input.messages",
            &json!([
                message("user", "q"),
                {"role": "assistant", "parts": [{"type": "tool_call", "id": "1", "name": "t", "arguments": call}]},
                {"role": "tool", "parts": [{"type": "tool_call_response", "id": "1", "response": "r"}]}
            ]),
        ),
        a(
            "gen_ai.output.messages",
            &json!([{"role": "assistant", "finish_reason": "tool_call", "parts": [
                {"type": "text", "content": "a"},
                {"type": "tool_call", "id": "2", "name": "t", "arguments": call}]}]),
        ),
    ];
    let calls = |id: &str| json!([{"id": id, "type": "function", "function": {"name": "t", "arguments": call.to_string()}}]);
    let system = || s("gen_ai.system", "openai");
    let choice =
        json!({"role": "assistant", "content": "a", "refusal": null, "tool_calls": calls("2")});
    let events = vec![
        event(
            "gen_ai.system.message",
            vec![system(), s("content", "be brief")],
        ),
        event("gen_ai.user.message", vec![system(), s("content", "q")]),
        event(
            "gen_ai.assistant.message",
            vec![system(), a("tool_calls", &calls("1"))],
        ),
        event(
            "gen_ai.tool.message",
            vec![system(), s("id", "1"), s("content", "r")],
        ),
        event(
            "gen_ai.choice",
            vec![
                system(),
                n("index", 0),
                s("finish_reason", "tool_calls"),
                a("message", &choice),
            ],
        ),
    ];
    let got = chat(attributes, events);
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert!(got.notices().is_empty(), "{}", got.notices());
    assert!(variants(&got).is_empty());
    let entry = &got.config()["calls"][0];
    assert!(entry.get("differing_attributes").is_none(), "{entry}");
}
