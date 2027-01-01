//! Two records of one call that do not say the same.

#[allow(dead_code)]
mod common;

use common::*;
use serde_json::json;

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
