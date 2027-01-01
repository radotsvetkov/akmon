//! Spans of one tool execution become one call, but a distinct call, its arguments
//! or its result never disappear into another one.

#[allow(dead_code)]
mod common;

use akmon_otel::CaptureLevel;
use common::*;
use serde_json::{Value, json};

const OUTER: &str = "00000000000000e1";
const SECOND: &str = "00000000000000e2";
const THIRD: &str = "00000000000000e3";

/// What one tool span records; empty fields are left out.
#[derive(Clone, Copy, Default)]
struct Tool {
    call_id: &'static str,
    args: &'static str,
    result: &'static str,
    mcp: bool,
    failed: bool,
}

fn tool(id: &str, seconds: (u64, u64), facts: Tool) -> Value {
    let mut attrs = vec![s("gen_ai.tool.name", "search")];
    for (key, value) in [
        ("gen_ai.tool.call.id", facts.call_id),
        ("gen_ai.tool.call.arguments", facts.args),
        ("gen_ai.tool.call.result", facts.result),
        ("mcp.method.name", if facts.mcp { "tools/call" } else { "" }),
        ("error.type", if facts.failed { "timeout" } else { "" }),
    ] {
        if !value.is_empty() {
            attrs.push(s(key, value));
        }
    }
    span(id, "execute_tool", seconds, attrs)
}

fn bare() -> Tool {
    Tool::default()
}

fn full(call_id: &'static str, args: &'static str, result: &'static str) -> Tool {
    Tool {
        call_id,
        args,
        result,
        ..bare()
    }
}

#[test]
fn several_executions_under_one_wrapper_span_stay_separate() {
    let mcp = |facts: Tool| Tool { mcp: true, ..facts };
    let cases = [
        ("call ids", full("c2", "Q2", "R2"), full("c3", "Q3", "R3")),
        ("no ids", full("", "Q2", "R2"), full("", "Q3", "R3")),
        (
            "mcp",
            mcp(full("c2", "Q2", "R2")),
            mcp(full("c3", "Q3", "R3")),
        ),
        (
            "one without id",
            full("", "Q2", "R2"),
            full("c3", "Q3", "R3"),
        ),
    ];
    for (name, second, third) in cases {
        let got = import(
            &trace(&[
                tool(OUTER, (0, 9), bare()),
                child(OUTER, tool(SECOND, (1, 2), second)),
                child(OUTER, tool(THIRD, (3, 4), third)),
            ])
            .to_string(),
        );
        assert_eq!(got.report.tool_calls, 3, "{name}");
        let objects = got.tool_objects();
        assert_eq!(objects[1], (json!("Q2"), json!("R2")), "{name}");
        assert_eq!(objects[2], (json!("Q3"), json!("R3")), "{name}");
        // The relation between the calls is in the signed config.
        let calls = &got.config()["calls"];
        assert!(calls[0].get("enclosing_tool_span_id").is_none(), "{name}");
        assert_eq!(calls[1]["enclosing_tool_span_id"], OUTER, "{name}");
        assert_eq!(calls[2]["enclosing_tool_span_id"], OUTER, "{name}");
    }
}

#[test]
fn a_failed_attempt_and_its_retry_are_not_one_failed_call() {
    let failed = Tool {
        failed: true,
        ..full("c1", "Q", "")
    };
    // Both attempts have spans of their own.
    let got = import(
        &trace(&[
            tool(OUTER, (0, 9), full("c1", "Q", "R")),
            child(OUTER, tool(SECOND, (1, 2), failed)),
            child(OUTER, tool(THIRD, (3, 4), full("c1", "Q", "R"))),
        ])
        .to_string(),
    );
    // The successful attempt is the outer call; the failed one is a call of its own.
    assert_eq!((got.report.tool_calls, got.report.failed_calls), (2, 1));
    assert_eq!(got.tool_objects()[0], (json!("Q"), json!("R")));
    assert_eq!(got.tool_objects()[1].1["result"], Value::Null);
    assert_eq!(got.config()["calls"][0]["merged_span_ids"], json!([THIRD]));

    // Under a span that recorded nothing itself, both attempts stay apart.
    let got = import(
        &trace(&[
            tool(OUTER, (0, 9), full("c1", "", "")),
            child(OUTER, tool(SECOND, (1, 2), failed)),
            child(OUTER, tool(THIRD, (3, 4), full("c1", "Q", "R"))),
        ])
        .to_string(),
    );
    assert_eq!((got.report.tool_calls, got.report.failed_calls), (3, 1));
    assert_eq!(got.tool_objects()[2], (json!("Q"), json!("R")));

    // Only the failed attempt has one.
    let got = import(
        &trace(&[
            tool(OUTER, (0, 9), full("c1", "Q", "R")),
            child(OUTER, tool(SECOND, (1, 2), failed)),
        ])
        .to_string(),
    );
    assert_eq!((got.report.tool_calls, got.report.failed_calls), (2, 1));
    assert_eq!(got.tool_objects()[0].1, "R");
}

#[test]
fn contradicting_values_keep_nested_spans_apart() {
    for (name, outer, inner) in [
        (
            "arguments",
            full("c1", "{\"q\":1}", ""),
            full("c1", "{\"q\":2}", ""),
        ),
        ("results", full("c1", "", "R1"), full("c1", "", "R2")),
    ] {
        let spans = [
            tool(OUTER, (0, 5), outer),
            child(OUTER, tool(SECOND, (1, 2), inner)),
        ];
        let got = import(&trace(&spans).to_string());
        assert_eq!(got.report.tool_calls, 2, "{name}");
    }

    // A bare span in the middle does not hide that the outermost one differs.
    let got = import(
        &trace(&[
            tool(OUTER, (0, 9), full("", "Q1", "")),
            child(OUTER, tool(SECOND, (1, 8), bare())),
            child(SECOND, tool(THIRD, (2, 7), full("", "Q2", "R2"))),
        ])
        .to_string(),
    );
    assert_eq!(got.report.tool_calls, 2);
    assert_eq!(got.tool_objects()[1], (json!("Q2"), json!("R2")));
}

#[test]
fn client_and_server_spans_with_one_parent_are_still_one_call() {
    let mcp = |args, result| Tool {
        mcp: true,
        ..full("c1", args, result)
    };
    for server_parent in [OUTER, ""] {
        let got = import(
            &trace(&[
                tool(OUTER, (0, 9), full("c1", "Q", "")),
                child(OUTER, tool(SECOND, (1, 8), mcp("Q", ""))),
                child(server_parent, tool(THIRD, (2, 7), mcp("", "R"))),
            ])
            .to_string(),
        );
        assert_eq!(got.report.tool_calls, 1, "parent {server_parent:?}");
        assert_eq!(got.tool_objects(), [(json!("Q"), json!("R"))]);
        assert_eq!(got.report.capture_level, CaptureLevel::Full);
    }
}

#[test]
fn a_cut_off_copy_does_not_split_or_replace_the_whole_value() {
    let whole = "{\"path\":\"/etc/passwd\"}";
    let got = import(
        &trace(&[
            tool(OUTER, (0, 9), full("c1", "{\"path\":\"/etc/pas", "")),
            child(OUTER, tool(SECOND, (1, 2), full("c1", whole, "R"))),
        ])
        .to_string(),
    );
    assert_eq!(got.report.tool_calls, 1);
    assert_eq!(got.tool_objects()[0].0, json!({"path": "/etc/passwd"}));
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
    assert_eq!(got.report.unparseable_content_slots, 0);
}

#[test]
fn cut_off_tool_json_is_kept_but_not_captured() {
    let (args, result) = ("{\"path\":\"/etc/pas", "[{\"type\":\"te");
    for failed in [false, true] {
        let facts = Tool {
            failed,
            ..full("c1", args, result)
        };
        let got = import(&trace(&[tool(OUTER, (0, 1), facts)]).to_string());
        assert_eq!(got.report.capture_level, CaptureLevel::Structural);
        assert_eq!(got.slots(), (0, 2));
        assert_eq!(got.report.unparseable_content_slots, 2);
        assert!(got.notices().contains("truncated"), "{}", got.notices());
        let (input, output) = got.tool_objects().remove(0);
        assert_eq!(input, args);
        if failed {
            assert_eq!(output["result"], result);
            assert_eq!(output["capture_level"], "partial");
        } else {
            assert_eq!(output, result);
        }
    }
    // Several JSON documents, and text that only starts like JSON, are complete.
    let complete = full("c1", "{\"a\":1}\n{\"a\":2}", "[1] first, [2] second");
    let got = import(&trace(&[tool(OUTER, (0, 1), complete)]).to_string());
    assert_eq!(got.report.capture_level, CaptureLevel::Full);
}

/// Three tool spans in every nesting, with every mix of call ids and recorded values.
/// However they are grouped, each call id, argument and result must be in the session.
#[test]
fn no_grouping_loses_a_recorded_value() {
    const IDS: [&str; 3] = [OUTER, SECOND, THIRD];
    const ARGS: [&str; 3] = ["ARGS0", "ARGS1", "ARGS2"];
    const RESULTS: [&str; 3] = ["RESULT0", "RESULT1", "RESULT2"];
    let call_ids = ["", "CALL-A", "CALL-B"];
    let times = [(0, 9), (1, 8), (2, 7)];
    let mut cases = 0;
    for shape in 0..3 * 27 * 64_usize {
        let (parents, rest) = (shape % 3, shape / 3);
        let (ids, recorded) = (rest % 27, rest / 27);
        let pick = |i: usize| call_ids[ids / 3_usize.pow(u32::try_from(i).expect("small")) % 3];
        let spans: Vec<Value> = (0..3)
            .map(|i| {
                let keep = |bit: usize, text| if recorded >> bit & 1 == 1 { text } else { "" };
                let facts = Tool {
                    mcp: true,
                    ..full(pick(i), keep(i, ARGS[i]), keep(i + 3, RESULTS[i]))
                };
                // A chain, two siblings, or a last span without a parent.
                let parent = match (i, parents) {
                    (0, _) | (2, 2) => "",
                    (2, 0) => SECOND,
                    _ => OUTER,
                };
                child(parent, tool(IDS[i], times[i], facts))
            })
            .collect();
        let input = trace(&spans).to_string();
        let got = import(&input);
        let mut stored = got.config().to_string();
        for (args, result) in got.tool_objects() {
            stored.push_str(&format!("{args}{result}"));
        }
        for mark in ARGS
            .iter()
            .chain(&RESULTS)
            .chain(&call_ids[1..])
            .chain(&IDS)
        {
            assert!(
                !input.contains(mark) || stored.contains(mark),
                "case {shape}: {mark} is gone"
            );
        }
        let spans = got.report.tool_calls + got.report.tool_spans_merged;
        assert_eq!(spans, 3, "case {shape}");
        cases += 1;
    }
    assert_eq!(cases, 5184);
}
