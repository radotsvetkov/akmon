//! `akmon otel import` and `akmon seal` must say when a trace is incomplete.

use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

#[allow(dead_code)]
mod common;
use common::*;

fn attr(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

/// A span of one trace with captured input and output messages.
fn span(id: &str, parent: &str, op: &str) -> Value {
    let messages = |role: &str| {
        json!([{"role": role, "parts": [{"type": "text", "content": "hi"}]}]).to_string()
    };
    json!({
        "traceId": "4bf92f3577b34da6a3ce929d0e0e4736", "spanId": id, "parentSpanId": parent,
        "startTimeUnixNano": "1748000000000000000", "endTimeUnixNano": "1748000001000000000",
        "attributes": [
            attr("gen_ai.operation.name", op),
            attr("gen_ai.input.messages", &messages("user")),
            attr("gen_ai.output.messages", &messages("assistant")),
        ]
    })
}

fn document(span: &Value) -> String {
    json!({"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]}).to_string()
}

fn write(contents: &str) -> (TempDir, String) {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("trace.json");
    std::fs::write(&path, contents).expect("write trace");
    let path = path.display().to_string();
    (dir, path)
}

fn import(dir: &TempDir, trace: &str, extra: &[&str]) -> Output {
    Command::new(akmon_bin_path())
        .args(["otel", "import", trace, "--journal"])
        .arg(dir.path().join("journal"))
        .args(extra)
        .output()
        .expect("run otel import")
}

#[test]
fn t_cut_off_trace_warns_on_import_and_on_seal() {
    let chat = span("00f067aa0ba902b7", "1a2b3c4d5e6f7081", "chat");
    let (dir, trace) = write(&document(&chat));
    let out = import(&dir, &trace, &[]);
    assert_eq!(out.status.code(), Some(0));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("warning: 1 span(s) name a parent"), "{err}");
    // stdout stays the bare session id for scripts.
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 1);

    let key = dir.path().join("k.pk8");
    std::fs::write(&key, akmon_bundle::generate_pkcs8().expect("keygen")).expect("write key");
    let out = Command::new(akmon_bin_path())
        .args(["seal", &trace, "--key"])
        .arg(&key)
        .arg("--output")
        .arg(dir.path().join("out.akmon"))
        .output()
        .expect("run seal");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("warning: 1 span(s) name a parent"), "{err}");
}

#[test]
fn t_json_lines_trace_is_merged() {
    let chat = span("00f067aa0ba902b7", "1a2b3c4d5e6f7081", "chat");
    let agent = span("1a2b3c4d5e6f7081", "", "invoke_agent");
    let (dir, trace) = write(&format!("{}\n{}\n", document(&chat), document(&agent)));
    let out = import(&dir, &trace, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["unresolved_parent_spans"], 0);
    assert_eq!(
        report["skipped_operations"],
        json!([{"operation": "invoke_agent", "spans": 1, "with_content": 1}])
    );
    assert_eq!(report["notices"].as_array().map(Vec::len), Some(1));
}

#[test]
fn t_skipped_content_is_not_blamed_on_the_source() {
    let mut chat = span("00f067aa0ba902b7", "", "chat");
    chat["attributes"] = json!([attr("gen_ai.operation.name", "chat")]);
    let mut doc: Value = serde_json::from_str(&document(&chat)).expect("json");
    let odd = span("1a2b3c4d5e6f7081", "", "resp\u{1b}[2Jonses");
    doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array_mut()
        .expect("spans")
        .push(odd);
    let (dir, trace) = write(&doc.to_string());
    let out = import(&dir, &trace, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no message content was imported"), "{err}");
    assert!(!err.contains("NOT captured by the source"), "{err}");
    assert!(err.contains("with content that was not imported"), "{err}");
    assert!(!err.contains('\u{1b}'), "operation names must be escaped");
}

#[test]
fn t_conflicting_content_is_reported_and_sealed() {
    let mut chat = span("00f067aa0ba902b7", "", "chat");
    let other = json!([{"role": "assistant", "parts": [{"type": "text", "content": "other"}]}]);
    chat["events"] = json!([{"name": "gen_ai.client.inference.operation.details",
        "attributes": [attr("gen_ai.output.messages", &other.to_string())]}]);
    let (dir, trace) = write(&document(&chat));
    let out = import(&dir, &trace, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["content_variants_recorded"], 1);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("(content_variants)"), "{err}");
}

/// The journal holds prompts and tool output, so a loose umask must not expose it.
#[cfg(unix)]
#[test]
fn t_import_creates_an_owner_only_journal() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &std::path::Path| {
        let metadata = std::fs::metadata(path).expect("metadata");
        metadata.permissions().mode() & 0o777
    };
    let (dir, trace) = write(&document(&span("00f067aa0ba902b7", "", "chat")));
    let run = |args: &str| {
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                &format!("umask 000; exec \"$0\" otel import \"$1\" {args}"),
            ])
            .arg(akmon_bin_path())
            .arg(&trace)
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("JOURNAL", dir.path().join("named"))
            .output()
            .expect("run otel import");
        assert_eq!(status.status.code(), Some(0), "{status:?}");
    };
    run("--journal \"$JOURNAL\"");
    let named = dir.path().join("named");
    assert_eq!(mode(&named), 0o700);
    assert_eq!(mode(&named.join("journal.redb")), 0o600);

    // The default journal of an older release is tightened.
    let default = dir.path().join("state/akmon/journal");
    run("");
    assert_eq!(mode(&default), 0o700);
    std::fs::set_permissions(&default, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    run("");
    assert_eq!(mode(&default), 0o700);
    assert_eq!(mode(&default.join("journal.redb")), 0o600);
}
