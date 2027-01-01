//! Integration tests for `akmon otel import` (Item 9.1).
//!
//! Drives the real `akmon` binary end to end: a producer-agnostic OTLP/JSON
//! OpenTelemetry GenAI trace becomes an AGEF session, and (in the roundtrip test)
//! a signed, independently-verifiable AGEF bundle — all through the CLI.

use std::process::Command;

use akmon_bundle::generate_pkcs8;
use serde_json::Value;
use tempfile::tempdir;

#[allow(dead_code)]
mod common;
use common::*;

fn akmon() -> Command {
    Command::new(akmon_bin_path())
}

// FIXTURE_A: content present (full capture). Copied verbatim from
// crates/akmon-otel/src/lib.rs tests so the two stay consistent.
const FIXTURE_A: &str = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agef-demo-agent"}}]},"scopeSpans":[{"scope":{"name":"opentelemetry.instrumentation.openai_v2"},"spans":[{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7","parentSpanId":"","name":"chat gpt-4o","kind":3,"startTimeUnixNano":"1748000000000000000","endTimeUnixNano":"1748000001500000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"chat"}},{"key":"gen_ai.provider.name","value":{"stringValue":"openai"}},{"key":"gen_ai.request.model","value":{"stringValue":"gpt-4o"}},{"key":"gen_ai.response.model","value":{"stringValue":"gpt-4o-2024-08-06"}},{"key":"gen_ai.response.id","value":{"stringValue":"chatcmpl-Abc123"}},{"key":"gen_ai.conversation.id","value":{"stringValue":"conv-7f3a"}},{"key":"gen_ai.request.temperature","value":{"doubleValue":0.2}},{"key":"gen_ai.request.max_tokens","value":{"intValue":"512"}},{"key":"gen_ai.usage.input_tokens","value":{"intValue":"31"}},{"key":"gen_ai.usage.output_tokens","value":{"intValue":"19"}},{"key":"gen_ai.response.finish_reasons","value":{"arrayValue":{"values":[{"stringValue":"tool_calls"}]}}},{"key":"gen_ai.system_instructions","value":{"stringValue":"[{\"type\":\"text\",\"content\":\"You are a helpful weather assistant.\"}]"}},{"key":"gen_ai.input.messages","value":{"stringValue":"[{\"role\":\"user\",\"parts\":[{\"type\":\"text\",\"content\":\"Weather in Paris?\"}]}]"}},{"key":"gen_ai.output.messages","value":{"stringValue":"[{\"role\":\"assistant\",\"parts\":[{\"type\":\"tool_call\",\"id\":\"call_x\",\"name\":\"get_weather\",\"arguments\":{\"location\":\"Paris\"}}],\"finish_reason\":\"tool_calls\"}]"}}]},{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"1a2b3c4d5e6f7081","parentSpanId":"00f067aa0ba902b7","name":"execute_tool get_weather","kind":1,"startTimeUnixNano":"1748000001500000000","endTimeUnixNano":"1748000001800000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"execute_tool"}},{"key":"gen_ai.tool.name","value":{"stringValue":"get_weather"}},{"key":"gen_ai.tool.call.id","value":{"stringValue":"call_x"}},{"key":"gen_ai.tool.call.arguments","value":{"stringValue":"{\"location\":\"Paris\"}"}},{"key":"gen_ai.tool.call.result","value":{"stringValue":"rainy, 57F"}}]}]}]}]}"#;

// FIXTURE_B: metadata only (structural capture). Copied verbatim from
// crates/akmon-otel/src/lib.rs tests so the two stay consistent.
const FIXTURE_B: &str = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agef-demo-agent"}}]},"scopeSpans":[{"scope":{"name":"opentelemetry.instrumentation.openai_v2"},"spans":[{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7","parentSpanId":"","name":"chat gpt-4o","kind":3,"startTimeUnixNano":"1748000000000000000","endTimeUnixNano":"1748000001500000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"chat"}},{"key":"gen_ai.provider.name","value":{"stringValue":"openai"}},{"key":"gen_ai.request.model","value":{"stringValue":"gpt-4o"}},{"key":"gen_ai.response.model","value":{"stringValue":"gpt-4o-2024-08-06"}},{"key":"gen_ai.response.id","value":{"stringValue":"chatcmpl-Abc123"}},{"key":"gen_ai.conversation.id","value":{"stringValue":"conv-7f3a"}},{"key":"gen_ai.request.temperature","value":{"doubleValue":0.2}},{"key":"gen_ai.request.max_tokens","value":{"intValue":"512"}},{"key":"gen_ai.usage.input_tokens","value":{"intValue":"31"}},{"key":"gen_ai.usage.output_tokens","value":{"intValue":"19"}},{"key":"gen_ai.response.finish_reasons","value":{"arrayValue":{"values":[{"stringValue":"tool_calls"}]}}}]},{"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"1a2b3c4d5e6f7081","parentSpanId":"00f067aa0ba902b7","name":"execute_tool get_weather","kind":1,"startTimeUnixNano":"1748000001500000000","endTimeUnixNano":"1748000001800000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"execute_tool"}},{"key":"gen_ai.tool.name","value":{"stringValue":"get_weather"}},{"key":"gen_ai.tool.call.id","value":{"stringValue":"call_x"}}]}]}]}]}"#;

// Supported legacy form: a span carrying a `gen_ai.user.message` span event
// (semconv <= v1.36) with no body. It is now IMPORTED (not refused) and, because
// the event carries no real content, reports structural capture.
const FIXTURE_LEGACY: &str = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"abcd","spanId":"1111","parentSpanId":"","name":"chat","kind":3,"startTimeUnixNano":"1","endTimeUnixNano":"2","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"chat"}},{"key":"gen_ai.system","value":{"stringValue":"openai"}}],"events":[{"name":"gen_ai.user.message","timeUnixNano":"1","attributes":[]}]}]}]}]}"#;

// Unrecognized legacy form: a span carrying a legacy-shaped `gen_ai.<role>.message` event that is NOT
// one of the five supported message-event forms, which the importer must reject
// rather than silently drop (F8).
const FIXTURE_UNKNOWN_LEGACY: &str = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"abcd","spanId":"1111","parentSpanId":"","name":"chat","kind":3,"startTimeUnixNano":"1","endTimeUnixNano":"2","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"chat"}}],"events":[{"name":"gen_ai.developer.message","timeUnixNano":"1","attributes":[]}]}]}]}]}"#;

/// Writes `contents` to `<dir>/<name>` and returns the path display string.
fn write_fixture(dir: &std::path::Path, name: &str, contents: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write fixture");
    path.display().to_string()
}

/// FIXTURE_A imports with full capture: provider+tool counts and a session id.
#[test]
fn t_otel_import_full_capture() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(dir.path(), "trace_a.json", FIXTURE_A);

    let out = akmon()
        .args([
            "otel",
            "import",
            &trace,
            "--journal",
            &journal_dir.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run otel import");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("import json");
    assert_eq!(v.get("capture_level").and_then(Value::as_str), Some("full"));
    assert_eq!(v.get("provider_calls").and_then(Value::as_u64), Some(1));
    assert_eq!(v.get("tool_calls").and_then(Value::as_u64), Some(1));
    let sid = v
        .get("session_id")
        .and_then(Value::as_str)
        .expect("session_id");
    assert!(!sid.is_empty(), "session_id must be non-empty");
}

/// FIXTURE_B imports with structural capture: content was not captured by the source.
#[test]
fn t_otel_import_structural_capture() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(dir.path(), "trace_b.json", FIXTURE_B);

    let out = akmon()
        .args([
            "otel",
            "import",
            &trace,
            "--journal",
            &journal_dir.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run otel import");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("import json");
    assert_eq!(
        v.get("capture_level").and_then(Value::as_str),
        Some("structural")
    );
    assert!(
        v.get("turns_suppressed_no_content")
            .and_then(Value::as_u64)
            .expect("turns_suppressed_no_content")
            >= 1,
        "structural capture must suppress at least one turn"
    );
}

/// The full producer-agnostic loop, entirely through the akmon binary: a non-Akmon
/// OTel trace becomes a signed, independently-verifiable AGEF bundle.
#[test]
fn t_otel_import_then_sign_then_verify_roundtrip() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(dir.path(), "trace_a.json", FIXTURE_A);

    // a. Import the OTel trace into a fresh session; capture the session id.
    let import = akmon()
        .args([
            "otel",
            "import",
            &trace,
            "--journal",
            &journal_dir.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run otel import");
    assert_eq!(
        import.status.code(),
        Some(0),
        "import stderr={}",
        String::from_utf8_lossy(&import.stderr)
    );
    let import_json: Value = serde_json::from_slice(&import.stdout).expect("import json");
    let session_id = import_json
        .get("session_id")
        .and_then(Value::as_str)
        .expect("session_id")
        .to_owned();

    // b. Export the session as an AGEF bundle.
    let bundle = dir.path().join("s.akmon");
    let export = akmon()
        .args([
            "bundle",
            "export",
            &session_id,
            "--journal",
            &journal_dir.display().to_string(),
            "--output",
            &bundle.display().to_string(),
        ])
        .output()
        .expect("run bundle export");
    assert!(
        export.status.success(),
        "export stderr={}",
        String::from_utf8_lossy(&export.stderr)
    );

    // c. Generate an Ed25519 PKCS#8 key.
    let key_path = dir.path().join("k.pk8");
    std::fs::write(&key_path, generate_pkcs8().expect("keygen")).expect("write key");

    // d. Sign the bundle; capture the published public key hex.
    let sign = akmon()
        .args([
            "bundle",
            "sign",
            &bundle.display().to_string(),
            "--key",
            &key_path.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run bundle sign");
    assert!(
        sign.status.success(),
        "sign stderr={}",
        String::from_utf8_lossy(&sign.stderr)
    );
    let sign_json: Value = serde_json::from_slice(&sign.stdout).expect("sign json");
    let pubkey_hex = sign_json
        .get("public_key_hex")
        .and_then(Value::as_str)
        .expect("public_key_hex");
    let key_file = dir.path().join("k.pub.hex");
    std::fs::write(&key_file, pubkey_hex).expect("write pubkey hex");

    // e. Verify the signed bundle against the published public key.
    let verify = akmon()
        .args([
            "bundle",
            "verify",
            &bundle.display().to_string(),
            "--verify-key",
            &key_file.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run bundle verify");
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify stderr={}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify.stdout).expect("verify json");
    assert_eq!(
        verify_json.get("passed").and_then(Value::as_bool),
        Some(true)
    );
    let sigs = verify_json
        .get("signatures")
        .and_then(Value::as_array)
        .expect("signatures");
    assert_eq!(
        sigs[0].get("outcome").and_then(Value::as_str),
        Some("verified")
    );
}

/// A STRUCTURAL OTEL import, once exported, surfaces its capture level through `bundle verify`,
/// and `--require-capture full` rejects it (F1 — a metadata-only bundle must not read as VERIFIED).
#[test]
fn t_structural_bundle_verify_surfaces_capture_and_require_capture_fails() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(dir.path(), "trace_b.json", FIXTURE_B);

    // a. Import the structural (metadata-only) trace.
    let import = akmon()
        .args([
            "otel",
            "import",
            &trace,
            "--journal",
            &journal_dir.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run otel import");
    assert_eq!(
        import.status.code(),
        Some(0),
        "import stderr={}",
        String::from_utf8_lossy(&import.stderr)
    );
    let import_json: Value = serde_json::from_slice(&import.stdout).expect("import json");
    let session_id = import_json
        .get("session_id")
        .and_then(Value::as_str)
        .expect("session_id")
        .to_owned();

    // b. Export the session as an AGEF bundle.
    let bundle = dir.path().join("structural.akmon");
    let export = akmon()
        .args([
            "bundle",
            "export",
            &session_id,
            "--journal",
            &journal_dir.display().to_string(),
            "--output",
            &bundle.display().to_string(),
        ])
        .output()
        .expect("run bundle export");
    assert!(
        export.status.success(),
        "export stderr={}",
        String::from_utf8_lossy(&export.stderr)
    );

    // c. `bundle verify --format json` surfaces capture.level == "structural" (integrity passes).
    let verify = akmon()
        .args([
            "bundle",
            "verify",
            &bundle.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run bundle verify");
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify stderr={}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify.stdout).expect("verify json");
    assert_eq!(
        verify_json.get("passed").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        verify_json
            .pointer("/capture/level")
            .and_then(Value::as_str),
        Some("structural")
    );

    // d. `--require-capture full` rejects the structural bundle (exit 1).
    let require = akmon()
        .args([
            "bundle",
            "verify",
            &bundle.display().to_string(),
            "--require-capture",
            "full",
        ])
        .output()
        .expect("run bundle verify require-capture");
    assert_eq!(
        require.status.code(),
        Some(1),
        "require-capture stderr={}",
        String::from_utf8_lossy(&require.stderr)
    );
}

/// Replaying an OTEL-imported session is refused with exit 2 (F2 — evidence records are not
/// replayable executions).
#[test]
fn t_replay_refuses_otel_imported_session() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(dir.path(), "trace_a.json", FIXTURE_A);

    let import = akmon()
        .args([
            "otel",
            "import",
            &trace,
            "--journal",
            &journal_dir.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run otel import");
    assert_eq!(
        import.status.code(),
        Some(0),
        "import stderr={}",
        String::from_utf8_lossy(&import.stderr)
    );
    let import_json: Value = serde_json::from_slice(&import.stdout).expect("import json");
    let session_id = import_json
        .get("session_id")
        .and_then(Value::as_str)
        .expect("session_id")
        .to_owned();

    let replay = akmon()
        .args([
            "replay",
            &session_id,
            "--journal",
            &journal_dir.display().to_string(),
        ])
        .output()
        .expect("run replay");
    assert_eq!(
        replay.status.code(),
        Some(2),
        "replay stderr={}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let stderr = String::from_utf8_lossy(&replay.stderr);
    assert!(
        stderr.contains("OTEL") && stderr.contains("not replayable"),
        "refusal message missing; stderr={stderr}"
    );
}

/// A supported legacy (semconv <= v1.36) message-event trace is now IMPORTED.
/// FIXTURE_LEGACY's bodiless `gen_ai.user.message` carries no real content, so it
/// imports successfully (exit 0) with structural capture.
#[test]
fn t_otel_import_supported_legacy_imports_structural() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(dir.path(), "trace_legacy.json", FIXTURE_LEGACY);

    let out = akmon()
        .args([
            "otel",
            "import",
            &trace,
            "--journal",
            &journal_dir.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("run otel import");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("import json");
    assert_eq!(
        v.get("capture_level").and_then(Value::as_str),
        Some("structural")
    );
}

/// An UNRECOGNIZED legacy `gen_ai.*` span event is a usage error (exit 2): we
/// never silently drop legacy content we cannot reduce (F8).
#[test]
fn t_otel_import_rejects_unknown_legacy_event() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(
        dir.path(),
        "trace_unknown_legacy.json",
        FIXTURE_UNKNOWN_LEGACY,
    );

    let out = akmon()
        .args([
            "otel",
            "import",
            &trace,
            "--journal",
            &journal_dir.display().to_string(),
        ])
        .output()
        .expect("run otel import");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Runs `akmon otel import <trace> --journal <journal> <extra...>`.
fn run_import(trace: &str, journal: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let journal = journal.display().to_string();
    let mut args = vec!["otel", "import", trace, "--journal", journal.as_str()];
    args.extend_from_slice(extra);
    akmon().args(&args).output().expect("run otel import")
}

/// A refused trace is validated before the journal is touched (OTEL-8): no
/// journal directory, store or orphan session is created.
#[test]
fn t_otel_import_refused_trace_creates_no_journal() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let http_only = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"t1","spanId":"h1","name":"GET /","startTimeUnixNano":"1748000000000000000","endTimeUnixNano":"1748000001000000000"}]}]}]}"#;
    let trace = write_fixture(dir.path(), "http.json", http_only);
    let out = run_import(&trace, &journal_dir, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&out.stdout).expect("error json");
    assert_eq!(
        v.get("category").and_then(Value::as_str),
        Some("no_genai_spans")
    );
    assert!(
        !journal_dir.exists(),
        "a refused import must not create the journal"
    );
}

/// Multi-trace input needs --trace-id (OTEL-6); with it, only that trace imports.
#[test]
fn t_otel_import_multi_trace_requires_trace_id() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let span = |trace: &str, id: &str| {
        format!(
            r#"{{"traceId":"{trace}","spanId":"{id}","startTimeUnixNano":"1748000000000000000","endTimeUnixNano":"1748000001000000000","attributes":[{{"key":"gen_ai.operation.name","value":{{"stringValue":"chat"}}}}]}}"#
        )
    };
    let body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{},{}]}}]}}]}}"#,
        span("aa", "1"),
        span("bb", "2")
    );
    let trace = write_fixture(dir.path(), "multi.json", &body);

    let refused = run_import(&trace, &journal_dir, &["--format", "json"]);
    assert_eq!(refused.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&refused.stdout).expect("error json");
    assert_eq!(
        v.get("category").and_then(Value::as_str),
        Some("multiple_traces")
    );

    let ok = run_import(
        &trace,
        &journal_dir,
        &["--trace-id", "bb", "--format", "json"],
    );
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let v: Value = serde_json::from_slice(&ok.stdout).expect("import json");
    assert_eq!(v.get("trace_id").and_then(Value::as_str), Some("bb"));
    assert_eq!(v.get("provider_calls").and_then(Value::as_u64), Some(1));
}

/// --max-bytes caps the input (OTEL-9).
#[test]
fn t_otel_import_max_bytes_refuses_large_input() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(dir.path(), "trace_a.json", FIXTURE_A);
    let out = run_import(
        &trace,
        &journal_dir,
        &["--max-bytes", "100", "--format", "json"],
    );
    assert_eq!(out.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&out.stdout).expect("error json");
    assert_eq!(
        v.get("category").and_then(Value::as_str),
        Some("trace_too_large")
    );
}

/// Human mode prints only the session id on stdout and the exact next command
/// on stderr; JSON mode carries `next_command`.
#[test]
fn t_otel_import_prints_session_id_and_next_command() {
    let dir = tempdir().expect("tempdir");
    let journal_dir = dir.path().join("journal");
    let trace = write_fixture(dir.path(), "trace_a.json", FIXTURE_A);

    let human = run_import(&trace, &journal_dir, &[]);
    assert_eq!(human.status.code(), Some(0));
    let sid = String::from_utf8_lossy(&human.stdout).trim().to_owned();
    assert!(uuid::Uuid::parse_str(&sid).is_ok(), "stdout={sid}");
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stderr.contains(&format!("next: akmon bundle export {sid} --journal ")),
        "stderr={stderr}"
    );

    let json = run_import(&trace, &journal_dir, &["--format", "json"]);
    let v: Value = serde_json::from_slice(&json.stdout).expect("import json");
    let sid = v.get("session_id").and_then(Value::as_str).expect("sid");
    let next = v
        .get("next_command")
        .and_then(Value::as_str)
        .expect("next_command");
    assert!(next.starts_with(&format!("akmon bundle export {sid} --journal ")));
    assert_eq!(v.get("capture_level").and_then(Value::as_str), Some("full"));
    assert_eq!(
        v.get("content_slots_total").and_then(Value::as_u64),
        Some(4)
    );
}

/// Text of a refused trace reaches the terminal only escaped and quoted.
#[test]
fn t_otel_import_errors_cannot_control_the_terminal() {
    let dir = tempdir().expect("tempdir");
    let journal = dir.path().join("journal").display().to_string();
    let hostile = "\\u001b[2J\\u001b]0;x\\u0007\\u202e' imported";
    let bad_span = FIXTURE_B
        .replace("1a2b3c4d5e6f7081", hostile)
        .replace("1748000001800000000", "0");
    let bad_event = FIXTURE_UNKNOWN_LEGACY.replace("developer", hostile);
    let two_sessions = FIXTURE_A.replace(
        "\"endTimeUnixNano\":\"1748000001800000000\",\"attributes\":[",
        &format!(
            "\"endTimeUnixNano\":\"1748000001800000000\",\"attributes\":[{{\"key\":\"gen_ai.conversation.id\",\"value\":{{\"stringValue\":\"{hostile}\"}}}},"
        ),
    );
    for (name, content) in [
        ("span.json", &bad_span),
        ("event.json", &bad_event),
        ("sessions.json", &two_sessions),
    ] {
        let trace = write_fixture(dir.path(), name, content);
        for format in ["human", "json"] {
            let out = akmon()
                .args([
                    "otel",
                    "import",
                    &trace,
                    "--journal",
                    &journal,
                    "--format",
                    format,
                ])
                .output()
                .expect("run otel import");
            assert_eq!(out.status.code(), Some(2), "{name}: {out:?}");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(text.contains("imported"), "{name}: {text}");
            for c in ['\u{1b}', '\u{7}', '\u{202e}'] {
                assert!(!text.contains(c), "{name} {format}: {text:?}");
            }
        }
    }
}
