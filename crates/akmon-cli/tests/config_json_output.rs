//! Integration: `akmon config … --json` prints parseable JSON.

use std::process::Command;

#[test]
fn config_path_json_is_valid() {
    let tmp = tempfile::tempdir().expect("tmp");
    let out = Command::new(env!("CARGO_BIN_EXE_akmon"))
        .env("HOME", tmp.path())
        .args(["config", "path", "--json"])
        .output()
        .expect("spawn akmon");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout must be JSON");
    assert!(v.get("path").and_then(|p| p.as_str()).is_some());
}

#[test]
fn mcp_urls_are_printed_without_credentials() {
    let tmp = tempfile::tempdir().expect("tmp");
    // Nothing listens on the discard port, so every connection fails at once.
    let url = "http://user:PASSWORD@127.0.0.1:9/mcp?api_key=SECRET";
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_akmon"))
            .env("HOME", tmp.path())
            .env("XDG_STATE_HOME", tmp.path().join("state"))
            .current_dir(tmp.path())
            .args(args)
            .output()
            .expect("spawn akmon");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !text.contains("PASSWORD") && !text.contains("SECRET"),
            "{args:?}: {text}"
        );
        text
    };
    run(&["config", "mcp", "add", "remote", url]);
    for args in [
        &["config", "show"][..],
        &["config", "show", "--json"],
        &["config", "mcp", "list"],
        &["config", "mcp", "list", "--json"],
        &["config", "mcp", "test"],
        &["config", "mcp", "show", "remote"],
        &["config", "mcp", "show", "remote", "--json"],
        // Configured server and --mcp-server, both named when they are unavailable.
        &[
            "--mcp-server",
            &format!("{url}2"),
            "--model",
            "mock",
            "--ollama-url",
            "http://127.0.0.1:9",
            "--task",
            "x",
        ],
    ] {
        let text = run(args);
        assert!(text.contains("127.0.0.1:9/mcp"), "{args:?}: {text}");
    }
    let saved = std::fs::read_to_string(tmp.path().join(".akmon/config.toml")).expect("config");
    assert!(
        saved.contains(url),
        "the saved URL must stay usable: {saved}"
    );
}
