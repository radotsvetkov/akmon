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

/// Answers every request on a local port with an empty `status` response.
fn serve(status: &'static str) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0_u8; 4096]);
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
        }
    });
    url
}

#[test]
fn mcp_test_exits_non_zero_when_a_server_fails() {
    let tmp = tempfile::tempdir().expect("tmp");
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_akmon"))
            .env("HOME", tmp.path())
            .env("XDG_STATE_HOME", tmp.path().join("state"))
            .current_dir(tmp.path())
            .args(["config", "mcp"])
            .args(args)
            .output()
            .expect("spawn akmon");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    assert_eq!(run(&["test"]).0, Some(0), "no servers, no failure");
    for (name, url) in [
        ("good", serve("200 OK")),
        ("broken", serve("500 Internal Server Error")),
        // Nothing listens on the discard port.
        ("down", "http://127.0.0.1:9/mcp".to_owned()),
    ] {
        assert_eq!(run(&["add", name, &url]).0, Some(0), "{name}");
    }
    assert_eq!(run(&["test", "good"]).0, Some(0));
    for name in ["broken", "down"] {
        let (code, stdout, stderr) = run(&["test", name, "--json"]);
        assert_eq!(code, Some(1), "{name}: {stderr}");
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("stdout stays JSON");
        assert_eq!(v["ok"], false, "{name}");
    }
    let (code, stdout, stderr) = run(&["test"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        stdout.lines().count(),
        3,
        "every server is tested: {stdout}"
    );
    assert!(stderr.contains("2 of 3"), "{stderr}");
    let (code, _, stderr) = run(&["test", "nosuch"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("unknown server: nosuch"), "{stderr}");
}
