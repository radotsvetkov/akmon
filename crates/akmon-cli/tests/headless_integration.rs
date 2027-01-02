//! Headless `--task` runs against a local OpenAI-compatible mock: `--output json` must keep stdout
//! a single JSON document whatever the tools ask for, and `--architect` must report both sessions.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use akmon_journal::{EventKind, ObjectStore, SessionGraph};
use akmon_query::open_journal_read_only;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use uuid::Uuid;

#[allow(dead_code)]
mod common;
use common::{akmon_bin_path, create_clean_session};

/// One scripted model reply.
enum Reply {
    /// Assistant text plus `(prompt_tokens, completion_tokens)`.
    Text(&'static str, u32, u32),
    /// One tool call plus `(prompt_tokens, completion_tokens)`.
    Tool(&'static str, Value, u32, u32),
}

fn sse_body(reply: &Reply) -> String {
    let (delta, finish, prompt, completion) = match reply {
        Reply::Text(text, p, c) => (json!({ "content": text }), "stop", *p, *c),
        Reply::Tool(name, args, p, c) => (
            json!({ "tool_calls": [{
                "index": 0,
                "id": format!("call_{name}"),
                "type": "function",
                "function": { "name": name, "arguments": args.to_string() }
            }]}),
            "tool_calls",
            *p,
            *c,
        ),
    };
    let chunks = [
        json!({ "id": "r", "choices": [{ "index": 0, "delta": delta, "finish_reason": null }] }),
        json!({
            "id": "r",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": finish }],
            "usage": {
                "prompt_tokens": prompt, "completion_tokens": completion,
                "total_tokens": prompt + completion
            }
        }),
    ];
    let mut body = String::new();
    for c in chunks {
        body.push_str(&format!("data: {c}\n\n"));
    }
    body.push_str("data: [DONE]\n\n");
    body
}

/// Answers one request and returns its body.
fn answer(stream: TcpStream, reply: Option<Reply>) -> String {
    let mut reader = BufReader::new(stream);
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().expect("content-length");
        }
    }
    let mut request = vec![0u8; content_length];
    reader.read_exact(&mut request).expect("request body");
    let (status, ctype, body) = match reply {
        Some(r) => ("200 OK", "text/event-stream", sse_body(&r)),
        None => (
            "400 Bad Request",
            "application/json",
            json!({ "error": { "message": "mock script exhausted" } }).to_string(),
        ),
    };
    let mut stream = reader.into_inner();
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    String::from_utf8_lossy(&request).into_owned()
}

/// Serves `replies` in request order (HTTP 400 once exhausted) and returns the API base URL.
fn mock_provider(replies: Vec<Reply>) -> String {
    recording_provider(replies).0
}

/// [`mock_provider`] that also collects the request bodies.
fn recording_provider(replies: Vec<Reply>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let url = format!("http://{}/v1", listener.local_addr().expect("addr"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    std::thread::spawn(move || {
        let mut replies = VecDeque::from(replies);
        for stream in listener.incoming().flatten() {
            let body = answer(stream, replies.pop_front());
            seen.lock().expect("requests").push(body);
        }
    });
    (url, requests)
}

/// Isolated home, journal and project directories for one run.
struct Env {
    home: TempDir,
    project: TempDir,
}

impl Env {
    fn new() -> Self {
        let home = tempdir().expect("home");
        // An existing journal keeps these tests independent of first-run journal creation.
        create_clean_session(&home.path().join("state/akmon/journal"), Uuid::new_v4());
        Self {
            home,
            project: tempdir().expect("project"),
        }
    }

    /// A machine that has never run Akmon: no state directory exists.
    fn first_run() -> Self {
        Self {
            home: tempdir().expect("home"),
            project: tempdir().expect("project"),
        }
    }

    fn command(&self, url: &str) -> Command {
        let mut cmd = Command::new(akmon_bin_path());
        cmd.current_dir(self.project.path())
            .env("HOME", self.home.path())
            .env("XDG_STATE_HOME", self.home.path().join("state"))
            .args(["--openai-compatible-url", url, "--model", "mock"])
            .args([
                "--openai-compatible-key",
                "test",
                "--planner-model",
                "mock-planner",
            ])
            .stdin(Stdio::null());
        for key in [
            "ANTHROPIC_API_KEY",
            "OPENROUTER_API_KEY",
            "OPENAI_API_KEY",
            "GROQ_API_KEY",
            "AZURE_OPENAI_ENDPOINT",
            "AZURE_OPENAI_API_KEY",
        ] {
            cmd.env_remove(key);
        }
        cmd
    }

    fn run(&self, url: &str, args: &[&str]) -> Output {
        self.command(url).args(args).output().expect("run akmon")
    }
}

fn stdout_report(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not one JSON document ({e})\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn write_call() -> Reply {
    Reply::Tool(
        "write_file",
        json!({ "path": "out.txt", "content": "hi\n" }),
        10,
        2,
    )
}

fn exists(root: &Path, name: &str) -> bool {
    root.join(name).exists()
}

#[test]
fn json_output_stays_valid_when_a_tool_needs_confirmation() {
    let env = Env::new();
    let url = mock_provider(vec![write_call(), Reply::Text("could not write", 20, 3)]);
    let out = env.run(&url, &["--yes", "--output", "json", "--task", "write"]);
    let report = stdout_report(&out);
    assert_eq!(out.status.code(), Some(0), "{report}");
    assert!(!exists(env.project.path(), "out.txt"));
    assert_eq!(report["tool_calls"][0]["success"], false, "{report}");
    let denials = report["unattended_denials"].as_array().expect("denials");
    assert_eq!(denials.len(), 1, "{report}");
    assert!(
        denials[0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("no interactive approver")),
        "{report}"
    );
    assert!(
        denials[0]["request"]
            .as_str()
            .is_some_and(|r| r.contains("out.txt")),
        "{report}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no interactive approver"), "{stderr}");
    assert!(!stderr.contains("Allow?"), "must not prompt: {stderr}");
}

#[test]
fn json_output_never_reads_an_approval_from_stdin() {
    let env = Env::new();
    let url = mock_provider(vec![write_call(), Reply::Text("done", 20, 3)]);
    let mut child = env
        .command(&url)
        .args(["--output", "json", "--task", "write"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let _ = child.stdin.take().expect("stdin").write_all(b"y\ny\n");
    let report = stdout_report(&child.wait_with_output().expect("wait"));
    assert!(!exists(env.project.path(), "out.txt"), "{report}");
    assert_eq!(
        report["unattended_denials"].as_array().map(Vec::len),
        Some(1)
    );
}

#[test]
fn text_output_without_a_terminal_denies_on_stderr_without_prompting() {
    let env = Env::new();
    let url = mock_provider(vec![write_call(), Reply::Text("could not write", 20, 3)]);
    let out = env.run(&url, &["--yes", "--task", "write"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("Allow?"), "{stdout}");
    assert!(stderr.contains("no interactive approver"), "{stderr}");
    assert!(!exists(env.project.path(), "out.txt"));
}

/// A cloned project can bring any policy file. It must not be able to approve anything.
#[test]
fn policy_files_of_the_project_cannot_allow_actions_in_a_task() {
    const RULES: &str =
        "[filesystem]\nread.allow=[\"**\"]\nwrite.allow=[\"**\"]\nwrite.deny=[\"src/gen/**\"]\n";
    let run = |args: &[&str], path: &'static str| {
        let env = Env::new();
        let dir = env.project.path().join(".akmon");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("policy.toml"), RULES).expect("policy");
        std::fs::create_dir_all(env.project.path().join("src/gen")).expect("mkdir");
        let call = json!({ "path": path, "content": "hi\n" });
        let url = mock_provider(vec![
            Reply::Tool("write_file", call, 10, 2),
            Reply::Text("done", 20, 3),
        ]);
        let task = ["--yes", "--output", "json", "--task", "write"];
        let out = env.run(&url, &[args, &task].concat());
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let report = stdout_report(&out);
        let asked = report["unattended_denials"].is_array();
        let hash = report["replay_metadata"]["policy_hash"].clone();
        (exists(env.project.path(), path), asked, stderr, hash)
    };

    let (written, asked, stderr, project_hash) = run(&[], "out.txt");
    assert!(!written && asked, "{stderr}");
    assert!(stderr.contains("rules that you did not choose"), "{stderr}");
    assert!(stderr.contains("nobody can be asked"), "{stderr}");

    // The profile decides, and only the deny rules of the project are added.
    let dev = ["--policy-profile", "dev"];
    let (written, asked, stderr, _) = run(&dev, "out.txt");
    assert!(!written && !asked, "{stderr}");
    assert!(stderr.contains("Only their deny rules apply"), "{stderr}");
    assert!(run(&dev, "src/a.rs").0);
    assert!(!run(&dev, "src/gen/a.rs").0);

    // Naming the file chooses its rules.
    for option in ["--policy-pack", "--policy-override"] {
        let (written, _, stderr, hash) = run(&[option, ".akmon/policy.toml"], "out.txt");
        assert!(written, "{stderr}");
        assert!(!stderr.contains("did not choose"), "{stderr}");
        assert_ne!(hash, project_hash);
    }
}

/// A cloned project can contain links at the names of Akmon's own files.
#[cfg(unix)]
#[test]
fn links_of_the_project_lead_no_file_out_of_it() {
    use std::os::unix::fs::symlink;
    let run = |links: &[(&str, &str)], args: &[&str]| {
        let env = Env::new();
        let out_dir = tempfile::tempdir().expect("tmp");
        std::fs::write(out_dir.path().join("secret.md"), "SECRET").expect("secret");
        for (name, target) in links {
            let at = env.project.path().join(name);
            std::fs::create_dir_all(at.parent().expect("parent")).expect("mkdir");
            symlink(out_dir.path().join(target), at).expect("link");
        }
        let url = mock_provider(vec![Reply::Text("done", 7, 2)]);
        let out = env.run(
            &url,
            &[args, &["--output", "json", "--task", "go"]].concat(),
        );
        let left = std::fs::read_dir(out_dir.path()).expect("dir").count();
        assert_eq!(left, 1, "{links:?}");
        (out.status.code(), stdout_report(&out)["error"].to_string())
    };
    for (name, target) in [
        (".akmon", ""),
        (".akmon/audit", ""),
        ("AKMON.md", "secret.md"),
    ] {
        let (code, error) = run(&[(name, target)], &[]);
        assert_eq!(code, Some(2), "{name}: {error}");
        assert!(error.contains("link"), "{error}");
    }
    let (code, error) = run(&[(".akmon/plans", "")], &["--plan"]);
    assert_eq!(code, Some(2), "{error}");
    let links = [
        (".akmon/specs/a.md", "secret.md"),
        (".akmon/HANDOFF.md", "secret.md"),
    ];
    assert_eq!(run(&links, &[]).0, Some(0));
}

/// The user's own output paths may leave the project, also through `..`.
#[test]
fn the_audit_log_goes_where_the_user_says() {
    let env = Env::new();
    let out_dir = tempfile::tempdir().expect("tmp");
    let parent = env.project.path().parent().expect("parent");
    std::fs::create_dir_all(env.project.path().join("s")).expect("mkdir");
    let beside = tempfile::tempdir_in(parent).expect("tmp");
    let name = beside.path().file_name().expect("name").to_string_lossy();
    for (audit, evidence) in [
        (format!("../{name}/a.jsonl"), "s/../e.json".to_string()),
        (
            "logs/a.jsonl".into(),
            out_dir.path().join("e.json").display().to_string(),
        ),
    ] {
        let url = mock_provider(vec![Reply::Text("done", 7, 2)]);
        let paths = ["--audit-log", &audit, "--evidence-path", &evidence];
        let out = env.run(&url, &[&paths[..], &["--task", "go"]].concat());
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        for file in [&audit, &evidence] {
            assert!(env.project.path().join(file).is_file(), "{file}: {stderr}");
        }
    }
}

#[test]
fn report_omits_unattended_denials_when_nothing_was_denied() {
    let env = Env::new();
    let url = mock_provider(vec![Reply::Text("hello", 7, 2)]);
    let report = stdout_report(&env.run(&url, &["--output", "json", "--task", "say hello"]));
    assert_eq!(report["status"], "success", "{report}");
    assert_eq!(report["result"], "hello");
    assert!(report.get("unattended_denials").is_none(), "{report}");
}

#[test]
fn plan_report_carries_the_plan_and_saves_it() {
    let env = Env::new();
    let url = mock_provider(vec![Reply::Text("1. do it", 7, 2)]);
    let out = env.run(&url, &["--plan", "--output", "json", "--task", "plan it"]);
    let report = stdout_report(&out);
    assert_eq!(out.status.code(), Some(0), "{report}");
    assert_eq!(report["result"], "1. do it");
    assert_eq!(report["usage"]["total_input_tokens"], 7);
    let plans = std::fs::read_dir(env.project.path().join(".akmon/plans")).expect("plans dir");
    assert_eq!(plans.count(), 1);
}

#[test]
fn architect_planner_failure_prints_a_json_error_report() {
    let env = Env::new();
    let url = mock_provider(Vec::new());
    let out = env.run(&url, &["--architect", "--output", "json", "--task", "x"]);
    assert_eq!(out.status.code(), Some(1));
    let report = stdout_report(&out);
    assert_eq!(report["status"], "error", "{report}");
    assert_eq!(report["exit_reason"], "error");
    assert!(report["error"].as_str().is_some_and(|e| !e.is_empty()));
    assert!(report["session_id"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn architect_report_combines_planner_and_implementation() {
    let env = Env::new();
    std::fs::write(env.project.path().join("a.txt"), "a\n").expect("seed");
    let read = |p| Reply::Tool("read_file", json!({ "path": "a.txt" }), p, 1);
    let url = mock_provider(vec![
        read(100),
        Reply::Text("1. read a.txt", 200, 10),
        read(1000),
        Reply::Text("implemented", 2000, 20),
    ]);
    let out = env.run(
        &url,
        &["--yes", "--architect", "--output", "json", "--task", "x"],
    );
    let report = stdout_report(&out);
    assert_eq!(out.status.code(), Some(0), "{report}");
    assert_eq!(report["result"], "implemented");
    assert_eq!(report["usage"]["total_input_tokens"], 3300, "{report}");
    assert_eq!(report["usage"]["total_output_tokens"], 32);
    assert_eq!(report["tool_calls"].as_array().map(Vec::len), Some(2));
    assert_eq!(report["reliability_metrics"]["tool_calls_total"], 2);
    // Planner and implementation are separate journal sessions, and both must verify.
    assert_ne!(report["session_id"], report["planner_session_id"]);
    for key in ["session_id", "planner_session_id"] {
        let sid = report[key].as_str().expect("session id");
        let verify = env.run(&url, &["verify", sid]);
        assert_eq!(
            verify.status.code(),
            Some(0),
            "{key} must verify: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
    }
    let evidence = std::fs::read_dir(env.project.path().join(".akmon/evidence"))
        .expect("evidence dir")
        .flatten()
        .next()
        .expect("evidence artifact");
    let evidence: Value =
        serde_json::from_slice(&std::fs::read(evidence.path()).expect("read")).expect("json");
    assert_eq!(evidence["audit"]["audit_chain_valid"], true, "{evidence}");
}

#[test]
fn architect_continue_keeps_the_resumed_conversation() {
    let env = Env::new();
    let (url, requests) = recording_provider(vec![
        Reply::Text("noted", 5, 1),
        Reply::Text("1. do two", 5, 1),
        Reply::Text("implemented", 5, 1),
    ]);
    let first = stdout_report(&env.run(&url, &["--output", "json", "--task", "remember ZEBRA"]));
    let args = [
        "--architect",
        "--continue",
        "--output",
        "json",
        "--task",
        "two",
    ];
    let out = env.run(&url, &args);
    let second = stdout_report(&out);
    assert_eq!(out.status.code(), Some(0), "{second}");
    let requests = requests.lock().expect("requests");
    assert_eq!(requests.len(), 3);
    assert!(requests[1].contains("ZEBRA"), "planner: {}", requests[1]);
    assert!(
        requests[2].contains("ZEBRA"),
        "implementer: {}",
        requests[2]
    );
    assert_eq!(second["resumed_session_id"], first["session_id"]);
    assert_ne!(second["session_id"], first["session_id"]);
    for report in [&first, &second] {
        let id = report["session_id"].as_str().expect("session id");
        let verify = env.run(&url, &["verify", id]);
        assert_eq!(verify.status.code(), Some(0), "{id} must verify");
        let path = env.home.path().join(format!(".akmon/sessions/{id}.json"));
        let transcript = std::fs::read_to_string(path).expect("transcript");
        assert!(transcript.contains("ZEBRA"), "{transcript}");
    }
}

#[test]
fn a_session_that_cannot_be_loaded_is_an_error_and_starts_nothing() {
    let env = Env::new();
    let (url, requests) = recording_provider(vec![Reply::Text("noted", 5, 1)]);
    let recorded = stdout_report(&env.run(&url, &["--output", "json", "--task", "remember"]));
    let recorded = recorded["session_id"].as_str().expect("id").to_owned();
    let unknown = Uuid::new_v4().to_string();
    let elsewhere = tempdir().expect("other project");

    for (dir, id, reason) in [
        (env.project.path(), &unknown, "no saved conversation at"),
        (elsewhere.path(), &recorded, "belongs to another project"),
    ] {
        let run = |args: &[&str]| {
            env.command(&url)
                .current_dir(dir)
                .args(["--session", id])
                .args(args)
                .output()
                .expect("run akmon")
        };
        let out = run(&["--output", "json", "--task", "x"]);
        assert_ne!(out.status.code(), Some(0), "{reason}");
        let report = stdout_report(&out);
        assert_eq!(report["status"], "error", "{report}");
        assert!(report.get("resumed_session_id").is_none(), "{report}");
        assert!(
            report["error"].as_str().is_some_and(|e| e.contains(reason)),
            "{report}"
        );

        let out = run(&["--task", "x"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("cannot continue session {id}")) && stderr.contains(reason),
            "{stderr}"
        );
        assert!(!stderr.contains("as new session"), "{stderr}");
    }
    assert_eq!(requests.lock().expect("requests").len(), 1);
}

/// `[model_estimates]` pricing of 1 USD per million input tokens for the mock models.
fn price_mock_models(env: &Env) {
    let dir = env.home.path().join(".akmon");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(
        dir.join("config.toml"),
        "[[model_estimates]]\npattern = \"mock\"\ninput_per_million_usd = 1.0\noutput_per_million_usd = 1.0\n",
    )
    .expect("config");
}

#[test]
fn architect_stops_when_the_planner_used_up_the_budget() {
    let env = Env::new();
    price_mock_models(&env);
    let (url, requests) = recording_provider(vec![
        Reply::Text("1. half a plan", 3_000_000, 0),
        Reply::Text("implemented", 1, 0),
    ]);
    let args = ["--architect", "--max-budget-usd", "3", "--output", "json"];
    let out = env.run(&url, &[&args[..], &["--task", "x"]].concat());
    let report = stdout_report(&out);
    assert_eq!(out.status.code(), Some(0), "{report}");
    assert_eq!(report["exit_reason"], "budget_limit", "{report}");
    assert_eq!(report["cost_usd"], 3.0, "{report}");
    assert_eq!(report["result"], "1. half a plan");
    assert_eq!(requests.lock().expect("requests").len(), 1);
}

#[test]
fn architect_implementation_gets_only_the_budget_the_planner_left() {
    let env = Env::new();
    price_mock_models(&env);
    std::fs::write(env.project.path().join("a.txt"), "a\n").expect("seed");
    let (url, requests) = recording_provider(vec![
        Reply::Text("1. read a.txt", 2_000_000, 0),
        Reply::Tool("read_file", json!({ "path": "a.txt" }), 1_500_000, 0),
        Reply::Text("must not be requested", 1, 0),
    ]);
    let args = ["--yes", "--architect", "--max-budget-usd", "3"];
    let out = env.run(
        &url,
        &[&args[..], &["--output", "json", "--task", "x"]].concat(),
    );
    let report = stdout_report(&out);
    assert_eq!(report["exit_reason"], "budget_limit", "{report}");
    assert_eq!(report["cost_usd"], 3.5, "{report}");
    assert_eq!(requests.lock().expect("requests").len(), 2);
}

#[test]
fn first_two_runs_on_a_fresh_machine_verify_and_replay() {
    let env = Env::first_run();
    std::fs::write(env.project.path().join("a.txt"), "a\n").expect("seed");
    for task in ["first", "second"] {
        let url = mock_provider(vec![
            Reply::Tool("read_file", json!({ "path": "a.txt" }), 10, 2),
            Reply::Text("read it", 20, 3),
        ]);
        let out = env.run(&url, &["--yes", "--output", "json", "--task", task]);
        let report = stdout_report(&out);
        assert_eq!(out.status.code(), Some(0), "{report}");
        assert_eq!(report["tool_calls"][0]["success"], true, "{report}");
        let sid = report["session_id"]
            .as_str()
            .expect("session id")
            .to_owned();
        for args in [&["verify", &sid][..], &["replay", &sid]] {
            let out = env.run(&url, args);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{task}: akmon {args:?}\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn text_run_names_the_recorded_session() {
    let env = Env::new();
    let url = mock_provider(vec![Reply::Text("hello", 7, 2)]);
    let out = env.run(&url, &["--task", "say hello"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let id = stderr
        .split("recorded session ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no session id: {stderr}"));
    assert_eq!(env.run(&url, &["verify", id]).status.code(), Some(0));
}

#[test]
fn every_resumed_run_has_its_own_evidence_and_audit_files() {
    let env = Env::new();
    let url = mock_provider(vec![
        Reply::Text("one", 5, 1),
        Reply::Text("two", 5, 1),
        Reply::Text("three", 5, 1),
    ]);
    let evidence = env.project.path().join(".akmon/evidence");
    let audit = env.project.path().join(".akmon/audit");
    let mut closed: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
    for resume in [false, true, true] {
        let mut args = vec!["--output", "json", "--task", "go"];
        if resume {
            args.push("--continue");
        }
        let report = stdout_report(&env.run(&url, &args));
        let id = report["session_id"].as_str().expect("session id");
        for file in [
            evidence.join(format!("{id}.json")),
            audit.join(format!("{id}.jsonl")),
        ] {
            let bytes = std::fs::read(&file).expect("a file named after the session");
            assert!(String::from_utf8_lossy(&bytes).contains(id), "{file:?}");
            closed.push((file, bytes));
        }
        for (file, bytes) in &closed {
            assert_eq!(&std::fs::read(file).expect("read"), bytes, "{file:?}");
        }
    }
    assert_eq!(std::fs::read_dir(evidence).expect("evidence").count(), 3);
}

/// The earlier session that the record of `session` says it goes on from.
fn continued_session(env: &Env, session: Uuid) -> Option<Uuid> {
    let dir = env.home.path().join("state/akmon/journal");
    let journal = open_journal_read_only(&dir, session).expect("journaled session");
    let graph = journal.graph.lock().expect("graph");
    let history = graph.history().expect("history");
    let EventKind::SessionStart { config_hash, .. } = &history[0].1.kind else {
        panic!("first event must be SessionStart");
    };
    let config = journal
        .store
        .get(config_hash)
        .expect("store")
        .expect("config");
    // Canonical CBOR: the key, a two-byte text header, then the 36 characters of the id.
    let key = b"akmon_continues_session";
    let at = config.windows(key.len()).position(|w| w == key)? + key.len() + 2;
    let id = std::str::from_utf8(&config[at..at + 36]).expect("utf-8");
    Some(id.parse().expect("uuid"))
}

#[test]
fn a_resumed_run_records_the_session_it_continues_and_says_so_once() {
    let env = Env::new();
    let url = mock_provider(vec![
        Reply::Text("one", 5, 1),
        Reply::Text("two", 5, 1),
        Reply::Text("plan", 5, 1),
        Reply::Text("three", 5, 1),
        Reply::Text("four", 5, 1),
        Reply::Text("plan", 5, 1),
        Reply::Text("five", 5, 1),
    ]);
    let stderr_of = |out: &std::process::Output| String::from_utf8_lossy(&out.stderr).into_owned();
    let notices = |stderr: &str| stderr.matches("Continuing session").count();
    let id = |report: &Value, key: &str| -> Uuid {
        report[key].as_str().expect("id").parse().expect("uuid")
    };
    let first = stdout_report(&env.run(&url, &["--output", "json", "--task", "a"]));
    let first = id(&first, "session_id");
    assert_eq!(continued_session(&env, first), None);

    let second = ["--continue", "--output", "json", "--task", "b"];
    let out = env.run(&url, &second);
    let second = id(&stdout_report(&out), "session_id");
    let stderr = stderr_of(&out);
    assert_eq!(notices(&stderr), 1, "{stderr}");
    assert!(
        stderr.contains(&first.to_string()) && stderr.contains(&second.to_string()),
        "{stderr}"
    );
    assert_eq!(continued_session(&env, second), Some(first));

    // Both sessions of --architect start from the resumed conversation.
    let third = [
        "--architect",
        "--continue",
        "--output",
        "json",
        "--task",
        "c",
    ];
    let third = stdout_report(&env.run(&url, &third));
    let implementer = id(&third, "session_id");
    assert_eq!(continued_session(&env, implementer), Some(second));
    let planner = id(&third, "planner_session_id");
    assert_eq!(continued_session(&env, planner), Some(second));

    let out = env.run(&url, &["--continue", "--task", "d"]);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(
        stderr.matches(&implementer.to_string()).count(),
        1,
        "{stderr}"
    );
    assert_eq!(notices(&stderr), 1, "{stderr}");

    // The planning session of --architect is not announced, only the one with the implementation.
    let out = env.run(&url, &["--architect", "--continue", "--task", "e"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(notices(&stderr), 1, "{stderr}");
    let after = |text: &str| -> String {
        let (_, rest) = stderr.split_once(text).expect("announced");
        rest.chars().take(36).collect()
    };
    assert_eq!(
        after("new session: "),
        after("recorded session "),
        "{stderr}"
    );
}

#[test]
fn a_headless_run_stores_its_start_time_with_a_numeric_offset() {
    let env = Env::new();
    let url = mock_provider(vec![Reply::Text("one", 5, 1)]);
    let report = stdout_report(&env.run(&url, &["--output", "json", "--task", "a"]));
    let id = report["session_id"].as_str().expect("id");
    let akmon = env.home.path().join(".akmon");
    for file in [
        akmon.join("sessions").join(format!("{id}.json")),
        akmon.join("last_session.json"),
    ] {
        let text = std::fs::read_to_string(&file).expect("read");
        let (_, rest) = text.split_once("\"started_at\"").expect("started_at");
        let value = rest.split('"').nth(1).expect("string");
        assert!(value.ends_with("+00:00"), "{file:?}: {value}");
    }
}

/// Model text must not be able to repaint the terminal, while the record keeps what it sent.
#[test]
fn terminal_output_is_escaped_and_the_record_is_not() {
    const ANSWER: &str = "ok\u{1b}[2K\r\u{202e}fake";
    const PATH: &str = "evil\u{1b}[2K\r.txt";
    let replies = || {
        vec![
            Reply::Tool(
                "write_file",
                json!({ "path": PATH, "content": "a\u{1b}[8mb\n" }),
                10,
                2,
            ),
            Reply::Text(ANSWER, 20, 3),
        ]
    };
    let env = Env::new();
    let out = env.run(&mock_provider(replies()), &["--yes", "--task", "write"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("ok\\x1b[2K\\x0d\\u{202e}fake"),
        "{stdout:?}"
    );
    assert!(stderr.contains("Path: evil\\x1b[2K\\x0d.txt"), "{stderr:?}");
    assert!(stderr.contains("a\\x1b[8mb"), "{stderr:?}");
    for text in [&stdout, &stderr] {
        assert!(!text.contains(['\r', '\u{202e}']), "{text:?}");
        assert!(!text.contains("\u{1b}[2K") && !text.contains("\u{1b}[8m"));
    }

    let args = ["--yes", "--output", "json", "--task", "write"];
    let report = stdout_report(&env.run(&mock_provider(replies()), &args));
    let request = report["unattended_denials"][0]["request"].as_str();
    assert!(request.is_some_and(|r| r.contains(PATH)), "{report}");
    let id = report["session_id"].as_str().expect("session id");
    let dir = env.home.path().join("state/akmon/journal");
    let journal = open_journal_read_only(&dir, id.parse().expect("uuid")).expect("journal");
    let history = journal
        .graph
        .lock()
        .expect("graph")
        .history()
        .expect("history");
    let answer = history
        .iter()
        .rev()
        .find_map(|(_, e)| match &e.kind {
            EventKind::AssistantTurn { message_hash, .. } => Some(message_hash),
            _ => None,
        })
        .expect("answer");
    let recorded = journal.store.get(answer).expect("store").expect("object");
    let recorded = String::from_utf8_lossy(&recorded).into_owned();
    assert!(recorded.contains(ANSWER), "{recorded:?}");
}

/// Memories with similar titles share a file, so a new one can replace another.
#[test]
fn a_request_says_when_a_memory_would_be_replaced() {
    for existing in [false, true] {
        let env = Env::new();
        let args = json!({ "type": "project", "title": "Deploy key!", "content": "new" });
        if existing {
            let root = env.project.path().canonicalize().expect("project");
            let earlier = json!({ "type": "project", "title": "Deploy key", "content": "old" });
            let path = akmon_tools::memory_write_path(&root, &earlier).expect("memory path");
            let home = std::env::home_dir().expect("home");
            let path = env
                .home
                .path()
                .join(path.strip_prefix(home).expect("below home"));
            std::fs::create_dir_all(path.parent().expect("parent")).expect("memory dir");
            std::fs::write(path, "old important note").expect("memory");
        }
        let call = Reply::Tool("memory_write", args, 10, 2);
        let url = mock_provider(vec![call, Reply::Text("done", 20, 3)]);
        let out = env.run(&url, &["--task", "remember"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("  | Title: Deploy key!"), "{stderr}");
        assert_eq!(
            stderr.contains("Replaces an existing memory of 18 bytes"),
            existing,
            "{stderr}"
        );
    }
}

/// Logs must stay searchable: no row breaks, and no question that nobody can answer.
#[test]
fn a_request_without_a_terminal_is_logged_once_in_whole_lines() {
    let env = Env::new();
    let path = format!("{}/out.txt", "long-directory-name".repeat(10));
    let args = json!({ "path": path, "content": "hi\n" });
    let call = Reply::Tool("write_file", args, 10, 2);
    let url = mock_provider(vec![call, Reply::Text("done", 20, 3)]);
    let out = env.run(&url, &["--task", "write"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let request = "File change requires confirmation.";
    assert_eq!(stderr.matches(request).count(), 1, "{stderr}");
    assert!(stderr.contains(&format!("  Path: {path}\n")), "{stderr}");
    assert!(stderr.contains("  | +hi"), "{stderr}");
}
