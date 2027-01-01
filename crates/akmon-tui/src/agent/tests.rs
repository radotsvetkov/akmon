//! Drives the agent loop the way the slash commands do, against a real journal and a local mock.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use akmon_journal::{EventKind, SessionGraph};
use akmon_query::{default_journal_dir, open_journal_read_only};
use uuid::Uuid;

use super::*;
use crate::message::TuiMessage;
use crate::slash_exec::{SlashEnv, handle_slash_line};
use crate::{SessionSideEffect, TuiApp};

/// Set in the child process that runs a scenario with its own `HOME` and `XDG_STATE_HOME`.
const CHILD: &str = "AKMON_TUI_TEST_CHILD";

/// Runs `scenario` in a child process with an empty home, because the journal location comes from
/// the environment. `name` is the full path of the calling test.
fn in_fresh_home(name: &str, scenario: impl AsyncFnOnce(&Path)) {
    if let Some(dir) = std::env::var_os(CHILD) {
        return tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(scenario(Path::new(&dir)));
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("project");
    std::fs::create_dir(&project).expect("project");
    let out = Command::new(std::env::current_exe().expect("exe"))
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, &project)
        .env("HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env_remove("AWS_ACCESS_KEY_ID")
        .output()
        .expect("child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Answers every chat request with a short text and records the request bodies.
fn mock_provider() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/v1", listener.local_addr().expect("addr"));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().expect("length");
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).expect("body");
            let n = {
                let mut seen = seen.lock().expect("requests");
                seen.push(String::from_utf8_lossy(&body).into_owned());
                seen.len()
            };
            let reply = format!(
                "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                serde_json::json!({ "id": "r", "choices": [{ "index": 0,
                    "delta": { "content": format!("answer {n}") }, "finish_reason": null }] }),
                serde_json::json!({ "id": "r", "choices": [{ "index": 0,
                    "delta": {}, "finish_reason": "stop" }] }),
            );
            let _ = write!(
                reader.into_inner(),
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    (url, requests)
}

/// The running agent loop with the UI state that the slash commands change.
struct Ui {
    app: TuiApp,
    env: SlashEnv,
    bridge_rx: std::sync::mpsc::Receiver<BridgeMsg>,
    errors: Vec<String>,
    agent: tokio::task::JoinHandle<()>,
    _ui_cmd_tx: mpsc::UnboundedSender<UiCommand>,
    _effect_tx: mpsc::UnboundedSender<SessionSideEffect>,
}

impl Ui {
    fn start(project: &Path, url: &str, model: &str) -> Self {
        let mut config = crate::app::tests::sample_config();
        config.project_root = project.to_path_buf();
        config.session_id = Uuid::new_v4();
        config.audit_log_path = default_audit_log_path(project, config.session_id);
        config.model_name = model.into();
        config.planner_model = "mock-planner".into();
        config.openai_compatible_url = Some(url.into());
        config.openai_compatible_key = Some("test".into());
        let mut app = TuiApp::new(config.clone());
        let shared_config = Arc::new(Mutex::new(config));
        let reload_notify = Arc::new(Notify::new());
        let (bridge_tx, bridge_rx) = std::sync::mpsc::sync_channel(512);
        let (agent_task_tx, task_rx) = mpsc::unbounded_channel();
        let (project_job_tx, _) = mpsc::unbounded_channel();
        let (ui_cmd_tx, ui_cmd_rx) = mpsc::unbounded_channel();
        let (effect_tx, effect_rx) = mpsc::unbounded_channel();
        app.session_effect_tx = Some(effect_tx.clone());
        let agent = tokio::spawn(run_agent_loop(
            Arc::clone(&shared_config),
            Arc::clone(&reload_notify),
            task_rx,
            ui_cmd_rx,
            effect_rx,
            bridge_tx,
            Arc::new(AtomicBool::new(false)),
        ));
        Self {
            app,
            env: SlashEnv {
                shared_config,
                reload_notify,
                project_job_tx,
                agent_task_tx,
            },
            bridge_rx,
            errors: Vec::new(),
            agent,
            _ui_cmd_tx: ui_cmd_tx,
            _effect_tx: effect_tx,
        }
    }

    fn slash(&mut self, line: &str) {
        handle_slash_line(&mut self.app, line, &self.env).expect("slash command");
    }

    /// Runs one turn to its end and returns the id of the session that recorded it.
    async fn turn(&mut self, task: &str, architect: bool) -> Uuid {
        let task = task.to_string();
        self.app.push_user(task.clone());
        self.env
            .agent_task_tx
            .send(AgentTurn {
                task,
                plan_only: false,
                architect,
            })
            .expect("agent loop is running");
        for _ in 0..3000 {
            while let Ok(msg) = self.bridge_rx.try_recv() {
                let cfg = self.env.shared_config.lock().expect("config").clone();
                match msg {
                    BridgeMsg::RunFinished { .. } => {
                        crate::save_session_snapshot(
                            &self.app,
                            &cfg,
                            self.app.session_started_at,
                            None,
                        )
                        .expect("snapshot");
                        return self.app.session_id;
                    }
                    BridgeMsg::SessionChanged => {
                        crate::slash_exec::sync_app_with_session(&mut self.app, &cfg);
                    }
                    BridgeMsg::Agent(AgentEvent::Error { error, .. }) => {
                        self.errors.push(error.to_string());
                    }
                    BridgeMsg::Agent(ev) => self.app.apply_agent_event(ev),
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("turn did not finish; errors: {:?}", self.errors);
    }

    /// Ends the loop, which closes the journal, and returns the collected errors.
    async fn quit(self) -> Vec<String> {
        drop(self.env);
        self.agent.await.expect("agent loop");
        self.errors
    }
}

/// Asserts that `session` verifies and returns how many user turns it recorded.
fn verified_user_turns(session: Uuid) -> usize {
    let dir = default_journal_dir().expect("journal dir");
    let journal = open_journal_read_only(&dir, session).expect("journaled session");
    let graph = journal.graph.lock().expect("graph");
    let report = graph.verify().expect("verify");
    assert!(report.is_clean(), "session {session}: {report:?}");
    let history = graph.history().expect("history");
    history
        .iter()
        .filter(|(_, event)| matches!(event.kind, EventKind::UserTurn { .. }))
        .count()
}

#[test]
fn slash_commands_that_replace_the_session_record_every_turn() {
    in_fresh_home(
        "agent::tests::slash_commands_that_replace_the_session_record_every_turn",
        async |project| {
            let (url, requests) = mock_provider();
            let mut ui = Ui::start(project, &url, "mock-a");
            let first = ui.turn("remember ZEBRA", false).await;

            ui.slash("/model mock-b");
            let other_model = ui.turn("second", false).await;
            let architect = ui.turn("third", true).await;
            ui.slash("/reset");
            let reset = ui.turn("fourth", false).await;

            assert_eq!(ui.quit().await, Vec::<String>::new());
            let ids = [first, other_model, architect, reset];
            for (i, id) in ids.iter().enumerate() {
                assert!(!ids[..i].contains(id), "{ids:?}");
                assert_eq!(verified_user_turns(*id), 1, "turn {i}");
                assert!(default_audit_log_path(project, *id).is_file(), "turn {i}");
            }
            // Model and conversation of: first, second, planner, implementer, after /reset.
            let requests = requests.lock().expect("requests");
            let sent: Vec<(String, bool)> = requests
                .iter()
                .map(|r| {
                    let body: serde_json::Value = serde_json::from_str(r).expect("json");
                    let model = body["model"].as_str().expect("model").to_string();
                    (model, r.contains("ZEBRA"))
                })
                .collect();
            let expected = [
                ("mock-a", true),
                ("mock-b", true),
                ("mock-planner", true),
                ("mock-b", true),
                ("mock-b", false),
            ]
            .map(|(model, zebra)| (model.to_string(), zebra));
            assert_eq!(sent, expected);
        },
    );
}

#[test]
fn slash_resume_continues_the_conversation_in_a_verifiable_session() {
    in_fresh_home(
        "agent::tests::slash_resume_continues_the_conversation_in_a_verifiable_session",
        async |project| {
            let (url, requests) = mock_provider();
            let mut ui = Ui::start(project, &url, "mock-a");
            let first = ui.turn("remember ZEBRA", false).await;
            ui.slash("/reset");
            let second = ui.turn("unrelated", false).await;
            assert_ne!(first, second);
            ui.slash(&format!("/resume {first}"));
            let resumed = ui.turn("what was it?", false).await;
            // A resumed transcript must not come back after /reset.
            ui.slash("/reset");
            ui.turn("anything?", false).await;
            assert_eq!(ui.quit().await, Vec::<String>::new());
            // Resuming leaves the earlier session closed and verifiable.
            assert_ne!(first, resumed);
            for id in [first, second, resumed] {
                assert_eq!(verified_user_turns(id), 1);
            }
            let requests = requests.lock().expect("requests");
            let zebra: Vec<bool> = requests.iter().map(|r| r.contains("ZEBRA")).collect();
            assert_eq!(zebra, [true, false, true, false]);
        },
    );
}

#[test]
fn a_model_without_a_provider_keeps_the_running_session() {
    in_fresh_home(
        "agent::tests::a_model_without_a_provider_keeps_the_running_session",
        async |project| {
            let (url, _requests) = mock_provider();
            let mut ui = Ui::start(project, &url, "mock-a");
            let first = ui.turn("one", false).await;
            ui.slash("/model claude-without-a-key");
            let second = ui.turn("two", false).await;
            assert_eq!(first, second);
            assert_eq!(ui.app.model_name, "mock-a");
            let errors = ui.quit().await;
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(errors[0].contains("still using mock-a"), "{errors:?}");
            assert_eq!(verified_user_turns(first), 2);
        },
    );
}

#[test]
fn a_failed_start_reports_the_error_and_unblocks_the_input() {
    in_fresh_home(
        "agent::tests::a_failed_start_reports_the_error_and_unblocks_the_input",
        async |project| {
            let (url, _requests) = mock_provider();
            let mut ui = Ui::start(project, &url, "org/needs-a-key");
            ui.turn("one", false).await;
            assert!(!ui.errors.is_empty());
            ui.slash("/model mock-a");
            let id = ui.turn("two", false).await;
            ui.quit().await;
            assert_eq!(verified_user_turns(id), 1);
        },
    );
}

#[test]
fn tui_messages_without_a_role_are_not_sent_to_the_model() {
    let messages = [
        TuiMessage::User {
            content: "hi".into(),
        },
        TuiMessage::SystemInfo {
            content: "local".into(),
        },
    ];
    let sent = crate::session_host::tui_messages_to_model_messages(&messages);
    assert_eq!(sent.len(), 1);
}
