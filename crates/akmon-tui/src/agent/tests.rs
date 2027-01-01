//! Drives the agent loop the way the slash commands do, against a real journal and a local mock.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use akmon_journal::{EventKind, ObjectStore, SessionGraph};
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
        // One thread, so that the agent task never starts before the scenario first waits. That is
        // the order in which a slash command reaches a loop that has not run yet.
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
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
        config.session_id = Uuid::new_v4();
        config.audit_log_path = default_audit_log_path(project, config.session_id);
        Self::start_with(config, project, url, model)
    }

    /// [`Self::start`] with the session, audit log and resumed conversation of `config`.
    fn start_with(mut config: TuiLaunchConfig, project: &Path, url: &str, model: &str) -> Self {
        config.project_root = project.to_path_buf();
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
                        crate::session_persist::save_finished_turn(
                            &self.app,
                            &cfg,
                            self.app.session_started_at,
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
                    BridgeMsg::StatusInfo(message) => self.app.push_system_info(message),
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

/// The earlier session that the record of `session` says it goes on from.
fn continued_session(session: Uuid) -> Option<Uuid> {
    let dir = default_journal_dir().expect("journal dir");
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
fn a_prompt_that_was_never_shown_is_denied_automatically_and_not_by_the_user() {
    let reply = policy_reply(UiCommand::DenyUnattended {
        reason: "not shown".into(),
    });
    assert_eq!(
        reply,
        Some(InteractivePolicyReply::deny_unattended("not shown"))
    );
    let by_user = policy_reply(UiCommand::Confirm {
        allow: false,
        remember_for_session: true,
        allow_all_writes_session: true,
        shell_allow_prefix: Some("git".into()),
    });
    assert_eq!(by_user, Some(InteractivePolicyReply::deny()));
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
            // The planner goes on from `other_model` too, but only the main session says so.
            let notices = ui.app.messages.iter().filter(|m| {
                matches!(m, TuiMessage::SystemInfo { content }
                    if content.contains(&format!("Continuing session {other_model}")))
            });
            assert_eq!(notices.count(), 1, "{:?}", ui.app.messages);
            ui.slash("/reset");
            let reset = ui.turn("fourth", false).await;

            assert_eq!(ui.quit().await, Vec::<String>::new());
            let ids = [first, other_model, architect, reset];
            for (i, id) in ids.iter().enumerate() {
                assert!(!ids[..i].contains(id), "{ids:?}");
                assert_eq!(verified_user_turns(*id), 1, "turn {i}");
                assert!(default_audit_log_path(project, *id).is_file(), "turn {i}");
            }
            // /model and /architect go on with the conversation, /reset does not.
            assert_eq!(continued_session(first), None);
            assert_eq!(continued_session(other_model), Some(first));
            assert_eq!(continued_session(architect), Some(other_model));
            assert_eq!(continued_session(reset), None);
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
            let notices = ui.app.messages.iter().filter(|m| {
                matches!(m, TuiMessage::SystemInfo { content }
                    if content.contains(&first.to_string()[..8])
                        && content.contains(&resumed.to_string()[..8]))
            });
            assert_eq!(notices.count(), 1, "{:?}", ui.app.messages);
            // A resumed transcript must not come back after /reset.
            ui.slash("/reset");
            ui.turn("anything?", false).await;
            assert_eq!(ui.quit().await, Vec::<String>::new());
            // Resuming leaves the earlier session closed and verifiable.
            assert_ne!(first, resumed);
            assert_eq!(continued_session(resumed), Some(first));
            assert_eq!(continued_session(second), None);
            for id in [first, second, resumed] {
                assert_eq!(verified_user_turns(id), 1);
            }
            let requests = requests.lock().expect("requests");
            let zebra: Vec<bool> = requests.iter().map(|r| r.contains("ZEBRA")).collect();
            assert_eq!(zebra, [true, false, true, false]);
        },
    );
}

/// The session `akmon --continue` would pick up in `project`.
fn last_session(project: &Path) -> Uuid {
    let index = crate::SessionIndex::load();
    let entry = index.get_for_project(project).expect("recorded session");
    entry.session_id.parse().expect("session id")
}

#[test]
fn a_continued_conversation_becomes_the_last_one_for_the_next_continue() {
    in_fresh_home(
        "agent::tests::a_continued_conversation_becomes_the_last_one_for_the_next_continue",
        async |project| {
            // `akmon --task "remember ZEBRA"`, then `akmon --continue`.
            let headless = Uuid::new_v4();
            crate::SessionIndex::load().record(
                project,
                crate::SessionEntry {
                    session_id: headless.to_string(),
                    model: "mock-a".into(),
                    started_at: "2026-01-01T00:00:00+00:00".into(),
                    turn_count: 1,
                },
            );
            let mut config = crate::app::tests::sample_config();
            config.session_id = headless;
            config.journal_resume = true;
            config.resume_messages = Some(vec![TuiMessage::User {
                content: "remember ZEBRA".into(),
            }]);
            let (url, _requests) = mock_provider();
            let mut ui = Ui::start_with(config, project, &url, "mock-a");
            let continued = ui.turn("now remember GIRAFFE", false).await;
            assert_ne!(continued, headless);
            assert_eq!(last_session(project), continued);
            let index = crate::SessionIndex::load();
            let entry = index.get_for_project(project).expect("entry");
            assert!(entry.started_at.ends_with("+00:00"), "{}", entry.started_at);
            let saved = crate::session_file_path_for(continued).expect("home");
            let saved = std::fs::read_to_string(saved).expect("transcript");
            assert!(
                saved.contains("ZEBRA") && saved.contains("GIRAFFE"),
                "{saved}"
            );
            // The same holds for the session after an id change inside the UI.
            ui.slash("/model mock-b");
            let other_model = ui.turn("third", false).await;
            assert_ne!(other_model, continued);
            assert_eq!(last_session(project), other_model);
            // A new session without a turn is not a conversation yet.
            ui.slash("/reset");
            ui.quit().await;
            assert_eq!(last_session(project), other_model);
            assert_eq!(continued_session(continued), Some(headless));
            assert_eq!(continued_session(other_model), Some(continued));
        },
    );
}

#[test]
fn the_ui_records_the_last_session_at_the_end_of_a_turn_or_when_left_inside_one() {
    in_fresh_home(
        "agent::tests::the_ui_records_the_last_session_at_the_end_of_a_turn_or_when_left_inside_one",
        async |project| {
            let start = || {
                let mut config = crate::app::tests::sample_config();
                config.project_root = project.to_path_buf();
                config.session_id = Uuid::new_v4();
                let mut app = TuiApp::new(config.clone());
                app.push_user("hello".into());
                app.runtime.agent_running = true;
                (app, Arc::new(Mutex::new(config)))
            };
            let (mut app, shared) = start();
            let finished = app.session_id;
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            tx.send(BridgeMsg::RunFinished {
                captured_plan: None,
                plan_saved_path: None,
            })
            .expect("bridge");
            crate::runner::drain_bridge_messages(
                &mut app,
                &rx,
                10,
                80,
                &shared,
                &Arc::new(AtomicBool::new(false)),
                &Arc::new(Notify::new()),
            );
            assert_eq!(last_session(project), finished);

            let (left_running, left_shared) = start();
            crate::runner::save_session_best_effort(&left_running, &left_shared);
            assert_eq!(last_session(project), left_running.session_id);

            // Leaving the idle UI must not hide a conversation recorded since its last turn.
            crate::runner::save_session_best_effort(&app, &shared);
            assert_eq!(last_session(project), left_running.session_id);
        },
    );
}

/// Session ids found in the audit log at `path`.
fn audited_sessions(path: &Path) -> Vec<String> {
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let mut ids: Vec<String> = raw
        .lines()
        .filter_map(|line| {
            let record: serde_json::Value = serde_json::from_str(line).expect("audit record");
            record["session_id"].as_str().map(str::to_owned)
        })
        .collect();
    ids.dedup();
    ids
}

#[test]
fn a_chosen_audit_log_goes_to_the_first_session_that_records_something() {
    in_fresh_home(
        "agent::tests::a_chosen_audit_log_goes_to_the_first_session_that_records_something",
        async |project| {
            let (url, _requests) = mock_provider();
            let cases = [
                (None, false),
                (Some("/model mock-b"), false),
                (Some("/reset"), false),
                (None, true),
            ];
            for (i, (command, architect)) in cases.into_iter().enumerate() {
                let custom = project.join(format!("custom-{i}.jsonl"));
                let mut config = crate::app::tests::sample_config();
                config.session_id = Uuid::new_v4();
                config.audit_log_path.clone_from(&custom);
                let mut ui = Ui::start_with(config, project, &url, "mock-a");
                if let Some(command) = command {
                    ui.slash(command);
                }
                let first = ui.turn("one", architect).await;
                assert_eq!(audited_sessions(&custom), [first.to_string()], "case {i}");
                assert_eq!(ui.app.audit_log_path, custom, "case {i}");

                // The next session must not overwrite it, and the user is told where it logs.
                ui.slash("/reset");
                let next = ui.turn("two", false).await;
                let next_log = default_audit_log_path(project, next);
                assert_eq!(audited_sessions(&custom), [first.to_string()], "case {i}");
                assert_eq!(audited_sessions(&next_log), [next.to_string()], "case {i}");
                let named = ui.app.messages.iter().any(|m| {
                    matches!(m, TuiMessage::SystemInfo { content }
                        if content.contains(&custom.display().to_string())
                            && content.contains(&next_log.display().to_string()))
                });
                assert!(named, "case {i}: {:?}", ui.app.messages);
                assert_eq!(ui.quit().await, Vec::<String>::new());
            }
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
