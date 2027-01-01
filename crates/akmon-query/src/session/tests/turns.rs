//! Turn loop, limits, usage totals, evidence and handoff.

use super::*;

#[test]
fn session_starts_idle() {
    let tmp = tempfile::tempdir().expect("tmp");
    let s = AgentSession::new(
        AgentConfig {
            max_iterations: 25,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        test_journal(),
    )
    .unwrap();
    assert!(matches!(s.state(), AgentState::Idle));
}

#[test]
fn iteration_limit_second_attempt_errors() {
    let config = AgentConfig {
        max_iterations: 1,
        confirmation_timeout_secs: 30,
        session_id: Uuid::nil(),
        auto_commit: false,
        max_completion_tokens: None,
        subagent_style: false,
        max_budget_usd: None,
        fallback_model: None,
        model_estimates: Vec::new(),
    };
    assert!(check_iteration_limit(0, &config).is_ok());
    assert_eq!(
        check_iteration_limit(1, &config),
        Err(AgentError::IterationLimitReached { limit: 1 })
    );
}

#[tokio::test]
async fn max_tokens_then_end_turn_continues_without_error() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![
        vec![
            Ok(StreamEvent::TextDelta {
                text: "partial".into(),
            }),
            Ok(StreamEvent::Done {
                stop_reason: StopReason::MaxTokens,
                tool_calls: vec![],
            }),
        ],
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        })],
    ]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (tx, mut rx) = mpsc::channel(64);
    let mut no_policy = None;
    let r = session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        session.result_text().contains("partial"),
        "result_text={}",
        session.result_text()
    );

    let mut saw_trunc_status = false;
    while let Ok(e) = rx.try_recv() {
        if let AgentEvent::StatusInfo { message } = e
            && message.contains("truncated, continuing")
            && message.contains("(1/3)")
        {
            saw_trunc_status = true;
        }
    }
    assert!(saw_trunc_status, "expected continuation StatusInfo");
}

#[tokio::test]
async fn max_tokens_with_tool_calls_errors() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![vec![Ok(StreamEvent::Done {
        stop_reason: StopReason::MaxTokens,
        tool_calls: vec![ModelToolCall {
            id: "t".into(),
            name: "read_file".into(),
            arguments: json!({}),
        }],
    })]]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    let err = session
        .run("t".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect_err("expected model error");
    assert!(matches!(err, AgentError::ModelError { .. }), "got {err:?}");
}

#[tokio::test]
async fn multi_turn_unknown_tool_then_end_turn_emits_completed_and_done() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "c1".into(),
                name: "unknown_x".into(),
                arguments: json!({}),
            }],
        })],
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        })],
    ]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (tx, mut rx) = mpsc::channel(64);
    let mut no_policy = None;
    let r = session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await;
    assert!(r.is_ok());

    let mut names = Vec::new();
    while let Ok(e) = rx.try_recv() {
        match e {
            AgentEvent::ToolCallDispatched { name, .. } => names.push(format!("disp:{name}")),
            AgentEvent::ToolCallCompleted { name, success, .. } => {
                names.push(format!("done:{name}:{success}"))
            }
            AgentEvent::Done => names.push("Done".into()),
            _ => {}
        }
    }
    assert!(
        !names.iter().any(|s| s.starts_with("disp:")),
        "unknown tool must not emit ToolCallDispatched, got {names:?}"
    );
    assert!(
        names.iter().any(|s| s.contains("unknown_x")),
        "expected unknown tool completion, got {names:?}"
    );
    assert!(
        names.iter().any(|s| s == "Done"),
        "expected Done, got {names:?}"
    );
}

#[tokio::test]
async fn iteration_limit_on_repeated_tool_use() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let tool_round = vec![Ok(StreamEvent::Done {
        stop_reason: StopReason::ToolUse,
        tool_calls: vec![ModelToolCall {
            id: "c1".into(),
            name: "missing".into(),
            arguments: json!({}),
        }],
    })];
    let seq = SeqProvider::new(vec![tool_round.clone(), tool_round.clone(), tool_round]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 2,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    let err = session
        .run("t".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect_err("expected iteration error");
    assert!(
        matches!(err, AgentError::IterationLimitReached { limit: 2 }),
        "got {err:?}"
    );
}

#[tokio::test]
async fn unknown_tool_yields_completed_failure() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "x".into(),
                name: "nope".into(),
                arguments: json!({}),
            }],
        })],
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        })],
    ]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (tx, mut rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("hi".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");

    let mut saw = false;
    while let Ok(e) = rx.try_recv() {
        if let AgentEvent::ToolCallCompleted {
            success: false,
            message,
            name,
            ..
        } = e
            && name == "nope"
            && message.contains("tool not found")
        {
            saw = true;
        }
    }
    assert!(saw, "expected failed ToolCallCompleted for unknown tool");
}

#[tokio::test]
async fn session_accumulates_usage_totals_across_model_rounds() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    tokio::fs::write(dir.path().join("f.txt"), b"x")
        .await
        .expect("w");

    let seq = SeqProvider::new(vec![
        vec![
            Ok(StreamEvent::UsageReport(UsageReport {
                input_tokens: 100,
                output_tokens: 5,
                cache_creation_tokens: 80,
                cache_read_tokens: 0,
            })),
            Ok(StreamEvent::Done {
                stop_reason: StopReason::ToolUse,
                tool_calls: vec![ModelToolCall {
                    id: "1".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "f.txt"}),
                }],
            }),
        ],
        vec![
            Ok(StreamEvent::UsageReport(UsageReport {
                input_tokens: 200,
                output_tokens: 12,
                cache_creation_tokens: 0,
                cache_read_tokens: 150,
            })),
            Ok(StreamEvent::Done {
                stop_reason: StopReason::EndTurn,
                tool_calls: vec![],
            }),
        ],
    ]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::AutoApproveReads {
            confirm_writes: true,
        })),
        Arc::new(seq),
        vec![Box::new(akmon_tools::ReadFileTool::new())],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (ev_tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), ev_tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");

    assert_eq!(session.total_input_tokens(), 300);
    assert_eq!(session.total_cache_read_tokens(), 150);
    assert_eq!(session.total_output_tokens(), 17);
    let last = session.last_usage().expect("last usage");
    assert_eq!(last.input_tokens, 200);
    assert_eq!(last.cache_read_tokens, 150);
}

#[tokio::test]
async fn result_text_accumulates_text_deltas() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![vec![
        Ok(StreamEvent::TextDelta { text: "hel".into() }),
        Ok(StreamEvent::TextDelta { text: "lo".into() }),
        Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        }),
    ]]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("t".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    assert_eq!(session.result_text(), "hello");
}

/// AGT-04 regression: a multibyte char straddling byte 2000 must not panic.
#[tokio::test]
async fn assistant_snippet_truncation_is_char_boundary_safe() {
    let dir = tempfile::tempdir().expect("tmp");
    let text = format!("{}€{}", "a".repeat(1999), "b".repeat(10));
    let seq = SeqProvider::new(vec![vec![
        Ok(StreamEvent::TextDelta { text }),
        Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        }),
    ]]);
    let config = AgentConfig {
        session_id: Uuid::nil(),
        ..AgentConfig::default()
    };
    let policy = Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll));
    let sandbox = test_sandbox(dir.path());
    let mut session = AgentSession::new(
        config,
        policy,
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();
    let (tx, _rx) = mpsc::channel(64);
    session
        .run("t".into(), tx, &mut None, &mut None, None)
        .await
        .expect("run");
    let snippet = session.last_assistant_snippet.as_deref().unwrap_or("");
    assert_eq!(snippet, "a".repeat(1999));
}

#[tokio::test]
async fn audit_events_roundtrip_as_jsonl_after_run() {
    use akmon_core::write_audit_jsonl;

    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![vec![Ok(StreamEvent::Done {
        stop_reason: StopReason::EndTurn,
        tool_calls: vec![],
    })]]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("t".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");

    let audit_file = dir.path().join("audit.jsonl");
    write_audit_jsonl(&audit_file, session.audit_events()).expect("write audit");

    let contents = std::fs::read_to_string(&audit_file).expect("read audit");
    assert!(!contents.trim().is_empty());
    for line in contents.lines() {
        let parsed: akmon_core::AuditChainRecord =
            serde_json::from_str(line).expect("valid AuditChainRecord JSONL line");
        assert!(parsed.event.to_json().is_ok());
    }
}

#[tokio::test]
async fn replay_metadata_present_and_does_not_expose_prompt_secret() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![vec![Ok(StreamEvent::Done {
        stop_reason: StopReason::EndTurn,
        tool_calls: vec![],
    })]]);

    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let secret = "sk-test-secret-in-user-task";
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run(secret.to_string(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");

    let replay = session.replay_metadata().expect("replay metadata");
    let serialized = serde_json::to_string(replay).expect("serialize");
    assert!(!serialized.contains(secret));
    assert!(replay.prompt_assembly_hash.is_some());
}

#[tokio::test]
async fn evidence_data_sorts_and_dedups_files() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![vec![Ok(StreamEvent::Done {
        stop_reason: StopReason::EndTurn,
        tool_calls: vec![],
    })]]);
    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    session.modified_paths = vec![
        PathBuf::from("b.rs"),
        PathBuf::from("a.rs"),
        PathBuf::from("a.rs"),
    ];
    let evidence = session.evidence_data();
    assert_eq!(
        evidence.files_touched,
        vec!["a.rs".to_string(), "b.rs".to_string()]
    );
    assert!(evidence.replay_metadata.is_some());
}

#[test]
fn should_write_handoff_requires_min_turns_and_signal() {
    let tmp = tempfile::tempdir().expect("tmp");
    let mut s = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        test_journal(),
    )
    .unwrap();
    assert!(!crate::specs_and_handoff::should_write_handoff(&s));
    s.user_turns_finished = crate::specs_and_handoff::MIN_USER_TURNS_FOR_HANDOFF;
    assert!(!crate::specs_and_handoff::should_write_handoff(&s));
    s.last_assistant_snippet = Some("done".into());
    assert!(crate::specs_and_handoff::should_write_handoff(&s));
}

#[test]
fn write_handoff_file_writes_when_eligible() {
    let tmp = tempfile::tempdir().expect("tmp");
    let mut s = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: Uuid::nil(),
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        test_journal(),
    )
    .unwrap();
    s.user_turns_finished = crate::specs_and_handoff::MIN_USER_TURNS_FOR_HANDOFF;
    s.last_assistant_snippet = Some("summary".into());
    crate::specs_and_handoff::write_handoff_file(&s, tmp.path(), "test-model").expect("handoff");
    let body =
        std::fs::read_to_string(crate::specs_and_handoff::handoff_path(tmp.path())).expect("read");
    assert!(body.contains("test-model"));
    assert!(body.contains("summary"));
}
