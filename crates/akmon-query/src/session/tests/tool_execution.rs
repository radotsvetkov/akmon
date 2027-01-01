//! Parallel tool execution, result order and reliability metrics.

use super::*;

#[tokio::test]
async fn two_parallel_reads_context_order_matches_request_order() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let p1 = dir.path().join("a.txt");
    let p2 = dir.path().join("b.txt");
    tokio::fs::write(&p1, b"alpha").await.expect("w");
    tokio::fs::write(&p2, b"beta").await.expect("w");

    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![
                ModelToolCall {
                    id: "1".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "a.txt"}),
                },
                ModelToolCall {
                    id: "2".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "b.txt"}),
                },
            ],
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
        .run("x".into(), ev_tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");

    let tool_msgs: Vec<_> = session
        .context
        .iter()
        .filter(|m| m.role == MessageRole::Tool)
        .collect();
    assert_eq!(tool_msgs.len(), 2);
    assert!(tool_msgs[0].content.contains("a.txt") || tool_msgs[0].content.contains("alpha"));
    assert!(tool_msgs[1].content.contains("b.txt") || tool_msgs[1].content.contains("beta"));
    assert!(tool_msgs[0].content.contains("\"tool_call_id\":\"1\""));
    assert!(tool_msgs[1].content.contains("\"tool_call_id\":\"2\""));
}

#[tokio::test]
async fn parallel_delay_tools_complete_in_wall_time_not_sum() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());

    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![
                ModelToolCall {
                    id: "a".into(),
                    name: "d100a".into(),
                    arguments: json!({}),
                },
                ModelToolCall {
                    id: "b".into(),
                    name: "d100b".into(),
                    arguments: json!({}),
                },
            ],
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
        Arc::new(PolicyEngine::new(PolicyEngineMode::AutoApproveReads {
            confirm_writes: true,
        })),
        Arc::new(seq),
        vec![
            Box::new(DelayTool {
                id: "d100a",
                ms: 100,
            }),
            Box::new(DelayTool {
                id: "d100b",
                ms: 100,
            }),
        ],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (ev_tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    let t0 = Instant::now();
    session
        .run("x".into(), ev_tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_millis() < 180,
        "expected ~100ms parallel wall time, got {elapsed:?}"
    );
}

#[tokio::test]
async fn policy_denies_one_parallel_call_other_still_executes() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let p = dir.path().join("r.txt");
    tokio::fs::write(&p, b"ok").await.expect("w");

    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![
                ModelToolCall {
                    id: "r1".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "r.txt"}),
                },
                ModelToolCall {
                    id: "w1".into(),
                    name: "write_file".into(),
                    arguments: json!({"path": "x.txt", "content": "n"}),
                },
            ],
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
        Arc::new(PolicyEngine::new(PolicyEngineMode::AutoApproveReads {
            confirm_writes: false,
        })),
        Arc::new(seq),
        vec![
            Box::new(akmon_tools::ReadFileTool::new()),
            Box::new(akmon_tools::WriteFileTool::new()),
        ],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (ev_tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("x".into(), ev_tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");

    let tool_msgs: Vec<_> = session
        .context
        .iter()
        .filter(|m| m.role == MessageRole::Tool)
        .collect();
    assert_eq!(tool_msgs.len(), 2);
    assert!(
        tool_msgs[0].content.contains("ok"),
        "first tool should be successful read, got {}",
        tool_msgs[0].content
    );
    assert!(
        tool_msgs[1].content.contains("policy denied")
            || tool_msgs[1].content.contains("PermissionDenied"),
        "second should be write denial, got {}",
        tool_msgs[1].content
    );
}

#[tokio::test]
async fn reliability_metrics_track_tool_success_failure_policy_denial_and_latency() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let p = dir.path().join("r.txt");
    tokio::fs::write(&p, b"ok").await.expect("w");
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![
                ModelToolCall {
                    id: "r1".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "r.txt"}),
                },
                ModelToolCall {
                    id: "w1".into(),
                    name: "write_file".into(),
                    arguments: json!({"path": "x.txt", "content": "n"}),
                },
            ],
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
        Arc::new(PolicyEngine::new(PolicyEngineMode::AutoApproveReads {
            confirm_writes: false,
        })),
        Arc::new(seq),
        vec![
            Box::new(akmon_tools::ReadFileTool::new()),
            Box::new(akmon_tools::WriteFileTool::new()),
        ],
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

    let m = session.reliability_metrics();
    assert_eq!(m.tool_calls_total, 2);
    assert_eq!(m.tool_calls_success, 1);
    assert_eq!(m.tool_calls_failure, 1);
    assert_eq!(m.policy_denials_total, 1);
    assert!(m.tool_latency_ms_total >= m.tool_latency_ms_avg);
    assert!(m.tool_latency_ms_p95.is_some());
    let evidence = session.evidence_data();
    assert_eq!(evidence.reliability_metrics.tool_calls_total, 2);
}

#[tokio::test]
async fn reliability_metrics_count_retry_continuations() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::MaxTokens,
            tool_calls: vec![],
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
    let (ev_tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), ev_tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    assert_eq!(session.reliability_metrics().retries_total, 1);
}

#[tokio::test]
async fn reliability_metrics_count_tool_timeout_failures() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "t1".into(),
                name: "timeout_tool".into(),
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
        Arc::new(PolicyEngine::new(PolicyEngineMode::AutoApproveReads {
            confirm_writes: true,
        })),
        Arc::new(seq),
        vec![Box::new(TimeoutTool)],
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
    let m = session.reliability_metrics();
    assert_eq!(m.tool_calls_failure, 1);
    assert_eq!(m.timeouts_total, 1);
}

#[tokio::test]
async fn tool_results_appended_in_request_order_not_completion_order() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());

    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![
                ModelToolCall {
                    id: "slow".into(),
                    name: "slow_z".into(),
                    arguments: json!({}),
                },
                ModelToolCall {
                    id: "fast".into(),
                    name: "fast_a".into(),
                    arguments: json!({}),
                },
            ],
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
        Arc::new(PolicyEngine::new(PolicyEngineMode::AutoApproveReads {
            confirm_writes: true,
        })),
        Arc::new(seq),
        vec![
            Box::new(DelayTool {
                id: "slow_z",
                ms: 120,
            }),
            Box::new(DelayTool {
                id: "fast_a",
                ms: 15,
            }),
        ],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (ev_tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("x".into(), ev_tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");

    let tool_msgs: Vec<_> = session
        .context
        .iter()
        .filter(|m| m.role == MessageRole::Tool)
        .collect();
    assert_eq!(tool_msgs.len(), 2);
    assert!(
        tool_msgs[0].content.contains("done-slow_z"),
        "first slot must be slow tool (request order), got {}",
        tool_msgs[0].content
    );
    assert!(
        tool_msgs[1].content.contains("done-fast_a"),
        "second slot must be fast tool, got {}",
        tool_msgs[1].content
    );
}

#[tokio::test]
async fn third_write_file_in_same_assistant_message_is_rejected() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());

    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![
                ModelToolCall {
                    id: "w1".into(),
                    name: "write_file".into(),
                    arguments: json!({"path": "a.txt", "content": "a"}),
                },
                ModelToolCall {
                    id: "w2".into(),
                    name: "write_file".into(),
                    arguments: json!({"path": "b.txt", "content": "b"}),
                },
                ModelToolCall {
                    id: "w3".into(),
                    name: "write_file".into(),
                    arguments: json!({"path": "c.txt", "content": "c"}),
                },
            ],
        })],
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        })],
    ]);

    let (policy_tx, policy_rx) = mpsc::channel::<InteractivePolicyReply>(8);
    policy_tx
        .send(InteractivePolicyReply::allow_once())
        .await
        .expect("policy sender");
    policy_tx
        .send(InteractivePolicyReply::allow_once())
        .await
        .expect("policy sender");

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
        Arc::new(PolicyEngine::new(PolicyEngineMode::Interactive)),
        Arc::new(seq),
        vec![Box::new(akmon_tools::WriteFileTool::new())],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (ev_tx, _rx) = mpsc::channel(64);
    let mut policy_opt = Some(policy_rx);
    session
        .run("x".into(), ev_tx, &mut policy_opt, &mut None, None)
        .await
        .expect("run");

    let tool_msgs: Vec<_> = session
        .context
        .iter()
        .filter(|m| m.role == MessageRole::Tool)
        .collect();
    assert_eq!(tool_msgs.len(), 3, "one tool result per call");
    let third: serde_json::Value = serde_json::from_str(&tool_msgs[2].content).expect("json");
    assert_eq!(third["output"]["status"], "error");
    assert!(
        third["output"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("Only two write_file")),
        "expected cap message, got {:?}",
        third["output"]["message"]
    );
    assert!(dir.path().join("a.txt").is_file());
    assert!(dir.path().join("b.txt").is_file());
    assert!(!dir.path().join("c.txt").exists());
}

#[tokio::test]
async fn tool_success_appends_tool_role_message() {
    let dir = tempfile::tempdir().expect("tmp");
    let p = dir.path().join("f.txt");
    tokio::fs::write(&p, b"hello").await.expect("write");
    let sandbox = test_sandbox(dir.path());

    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "r1".into(),
                name: "read_file".into(),
                arguments: json!({"path": "f.txt"}),
            }],
        })],
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        })],
    ]);

    let (policy_tx, policy_rx) = mpsc::channel::<InteractivePolicyReply>(4);
    let _ = policy_tx.send(InteractivePolicyReply::allow_once()).await;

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
        Arc::new(PolicyEngine::new(PolicyEngineMode::Interactive)),
        Arc::new(seq),
        vec![Box::new(akmon_tools::ReadFileTool::new())],
        sandbox,
        None,
        false,
        test_journal(),
    )
    .unwrap();

    let (ev_tx, _ev_rx) = mpsc::channel(64);
    let mut policy_opt = Some(policy_rx);
    session
        .run("read".into(), ev_tx, &mut policy_opt, &mut None, None)
        .await
        .expect("run");

    let tool_msgs: Vec<_> = session
        .context
        .iter()
        .filter(|m| m.role == MessageRole::Tool)
        .collect();
    assert_eq!(tool_msgs.len(), 1);
    assert!(tool_msgs[0].content.contains("hello"));
    assert!(tool_msgs[0].content.contains("read_file"));
}
