//! `PermissionGate` journal events.

use super::*;

#[tokio::test]
async fn t_permission_gate_emitted_for_automatic_allow() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let tool_name = "journal_emit_tool";
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "g1".into(),
                name: tool_name.into(),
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
            session_id: sid,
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
        vec![Box::new(JournalEmitTool { id: tool_name })],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("t".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let (pid, dec) = last_permission_gate_before_tool_call(&h).expect("pg before tc");
    assert_eq!(pid, "tool:auto");
    assert_eq!(dec, "allowed");
}

#[tokio::test]
async fn t_permission_gate_emitted_for_denial() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let tool_name = "journal_emit_tool";
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "g1".into(),
                name: tool_name.into(),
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
            session_id: sid,
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(seq),
        vec![Box::new(JournalEmitTool { id: tool_name })],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("t".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    assert!(
        !h.iter()
            .any(|(_, e)| matches!(e.kind, EventKind::ToolCall { .. })),
        "denied tool must not execute: {h:?}"
    );
    let pg = h.iter().find_map(|(_, e)| match &e.kind {
        EventKind::PermissionGate {
            policy_id,
            decision,
            ..
        } => Some((policy_id.as_str(), decision.as_str())),
        _ => None,
    });
    let (pid, dec) = pg.expect("PermissionGate");
    assert_eq!(pid, "tool:auto");
    assert_eq!(dec, "denied");
}

#[tokio::test]
async fn t_permission_gate_emitted_for_interactive_confirmation() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "w1".into(),
                name: "write_file".into(),
                arguments: json!({"path": "out.txt", "content": "x"}),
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
            session_id: sid,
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
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let (tx, _rx) = mpsc::channel(64);
    let mut policy_opt = Some(policy_rx);
    session
        .run("task".into(), tx, &mut policy_opt, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let (pid, dec) = last_permission_gate_before_tool_call(&h).expect("pg before tc");
    assert_eq!(pid, "interactive");
    assert_eq!(dec, "allowed");
    assert!(tmp.path().join("out.txt").is_file());
}

#[tokio::test]
async fn t_permission_gate_emitted_for_remembered_approval() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "w1".into(),
                name: "write_file".into(),
                arguments: json!({"path": "mem.txt", "content": "y"}),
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
            session_id: sid,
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
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    session.test_set_permission_allow_all_writes(true);
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let (pid, dec) = last_permission_gate_before_tool_call(&h).expect("pg before tc");
    assert_eq!(pid, "remembered:write");
    assert_eq!(dec, "allowed");
    assert!(tmp.path().join("mem.txt").is_file());
}

#[tokio::test]
async fn t_permission_gate_failure_does_not_break_policy() {
    let sid = Uuid::new_v4();
    let j = test_journal_reject_permission_gate(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    tokio::fs::write(tmp.path().join("f.txt"), b"z")
        .await
        .expect("w");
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
    let mut session = AgentSession::new(
        AgentConfig {
            max_iterations: 5,
            confirmation_timeout_secs: 30,
            session_id: sid,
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
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("go".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let n_pg = h
        .iter()
        .filter(|(_, e)| matches!(e.kind, EventKind::PermissionGate { .. }))
        .count();
    assert_eq!(n_pg, 0, "PermissionGate append was rejected");
    assert!(
        h.iter()
            .any(|(_, e)| matches!(e.kind, EventKind::ToolCall { .. })),
        "tool should still run: {h:?}"
    );
    let tool_msgs: Vec<_> = session
        .context
        .iter()
        .filter(|m| m.role == MessageRole::Tool)
        .collect();
    assert_eq!(tool_msgs.len(), 1);
    assert!(tool_msgs[0].content.contains('z'));
}

#[tokio::test]
async fn patched_files_are_listed_as_touched() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    std::fs::write(tmp.path().join("a.txt"), "a\n").expect("a");
    std::fs::write(tmp.path().join("b.txt"), "b\n").expect("b");
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "w1".into(),
                name: "patch".into(),
                arguments: json!({"patch": "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+A\n--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-b\n+B\n"}),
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
            session_id: sid,
            auto_commit: false,
            max_completion_tokens: None,
            subagent_style: false,
            max_budget_usd: None,
            fallback_model: None,
            model_estimates: Vec::new(),
        },
        Arc::new(PolicyEngine::new(PolicyEngineMode::Interactive)),
        Arc::new(seq),
        vec![Box::new(akmon_tools::PatchTool::new())],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    session.test_set_permission_allow_all_writes(true);
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("b.txt")).expect("b"),
        "B\n"
    );
    assert_eq!(
        session.modified_paths,
        [PathBuf::from("a.txt"), PathBuf::from("b.txt")]
    );
}
