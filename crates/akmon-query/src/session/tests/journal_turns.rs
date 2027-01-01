//! `ToolCall` and `AssistantTurn` journal events.

use super::*;

#[tokio::test]
async fn t_tool_call_event_emitted_during_dispatch() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let tool_name = "journal_emit_tool";
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "tc1".into(),
                name: tool_name.into(),
                arguments: json!({"n": 7}),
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
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let first_pc = h
        .iter()
        .position(|(_, e)| matches!(e.kind, EventKind::ProviderCall { .. }))
        .expect("ProviderCall");
    let tc_idx = h
        .iter()
        .enumerate()
        .find_map(|(i, (_, e))| matches!(e.kind, EventKind::ToolCall { .. }).then_some(i))
        .expect("ToolCall");
    assert!(
        tc_idx > first_pc,
        "ToolCall should follow first ProviderCall: {h:?}"
    );
    match &h[tc_idx].1.kind {
        EventKind::ToolCall { tool_id, .. } => assert_eq!(tool_id, tool_name),
        k => panic!("expected ToolCall, got {k:?}"),
    }
}

#[tokio::test]
async fn t_tool_call_input_output_resolvable_in_store() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let tool_name = "journal_emit_tool";
    let args = json!({"n": 7});
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "tc1".into(),
                name: tool_name.into(),
                arguments: args.clone(),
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
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let (input_hash, output_hash, side_fx) = h
        .iter()
        .find_map(|(_, e)| match &e.kind {
            EventKind::ToolCall {
                input_hash,
                output_hash,
                side_effects_hash,
                ..
            } => Some((
                input_hash.clone(),
                output_hash.clone(),
                side_effects_hash.clone(),
            )),
            _ => None,
        })
        .expect("ToolCall");
    assert!(
        side_fx.is_none(),
        "expected no side_effects_hash, got {side_fx:?}"
    );
    let expected_in = journal_test_canonical_cbor(&args);
    let expected_out = journal_test_canonical_cbor(&ToolOutput::Success {
        content: "journal-fixed".into(),
    });
    let got_in = session
        .journal
        .store
        .get(&input_hash)
        .expect("get in")
        .expect("blob in");
    let got_out = session
        .journal
        .store
        .get(&output_hash)
        .expect("get out")
        .expect("blob out");
    assert_eq!(got_in.as_ref(), expected_in.as_slice());
    assert_eq!(got_out.as_ref(), expected_out.as_slice());
}

#[tokio::test]
async fn t_multiple_tools_each_emit_tool_call() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![
                ModelToolCall {
                    id: "a".into(),
                    name: "journal_emit_a".into(),
                    arguments: json!({}),
                },
                ModelToolCall {
                    id: "b".into(),
                    name: "journal_emit_b".into(),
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
        vec![
            Box::new(JournalEmitTool {
                id: "journal_emit_a",
            }),
            Box::new(JournalEmitTool {
                id: "journal_emit_b",
            }),
        ],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let ids: Vec<String> = h
        .iter()
        .filter_map(|(_, e)| match &e.kind {
            EventKind::ToolCall { tool_id, .. } => Some(tool_id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(ids.len(), 2, "expected two ToolCall events, got {ids:?}");
    assert_ne!(ids[0], ids[1]);
    assert!(ids.contains(&"journal_emit_a".into()));
    assert!(ids.contains(&"journal_emit_b".into()));
}

#[tokio::test]
async fn t_assistant_turn_emitted_for_pure_text_response() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let seq = SeqProvider::new(vec![vec![
        Ok(StreamEvent::TextDelta {
            text: "hola".into(),
        }),
        Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        }),
    ]]);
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
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let tc_none = h.iter().find_map(|(_, e)| match &e.kind {
        EventKind::AssistantTurn {
            tool_calls_hash, ..
        } => Some(tool_calls_hash.is_none()),
        _ => None,
    });
    assert_eq!(
        tc_none,
        Some(true),
        "expected AssistantTurn with tool_calls_hash None: {h:?}"
    );
}

#[tokio::test]
async fn t_assistant_turn_emitted_with_tool_calls() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let tool_name = "journal_emit_tool";
    let model_calls = vec![ModelToolCall {
        id: "c1".into(),
        name: tool_name.into(),
        arguments: json!({"k": 1}),
    }];
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: model_calls.clone(),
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
        .run("go".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let (msg_h, tc_h) = h
        .iter()
        .find_map(|(_, e)| match &e.kind {
            EventKind::AssistantTurn {
                message_hash,
                tool_calls_hash,
            } => tool_calls_hash
                .as_ref()
                .map(|tch| (message_hash.clone(), tch.clone())),
            _ => None,
        })
        .expect("AssistantTurn with tool_calls");
    let expected_tc = crate::journal::assistant_tool_calls_cbor(&model_calls).expect("cbor");
    let got_tc = session
        .journal
        .store
        .get(&tc_h)
        .expect("get tc")
        .expect("blob tc");
    assert_eq!(got_tc.as_ref(), expected_tc.as_slice());
    let got_msg = session
        .journal
        .store
        .get(&msg_h)
        .expect("get msg")
        .expect("blob msg");
    assert_eq!(got_msg.as_ref(), b"");
}

#[tokio::test]
async fn t_assistant_turn_message_hash_resolves_to_content() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let body = "plain_body_verify";
    let seq = SeqProvider::new(vec![vec![
        Ok(StreamEvent::TextDelta { text: body.into() }),
        Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        }),
    ]]);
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
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let msg_h = h
        .iter()
        .find_map(|(_, e)| match &e.kind {
            EventKind::AssistantTurn { message_hash, .. } => Some(message_hash.clone()),
            _ => None,
        })
        .expect("AssistantTurn");
    let got = session
        .journal
        .store
        .get(&msg_h)
        .expect("get")
        .expect("blob");
    assert_eq!(got.as_ref(), body.as_bytes());
}

#[tokio::test]
async fn t_assistant_turn_failure_does_not_break_session() {
    let sid = Uuid::new_v4();
    let j = test_journal_reject_assistant_turn(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let body = "survives_journal_loss";
    let seq = SeqProvider::new(vec![vec![
        Ok(StreamEvent::TextDelta { text: body.into() }),
        Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        }),
    ]]);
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
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let (tx, mut rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    assert!(
        !h.iter()
            .any(|(_, e)| matches!(e.kind, EventKind::AssistantTurn { .. })),
        "AssistantTurn append rejected: {h:?}"
    );
    let mut saw_delta = false;
    while let Ok(e) = rx.try_recv() {
        if let AgentEvent::TextDelta { text } = e
            && text == body
        {
            saw_delta = true;
        }
    }
    assert!(saw_delta, "expected streamed TextDelta");
    let assistants: Vec<_> = session
        .context
        .iter()
        .filter(|m| m.role == MessageRole::Assistant)
        .collect();
    assert_eq!(assistants.len(), 1);
    assert_eq!(assistants[0].content, body);
}

#[tokio::test]
async fn t_full_event_sequence_for_simple_turn() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let tool_name = "journal_emit_tool";
    let model_calls = vec![ModelToolCall {
        id: "z9".into(),
        name: tool_name.into(),
        arguments: json!({}),
    }];
    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: model_calls.clone(),
        })],
        vec![
            Ok(StreamEvent::TextDelta { text: "fin".into() }),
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
        .run("one".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let tags = journal_event_kind_tags(&h);
    let expected = vec![
        "SessionStart",
        "UserTurn",
        "ProviderCall",
        "PermissionGate",
        "ToolCall",
        "AssistantTurn",
        "ProviderCall",
        "AssistantTurn",
    ];
    assert_eq!(tags, expected, "unexpected sequence: {h:?}");
}
