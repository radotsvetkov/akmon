//! Session start and end, user turn and provider call journal events.

use super::*;

#[test]
fn journal_session_start_emitted_once_at_new() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let s = AgentSession::new(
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
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let h = s.journal_history_snapshot().expect("history");
    assert_eq!(h.len(), 1);
    assert!(matches!(h[0].1.kind, EventKind::SessionStart { .. }));
    let head = {
        let guard = s
            .journal
            .graph
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.head().expect("head query")
    };
    assert_eq!(head, Some(h[0].0.clone()));
}

fn config_hash_from_session_start(s: &AgentSession<MemoryObjectStore, MemorySessionGraph>) -> Hash {
    let h = s.journal_history_snapshot().expect("history");
    match &h[0].1.kind {
        EventKind::SessionStart { config_hash, .. } => config_hash.clone(),
        k => panic!("expected SessionStart, got {k:?}"),
    }
}

#[test]
fn t_session_config_hash_deterministic() {
    let sid = Uuid::new_v4();
    let cfg = AgentConfig {
        max_iterations: 11,
        confirmation_timeout_secs: 45,
        session_id: sid,
        auto_commit: true,
        max_completion_tokens: Some(4096),
        subagent_style: true,
        max_budget_usd: Some(2.25),
        fallback_model: Some("fallback-model-id".into()),
        model_estimates: Vec::new(),
    };
    let tmp = tempfile::tempdir().expect("tmp");
    let j1 = test_journal_sid(sid);
    let s1 = AgentSession::new(
        cfg.clone(),
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j1,
    )
    .expect("s1");
    let c1 = config_hash_from_session_start(&s1);
    drop(s1);

    let j2 = test_journal_sid(sid);
    let s2 = AgentSession::new(
        cfg.clone(),
        Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j2,
    )
    .expect("s2");
    let c2 = config_hash_from_session_start(&s2);
    assert_eq!(c1, c2);
}

#[tokio::test]
async fn t_user_turn_emitted_after_prepare() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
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
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let task = "known user turn text";
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run(task.into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    assert_eq!(h.len(), 4, "{h:?}");
    assert!(matches!(h[0].1.kind, EventKind::SessionStart { .. }));
    let prompt_hash = match &h[1].1.kind {
        EventKind::UserTurn { prompt_hash } => prompt_hash.clone(),
        ref k => panic!("expected UserTurn, got {k:?}"),
    };
    assert!(
        matches!(h[2].1.kind, EventKind::ProviderCall { .. }),
        "expected ProviderCall, got {:?}",
        h[2].1.kind
    );
    assert!(
        matches!(h[3].1.kind, EventKind::AssistantTurn { .. }),
        "expected AssistantTurn, got {:?}",
        h[3].1.kind
    );
    let bytes = session
        .journal
        .store
        .get(&prompt_hash)
        .expect("get")
        .expect("blob");
    assert_eq!(bytes.as_ref(), task.as_bytes());
}

#[tokio::test]
async fn t_user_turn_emission_failure_returns_err() {
    let sid = Uuid::new_v4();
    let j = test_journal_reject_user_turn_append(sid);
    let tmp = tempfile::tempdir().expect("tmp");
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
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    assert_eq!(session.journal_history_snapshot().expect("h0").len(), 1);
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    let err = session
        .run("any task".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect_err("run should fail when UserTurn append fails");
    let msg = err.to_string();
    assert!(
        msg.contains("test reject UserTurn append"),
        "unexpected err: {msg}"
    );
    assert_eq!(session.journal_history_snapshot().expect("h1").len(), 1);
}

#[tokio::test]
async fn t_multiple_run_calls_emit_multiple_user_turns() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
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
        Arc::new(StubProvider::empty_end_turn()),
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
        .run("first".into(), tx.clone(), &mut no_policy, &mut None, None)
        .await
        .expect("run1");
    session
        .run("second".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run2");
    let h = session.journal_history_snapshot().expect("hist");
    assert_eq!(h.len(), 7, "{h:?}");
    assert!(matches!(h[0].1.kind, EventKind::SessionStart { .. }));
    let ut: Vec<_> = h
        .iter()
        .filter_map(|(_, e)| match &e.kind {
            EventKind::UserTurn { prompt_hash } => Some(prompt_hash.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(ut.len(), 2);
    let b1 = session
        .journal
        .store
        .get(&ut[0])
        .expect("g1")
        .expect("blob1");
    let b2 = session
        .journal
        .store
        .get(&ut[1])
        .expect("g2")
        .expect("blob2");
    assert_eq!(b1.as_ref(), b"first");
    assert_eq!(b2.as_ref(), b"second");
    assert_ne!(ut[0], ut[1]);
}

#[tokio::test]
async fn t_provider_call_event_emitted_during_run() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let stub = StubProvider::empty_end_turn();
    let expected_id = akmon_models::canonical_provider_id(&stub);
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
        Arc::new(stub),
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
        .run("hello".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let pc = h.iter().find_map(|(_, e)| match &e.kind {
        EventKind::ProviderCall {
            provider_id,
            attempts,
            ..
        } => Some((provider_id.clone(), attempts.clone())),
        _ => None,
    });
    let (pid, attempts) = pc.expect("ProviderCall");
    assert_eq!(pid, expected_id);
    assert!(!attempts.is_empty(), "{attempts:?}");
}

#[tokio::test]
async fn t_provider_call_attempts_captured_for_mock() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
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
        Arc::new(StubProvider::empty_end_turn()),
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
        .run("x".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let attempts = h
        .iter()
        .find_map(|(_, e)| match &e.kind {
            EventKind::ProviderCall { attempts, .. } => Some(attempts.clone()),
            _ => None,
        })
        .expect("ProviderCall");
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].attempt_number, 1);
    assert_eq!(attempts[0].status, AttemptStatus::Success);
}

#[tokio::test]
async fn t_summarization_path_emits_provider_call() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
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
        Arc::new(HighEstimateProvider::for_summarization_test()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    let bulk: Vec<Message> = (0..16)
        .map(|i| Message {
            role: MessageRole::User,
            content: format!("bulk-{i}-{}", "y".repeat(500)),
        })
        .collect();
    session.restore_context_from_messages(bulk);
    let (tx, _rx) = mpsc::channel(64);
    let mut no_policy = None;
    session
        .run("task line".into(), tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    let h = session.journal_history_snapshot().expect("hist");
    let n_pc = h
        .iter()
        .filter(|(_, e)| matches!(e.kind, EventKind::ProviderCall { .. }))
        .count();
    assert!(
        n_pc >= 2,
        "expected summarization + main ProviderCall, got {h:?}"
    );
}

#[test]
fn t_session_end_via_explicit_end_emits_once() {
    let sid = Uuid::new_v4();
    let j = test_journal_sid(sid);
    let tmp = tempfile::tempdir().expect("tmp");
    let s = AgentSession::new(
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
        Arc::new(StubProvider::empty_end_turn()),
        vec![],
        test_sandbox(tmp.path()),
        None,
        false,
        j,
    )
    .expect("session");
    assert_eq!(s.journal_history_snapshot().expect("h").len(), 1);
    s.end(None).expect("end");
    assert_eq!(s.journal_history_snapshot().expect("h2").len(), 2);
    s.end(None).expect("end idempotent");
    assert_eq!(s.journal_history_snapshot().expect("h3").len(), 2);
    assert!(matches!(
        s.journal_history_snapshot().expect("h4")[1].1.kind,
        EventKind::SessionEnd { .. }
    ));
}

#[test]
fn t_session_end_explicit_then_drop_does_not_double_emit() {
    let sid = Uuid::new_v4();
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let graph = Arc::new(Mutex::new(MemorySessionGraph::open_new(
        Arc::clone(&store),
        sid,
    )));
    let j = JournalHandle::new(Arc::clone(&store), Arc::clone(&graph));
    let tmp = tempfile::tempdir().expect("tmp");
    {
        let s = AgentSession::new(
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
            Arc::new(StubProvider::empty_end_turn()),
            vec![],
            test_sandbox(tmp.path()),
            None,
            false,
            j,
        )
        .expect("session");
        assert_eq!(s.journal_history_snapshot().expect("h").len(), 1);
        s.end(None).expect("end");
        assert_eq!(s.journal_history_snapshot().expect("h2").len(), 2);
    }
    let guard = graph.lock().unwrap_or_else(|p| p.into_inner());
    let h = guard.history().expect("h3");
    assert_eq!(h.len(), 2);
    assert!(matches!(h[1].1.kind, EventKind::SessionEnd { .. }));
}

#[test]
fn t_session_end_via_drop_emits_once() {
    let sid = Uuid::new_v4();
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let graph = Arc::new(Mutex::new(MemorySessionGraph::open_new(
        Arc::clone(&store),
        sid,
    )));
    let j = JournalHandle::new(Arc::clone(&store), Arc::clone(&graph));
    let tmp = tempfile::tempdir().expect("tmp");
    {
        let _s = AgentSession::new(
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
            Arc::new(StubProvider::empty_end_turn()),
            vec![],
            test_sandbox(tmp.path()),
            None,
            false,
            j,
        )
        .expect("session");
    }
    let guard = graph.lock().unwrap_or_else(|p| p.into_inner());
    let h = guard.history().expect("h");
    assert_eq!(h.len(), 2);
    assert!(matches!(h[1].1.kind, EventKind::SessionEnd { .. }));
}
