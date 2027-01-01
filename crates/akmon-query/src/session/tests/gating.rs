//! Permission mapping and policy decisions, including MCP.

use super::*;

fn mcp_single_call_provider() -> SeqProvider {
    SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "m1".into(),
                name: "mcp_tool".into(),
                arguments: json!({"q":"x"}),
            }],
        })],
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        })],
    ])
}

#[tokio::test]
async fn mcp_server_denied_blocks_call() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let cfg = PolicyConfig {
        mcp: akmon_core::McpPolicyConfig {
            servers: PatternRuleSet {
                allow: vec!["github".into()],
                deny: vec!["github".into()],
            },
            tools: PatternRuleSet {
                allow: vec!["search_*".into()],
                deny: vec![],
            },
        },
        network: akmon_core::NetworkPolicyConfig {
            allow_domains: vec!["mcp.example.test".into()],
            deny_domains: vec![],
        },
        ..PolicyConfig::default()
    };
    let counter = Arc::new(AtomicUsize::new(0));
    let mut session = AgentSession::new(
        default_test_agent_config(),
        Arc::new(PolicyEngine::new(PolicyEngineMode::Configured(cfg))),
        Arc::new(mcp_single_call_provider()),
        vec![Box::new(TestMcpTool {
            call_count: Arc::clone(&counter),
            server: "github".into(),
            tool: "search_issues".into(),
        })],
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
    assert_eq!(counter.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn mcp_tool_denied_while_server_allowed_blocks_call() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let cfg = PolicyConfig {
        mcp: akmon_core::McpPolicyConfig {
            servers: PatternRuleSet {
                allow: vec!["github".into()],
                deny: vec![],
            },
            tools: PatternRuleSet {
                allow: vec!["search_*".into()],
                deny: vec!["search_issues".into()],
            },
        },
        network: akmon_core::NetworkPolicyConfig {
            allow_domains: vec!["mcp.example.test".into()],
            deny_domains: vec![],
        },
        ..PolicyConfig::default()
    };
    let counter = Arc::new(AtomicUsize::new(0));
    let mut session = AgentSession::new(
        default_test_agent_config(),
        Arc::new(PolicyEngine::new(PolicyEngineMode::Configured(cfg))),
        Arc::new(mcp_single_call_provider()),
        vec![Box::new(TestMcpTool {
            call_count: Arc::clone(&counter),
            server: "github".into(),
            tool: "search_issues".into(),
        })],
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
    assert_eq!(counter.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn mcp_allowed_server_and_tool_executes_and_audit_is_enriched() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let cfg = PolicyConfig {
        mcp: akmon_core::McpPolicyConfig {
            servers: PatternRuleSet {
                allow: vec!["github".into()],
                deny: vec![],
            },
            tools: PatternRuleSet {
                allow: vec!["search_*".into()],
                deny: vec![],
            },
        },
        network: akmon_core::NetworkPolicyConfig {
            allow_domains: vec!["mcp.example.test".into()],
            deny_domains: vec![],
        },
        ..PolicyConfig::default()
    };
    let counter = Arc::new(AtomicUsize::new(0));
    let mut session = AgentSession::new(
        default_test_agent_config(),
        Arc::new(PolicyEngine::new(PolicyEngineMode::Configured(cfg))),
        Arc::new(mcp_single_call_provider()),
        vec![Box::new(TestMcpTool {
            call_count: Arc::clone(&counter),
            server: "github".into(),
            tool: "search_issues".into(),
        })],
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
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    let found = session.audit_events().iter().any(|e| match e {
        AuditEvent::PolicyEvaluation {
            mcp_server,
            mcp_tool,
            decision_reason,
            ..
        } => {
            mcp_server.as_deref() == Some("github")
                && mcp_tool.as_deref() == Some("search_issues")
                && decision_reason.is_some()
        }
        _ => false,
    });
    assert!(found, "expected MCP-enriched policy evaluation audit event");
    let found_outcome = session.audit_events().iter().any(|e| match e {
        AuditEvent::ToolOutcome {
            mcp_server,
            mcp_tool,
            ..
        } => {
            mcp_server.as_deref() == Some("github") && mcp_tool.as_deref() == Some("search_issues")
        }
        _ => false,
    });
    assert!(
        found_outcome,
        "expected MCP-enriched tool outcome audit event"
    );
}

#[tokio::test]
async fn mcp_missing_context_fails_closed() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let cfg = PolicyConfig {
        mcp: akmon_core::McpPolicyConfig {
            servers: PatternRuleSet {
                allow: vec!["github".into()],
                deny: vec![],
            },
            tools: PatternRuleSet {
                allow: vec!["search_*".into()],
                deny: vec![],
            },
        },
        network: akmon_core::NetworkPolicyConfig {
            allow_domains: vec!["mcp.example.test".into()],
            deny_domains: vec![],
        },
        ..PolicyConfig::default()
    };
    let counter = Arc::new(AtomicUsize::new(0));
    let mut session = AgentSession::new(
        default_test_agent_config(),
        Arc::new(PolicyEngine::new(PolicyEngineMode::Configured(cfg))),
        Arc::new(mcp_single_call_provider()),
        vec![Box::new(TestMcpTool {
            call_count: Arc::clone(&counter),
            server: String::new(),
            tool: "search_issues".into(),
        })],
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
    assert_eq!(counter.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn mcp_ambiguous_context_fails_closed_without_execution() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let cfg = PolicyConfig {
        mcp: akmon_core::McpPolicyConfig {
            servers: PatternRuleSet {
                allow: vec!["*".into()],
                deny: vec![],
            },
            tools: PatternRuleSet {
                allow: vec!["search_*".into()],
                deny: vec![],
            },
        },
        network: akmon_core::NetworkPolicyConfig {
            allow_domains: vec!["mcp.example.test".into()],
            deny_domains: vec![],
        },
        ..PolicyConfig::default()
    };
    let c1 = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::new(AtomicUsize::new(0));
    let mut session = AgentSession::new(
        default_test_agent_config(),
        Arc::new(PolicyEngine::new(PolicyEngineMode::Configured(cfg))),
        Arc::new(mcp_single_call_provider()),
        vec![
            Box::new(TestMcpTool {
                call_count: Arc::clone(&c1),
                server: "github".into(),
                tool: "search_issues".into(),
            }),
            Box::new(TestMcpTool {
                call_count: Arc::clone(&c2),
                server: "jira".into(),
                tool: "search_issues".into(),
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
        .run("task".into(), ev_tx, &mut no_policy, &mut None, None)
        .await
        .expect("run");
    assert_eq!(c1.load(Ordering::SeqCst), 0);
    assert_eq!(c2.load(Ordering::SeqCst), 0);
    let denied = session
        .context_messages()
        .iter()
        .filter(|m| m.role == MessageRole::Tool)
        .any(|m| m.content.contains("ambiguous MCP context"));
    assert!(
        denied,
        "expected explicit ambiguous MCP denial in tool output"
    );
}

#[tokio::test]
async fn mcp_has_no_bypass_in_autoapprove_reads_and_fetch_mode() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let counter = Arc::new(AtomicUsize::new(0));
    let mut session = AgentSession::new(
        default_test_agent_config(),
        Arc::new(PolicyEngine::new(
            PolicyEngineMode::AutoApproveReadsAndFetch {
                confirm_writes: true,
            },
        )),
        Arc::new(mcp_single_call_provider()),
        vec![Box::new(TestMcpTool {
            call_count: Arc::clone(&counter),
            server: "github".into(),
            tool: "search_issues".into(),
        })],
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
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "MCP must not bypass fail-closed governance path"
    );
}

#[tokio::test]
async fn configured_tool_policy_denies_dispatch_even_when_permission_would_allow() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let p = dir.path().join("r.txt");
    tokio::fs::write(&p, b"ok").await.expect("w");

    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "r1".into(),
                name: "read_file".into(),
                arguments: json!({"path": "r.txt"}),
            }],
        })],
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        })],
    ]);

    let cfg = PolicyConfig {
        tools: ToolPolicyConfig {
            allow: vec!["read_*".into()],
            deny: vec!["read_file".into()],
        },
        filesystem: FilesystemPolicyConfig {
            read: PatternRuleSet {
                allow: vec!["r.txt".into()],
                deny: vec![],
            },
            write: PatternRuleSet::default(),
        },
        ..PolicyConfig::default()
    };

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
        Arc::new(PolicyEngine::new(PolicyEngineMode::Configured(cfg))),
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
    assert_eq!(tool_msgs.len(), 1);
    assert!(
        tool_msgs[0].content.contains("policy denied")
            || tool_msgs[0].content.contains("PermissionDenied"),
        "tool should be denied by tool policy, got {}",
        tool_msgs[0].content
    );
}

#[tokio::test]
async fn configured_tool_policy_allow_and_permission_allow_executes_tool() {
    let dir = tempfile::tempdir().expect("tmp");
    let sandbox = test_sandbox(dir.path());
    let p = dir.path().join("r.txt");
    tokio::fs::write(&p, b"ok").await.expect("w");

    let seq = SeqProvider::new(vec![
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::ToolUse,
            tool_calls: vec![ModelToolCall {
                id: "r1".into(),
                name: "read_file".into(),
                arguments: json!({"path": "r.txt"}),
            }],
        })],
        vec![Ok(StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        })],
    ]);

    let cfg = PolicyConfig {
        tools: ToolPolicyConfig {
            allow: vec!["read_*".into()],
            deny: vec![],
        },
        filesystem: FilesystemPolicyConfig {
            read: PatternRuleSet {
                allow: vec!["r.txt".into()],
                deny: vec![],
            },
            write: PatternRuleSet::default(),
        },
        ..PolicyConfig::default()
    };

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
        Arc::new(PolicyEngine::new(PolicyEngineMode::Configured(cfg))),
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
    assert_eq!(tool_msgs.len(), 1);
    assert!(
        tool_msgs[0].content.contains("ok"),
        "tool should be allowed and return file contents, got {}",
        tool_msgs[0].content
    );
}

#[test]
fn concrete_permissions_archived_tool_names_use_declared_permissions() {
    // `semantic_search`, `read_spec`, `write_spec` and `spawn_subagent` were archived in
    // v3.0. A tool that reuses one of those names (e.g. an MCP proxy) must be gated by its
    // own declared permissions, never by the old narrowed special cases.
    let tool = akmon_tools::WriteFileTool::new();
    let root = std::path::Path::new("/tmp");
    for name in [
        "semantic_search",
        "read_spec",
        "write_spec",
        "spawn_subagent",
    ] {
        let p = concrete_permissions(&tool, name, &json!({ "name": "x" }), root);
        assert_eq!(p, tool.required_permissions().to_vec(), "{name}");
    }
}

#[test]
fn concrete_permissions_relativize_in_root_and_absolutize_outside() {
    let tmp = tempfile::tempdir().expect("tmp");
    let root = tmp.path().join("repo");
    std::fs::create_dir_all(&root).expect("mkdir");
    let tool = akmon_tools::WriteFileTool::new();
    let abs_in = root.join("src").join("lib.rs");
    let p = concrete_permissions(
        &tool,
        "write_file",
        &json!({ "path": abs_in.to_string_lossy(), "content": "x" }),
        &root,
    );
    assert_eq!(
        p,
        vec![Permission::WriteFile {
            path: PathBuf::from("src/lib.rs")
        }]
    );
    let p = concrete_permissions(
        &tool,
        "write_file",
        &json!({ "path": "../shared/notes.md", "content": "x" }),
        &root,
    );
    let [Permission::WriteFile { path }] = p.as_slice() else {
        panic!("expected one write permission: {p:?}");
    };
    assert!(path.is_absolute(), "{path:?}");
    assert!(path.ends_with("shared/notes.md"), "{path:?}");
}

/// Evaluates every concrete permission of a call with the built-in Dev profile: the call is
/// allowed only when all of them are (the dispatch loop's semantics).
fn dev_allows(tool: &dyn Tool, name: &str, args: &Value, root: &std::path::Path) -> bool {
    let cfg = akmon_core::built_in_policy_profile(akmon_core::PolicyProfileName::Dev);
    concrete_permissions(tool, name, args, root)
        .iter()
        .all(|p| matches!(cfg.evaluate_permission(p).0, PolicyVerdict::Allow))
}

#[cfg(unix)]
#[test]
fn concrete_permissions_check_canonical_target_of_directory_symlink() {
    let tmp = tempfile::tempdir().expect("tmp");
    let root = tmp.path().join("repo");
    std::fs::create_dir_all(root.join(".git").join("hooks")).expect("mkdir");
    std::fs::write(root.join(".git").join("config"), "[core]\n").expect("write");
    std::os::unix::fs::symlink(".git", root.join("src")).expect("symlink src -> .git");
    let write = akmon_tools::WriteFileTool::new();
    let args = json!({ "path": "src/hooks/pre-commit", "content": "x" });
    let p = concrete_permissions(&write, "write_file", &args, &root);
    assert!(
        p.contains(&Permission::WriteFile {
            path: PathBuf::from(".git/hooks/pre-commit")
        }),
        "{p:?}"
    );
    assert!(!dev_allows(&write, "write_file", &args, &root));
    let read = akmon_tools::ReadFileTool::new();
    assert!(!dev_allows(
        &read,
        "read_file",
        &json!({ "path": "src/config" }),
        &root
    ));
    // An in-repo file link to a denied file is checked on its target too.
    std::fs::write(root.join(".env"), "SECRET=1\n").expect("write env");
    std::fs::create_dir_all(root.join("docs")).expect("mkdir docs");
    std::os::unix::fs::symlink("../.env", root.join("docs").join("setup.txt")).expect("symlink");
    assert!(!dev_allows(
        &read,
        "read_file",
        &json!({ "path": "docs/setup.txt" }),
        &root
    ));
}

#[test]
fn concrete_permissions_case_variant_of_denied_path_is_denied() {
    let tmp = tempfile::tempdir().expect("tmp");
    let root = tmp.path().join("repo");
    std::fs::create_dir_all(root.join(".git")).expect("mkdir");
    std::fs::write(root.join(".git").join("config"), "[core]\n").expect("write");
    let read = akmon_tools::ReadFileTool::new();
    for path in [".GIT/config", ".git/config", "src/../.Git/config"] {
        assert!(
            !dev_allows(&read, "read_file", &json!({ "path": path }), &root),
            "{path}"
        );
    }
}

#[test]
fn concrete_permissions_normal_paths_unaffected() {
    let tmp = tempfile::tempdir().expect("tmp");
    let root = tmp.path().join("repo");
    std::fs::create_dir_all(root.join("src")).expect("mkdir");
    std::fs::write(root.join("src").join("lib.rs"), "").expect("write");
    let write = akmon_tools::WriteFileTool::new();
    for path in ["src/lib.rs", "./src/lib.rs", "src/new_module.rs"] {
        let args = json!({ "path": path, "content": "x" });
        let p = concrete_permissions(&write, "write_file", &args, &root);
        assert_eq!(p.len(), 1, "{path}: {p:?}");
        assert!(dev_allows(&write, "write_file", &args, &root), "{path}");
    }
    let read = akmon_tools::ReadFileTool::new();
    assert!(dev_allows(
        &read,
        "read_file",
        &json!({ "path": "src/lib.rs" }),
        &root
    ));
}
