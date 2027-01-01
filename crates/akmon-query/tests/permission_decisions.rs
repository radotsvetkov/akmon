//! How the session asks for, remembers and records permission decisions.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use akmon_core::{
    AgentConfig, AuditEvent, InteractivePolicyReply, McpPolicyConfig, McpServerConfig,
    PatternRuleSet, Permission, PolicyConfig, PolicyEngine, PolicyEngineMode, Sandbox,
};
use akmon_journal::{
    EventKind, HashAlgorithm, MemoryObjectStore, MemorySessionGraph, ObjectStore, SessionGraph,
};
use akmon_models::{
    CompletionConfig, CompletionStream, LlmProvider, Message, ModelError, ModelToolCall,
    StopReason, StreamEvent,
};
use akmon_query::{AgentSession, JournalHandle};
use akmon_tools::{McpTool, Tool, ToolContext, ToolOutput};
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Requests the queued calls one per response, then ends the turn.
struct Script(Mutex<VecDeque<(&'static str, Value)>>);

#[async_trait]
impl LlmProvider for Script {
    fn name(&self) -> &str {
        "script"
    }
    fn context_window_tokens(&self) -> usize {
        100_000
    }
    fn completion_model_id(&self) -> &str {
        "script"
    }
    async fn complete(
        &self,
        _messages: &[Message],
        _config: &CompletionConfig,
    ) -> Result<CompletionStream, ModelError> {
        let mut queue = self.0.lock().unwrap();
        let left = queue.len();
        let done = match queue.pop_front() {
            Some((name, arguments)) => StreamEvent::Done {
                stop_reason: StopReason::ToolUse,
                tool_calls: vec![ModelToolCall {
                    id: format!("c{left}"),
                    name: name.into(),
                    arguments,
                }],
            },
            None => StreamEvent::Done {
                stop_reason: StopReason::EndTurn,
                tool_calls: vec![],
            },
        };
        Ok(Box::pin(futures::stream::iter(vec![Ok(done)])))
    }
}

/// Does nothing under the name of a real tool, whose permission mapping then applies.
struct Named(&'static str);

#[async_trait]
impl Tool for Named {
    fn name(&self) -> &str {
        self.0
    }
    fn description(&self) -> &str {
        "stand-in"
    }
    fn required_permissions(&self) -> &[Permission] {
        &[]
    }
    async fn execute(&self, _args: Value, _ctx: &ToolContext) -> ToolOutput {
        ToolOutput::Success {
            content: "ran".into(),
        }
    }
}

struct Outcome {
    /// Policy id, decision and recorded decision path of every gate.
    gates: Vec<(String, String, String)>,
    audit: Vec<AuditEvent>,
    prompted: u64,
}

impl Outcome {
    fn decisions(&self) -> Vec<(&str, &str)> {
        self.gates
            .iter()
            .map(|(id, decision, _)| (id.as_str(), decision.as_str()))
            .collect()
    }
}

async fn run(
    tool: Box<dyn Tool>,
    mode: PolicyEngineMode,
    calls: Vec<(&'static str, Value)>,
    replies: Vec<InteractivePolicyReply>,
) -> Outcome {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let graph = Arc::new(Mutex::new(MemorySessionGraph::open_new(
        Arc::clone(&store),
        Uuid::new_v4(),
    )));
    let mut session = AgentSession::new(
        AgentConfig::default(),
        Arc::new(PolicyEngine::new(mode)),
        Arc::new(Script(Mutex::new(calls.into()))),
        vec![tool],
        Arc::new(Sandbox::new(root.path())),
        None,
        false,
        JournalHandle::new(Arc::clone(&store), Arc::clone(&graph)),
    )
    .expect("session");
    let (tx, _rx) = mpsc::channel(256);
    let (reply_tx, reply_rx) = mpsc::channel(8);
    for reply in replies {
        reply_tx.try_send(reply).expect("queue reply");
    }
    drop(reply_tx);
    session
        .run("task".into(), tx, &mut Some(reply_rx), &mut None, None)
        .await
        .expect("run");
    let gates = graph
        .lock()
        .unwrap()
        .history()
        .unwrap()
        .iter()
        .filter_map(|(_, e)| match &e.kind {
            EventKind::PermissionGate {
                policy_id,
                decision,
                context_hash,
            } => {
                let bytes = store.get(context_hash).unwrap().unwrap();
                let context: Value = ciborium::de::from_reader(bytes.as_ref()).unwrap();
                let path = context["decision_path"].as_str().unwrap().to_owned();
                Some((policy_id.clone(), decision.clone(), path))
            }
            _ => None,
        })
        .collect();
    Outcome {
        gates,
        audit: session.audit_events().to_vec(),
        prompted: session.evidence_data().policy.prompted,
    }
}

fn command(text: &str) -> (&'static str, Value) {
    ("shell", json!({ "command": text }))
}

#[tokio::test]
async fn unattended_denial_is_not_recorded_as_a_user_decision() {
    let why = "no interactive approver (stdin is not a terminal)";
    for (reply, gate, reason, prompted) in [
        (
            InteractivePolicyReply::deny_unattended(why),
            "unattended",
            "denied: no interactive approver (stdin is not a terminal)",
            0,
        ),
        (
            InteractivePolicyReply::deny(),
            "interactive",
            "user denied (interactive)",
            1,
        ),
    ] {
        let out = run(
            Box::new(Named("shell")),
            PolicyEngineMode::Interactive,
            vec![command("echo a")],
            vec![reply],
        )
        .await;
        assert_eq!(out.decisions(), [(gate, "denied")]);
        assert_eq!(out.gates[0].2.contains(why), gate == "unattended");
        assert_eq!(out.gates[0].2.contains("user"), gate == "interactive");
        assert_eq!(out.prompted, prompted);
        let recorded: Vec<&str> = out
            .audit
            .iter()
            .filter_map(|e| match e {
                AuditEvent::PolicyEvaluation { reason, .. } => Some(reason.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(recorded, [reason]);
    }
}

#[tokio::test]
async fn remembered_shell_prefix_covers_whole_words_only() {
    let out = run(
        Box::new(Named("shell")),
        PolicyEngineMode::Interactive,
        vec![
            command("git status"),
            command("git  status -s"),
            command("git statusx"),
        ],
        vec![
            InteractivePolicyReply {
                shell_allow_prefix: Some("git status".into()),
                ..InteractivePolicyReply::allow_once()
            },
            InteractivePolicyReply::deny(),
        ],
    )
    .await;
    assert_eq!(
        out.decisions(),
        [
            ("interactive", "allowed"),
            ("remembered:shell-prefix", "allowed"),
            ("interactive", "denied"),
        ]
    );
}

#[tokio::test]
async fn git_arguments_off_the_allowlist_are_never_auto_approved_as_a_read() {
    let git = |sub: &str, args: &[&str]| ("git", json!({"subcommand": sub, "args": args}));
    let out = run(
        Box::new(Named("git")),
        PolicyEngineMode::AutoApproveReads {
            confirm_writes: true,
        },
        vec![
            git("log", &["-5"]),
            git("log", &["--output=x"]),
            git("stash", &["list", "--output=x"]),
            git("nonsense", &[]),
        ],
        vec![InteractivePolicyReply::deny(); 3],
    )
    .await;
    assert_eq!(
        out.decisions(),
        [
            ("tool:auto", "allowed"),
            ("interactive", "denied"),
            ("interactive", "denied"),
            ("interactive", "denied"),
        ]
    );
}

/// `--mcp-server <url>` names the server by that URL, and rules are written against it.
#[tokio::test]
async fn mcp_rules_match_the_server_name_as_configured() {
    let secret = "http://127.0.0.1:1/mcp?api_key=SECRETKEY";
    for (url, allow, deny, expected) in [
        (
            "http://127.0.0.1:1",
            "**",
            Some("http://127.0.0.1:1"),
            "denied",
        ),
        ("http://127.0.0.1:1", "http://127.0.0.1:1", None, "allowed"),
        (secret, "**", Some(secret), "denied"),
        (secret, "http://127.0.0.1:1/mcp*", None, "allowed"),
    ] {
        let server = McpServerConfig {
            name: url.into(),
            url: url.into(),
            description: String::new(),
        };
        let tool = McpTool::new(
            server.name,
            "echo".into(),
            "d".into(),
            json!({"type": "object"}),
            server.url,
        );
        let policy = PolicyConfig {
            mcp: McpPolicyConfig {
                servers: PatternRuleSet {
                    allow: vec![allow.into()],
                    deny: deny.map(str::to_owned).into_iter().collect(),
                },
                tools: PatternRuleSet {
                    allow: vec!["*".into()],
                    deny: vec![],
                },
            },
            ..PolicyConfig::default()
        };
        let out = run(
            Box::new(tool),
            PolicyEngineMode::Configured(policy),
            vec![("echo", json!({}))],
            vec![],
        )
        .await;
        assert_eq!(out.decisions()[0], ("mcp:auto", expected), "{url} {allow}");
        let audit = format!("{:?}", out.audit);
        assert!(!audit.contains("SECRETKEY"), "{audit}");
    }
}
