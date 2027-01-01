//! Tool-name policy applies to every call, including tools that declare no permissions.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use akmon_core::{
    AgentConfig, AgentEvent, InteractivePolicyReply, Permission, PolicyEngine, PolicyEngineMode,
    PolicyProfileName, PolicyVerdict, Sandbox, built_in_policy_profile,
};
use akmon_journal::{
    EventKind, HashAlgorithm, MemoryObjectStore, MemorySessionGraph, SessionGraph,
};
use akmon_models::{
    CompletionConfig, CompletionStream, LlmProvider, Message, ModelError, ModelToolCall,
    StopReason, StreamEvent,
};
use akmon_query::{AgentSession, JournalHandle};
use akmon_tools::{MemoryWriteTool, Tool, ToolContext, ToolOutput};
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Requests one tool call, then ends the turn.
struct OneCall {
    name: &'static str,
    arguments: Value,
    calls: AtomicUsize,
}

#[async_trait]
impl LlmProvider for OneCall {
    fn name(&self) -> &str {
        "one-call"
    }
    fn context_window_tokens(&self) -> usize {
        100_000
    }
    fn completion_model_id(&self) -> &str {
        "one-call"
    }
    async fn complete(
        &self,
        _messages: &[Message],
        _config: &CompletionConfig,
    ) -> Result<CompletionStream, ModelError> {
        let done = if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            StreamEvent::Done {
                stop_reason: StopReason::ToolUse,
                tool_calls: vec![ModelToolCall {
                    id: "c1".into(),
                    name: self.name.into(),
                    arguments: self.arguments.clone(),
                }],
            }
        } else {
            StreamEvent::Done {
                stop_reason: StopReason::EndTurn,
                tool_calls: vec![],
            }
        };
        Ok(Box::pin(futures::stream::iter(vec![Ok(done)])))
    }
}

/// Stands in for a tool that declares no permissions; only notes that it ran.
struct Undeclared {
    name: &'static str,
    ran: Arc<AtomicBool>,
}

#[async_trait]
impl Tool for Undeclared {
    fn name(&self) -> &str {
        self.name
    }
    fn description(&self) -> &str {
        "declares no permissions"
    }
    fn required_permissions(&self) -> &[Permission] {
        &[]
    }
    async fn execute(&self, _args: Value, _ctx: &ToolContext) -> ToolOutput {
        self.ran.store(true, Ordering::SeqCst);
        ToolOutput::Success {
            content: "ran".into(),
        }
    }
}

struct Outcome {
    gates: Vec<(String, String)>,
    tool_calls: usize,
    events: Vec<AgentEvent>,
}

async fn run(
    tool: Box<dyn Tool>,
    name: &'static str,
    arguments: Value,
    mode: PolicyEngineMode,
    root: &std::path::Path,
    reply: Option<PolicyVerdict>,
) -> Outcome {
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let graph = Arc::new(Mutex::new(MemorySessionGraph::open_new(
        Arc::clone(&store),
        Uuid::new_v4(),
    )));
    let mut session = AgentSession::new(
        AgentConfig::default(),
        Arc::new(PolicyEngine::new(mode)),
        Arc::new(OneCall {
            name,
            arguments,
            calls: AtomicUsize::new(0),
        }),
        vec![tool],
        Arc::new(Sandbox::new(root)),
        None,
        false,
        JournalHandle::new(store, Arc::clone(&graph)),
    )
    .expect("session");
    let (tx, mut rx) = mpsc::channel(256);
    let mut replies = reply.map(|verdict| {
        let (reply_tx, reply_rx) = mpsc::channel(1);
        reply_tx
            .try_send(InteractivePolicyReply {
                verdict,
                remember_for_session: false,
                allow_all_writes_session: false,
                shell_allow_prefix: None,
                denial_reason: None,
            })
            .expect("queue reply");
        reply_rx
    });
    session
        .run("task".into(), tx, &mut replies, &mut None, None)
        .await
        .expect("run");
    let mut events = Vec::new();
    while let Ok(event) = rx.try_recv() {
        events.push(event);
    }
    let history = graph.lock().unwrap().history().unwrap();
    Outcome {
        gates: history
            .iter()
            .filter_map(|(_, e)| match &e.kind {
                EventKind::PermissionGate {
                    policy_id,
                    decision,
                    ..
                } => Some((policy_id.clone(), decision.clone())),
                _ => None,
            })
            .collect(),
        tool_calls: history
            .iter()
            .filter(|(_, e)| matches!(e.kind, EventKind::ToolCall { .. }))
            .count(),
        events,
    }
}

fn profile(name: PolicyProfileName) -> PolicyEngineMode {
    PolicyEngineMode::Configured(built_in_policy_profile(name))
}

fn memory_args() -> Value {
    json!({"type": "project", "title": "My Title, v2", "content": "c"})
}

#[tokio::test]
async fn side_effecting_tools_without_permissions_are_denied_in_fail_closed_modes() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, mode) in [
        ("memory_write", PolicyEngineMode::DenyAll),
        ("memory_write", profile(PolicyProfileName::Prod)),
        ("memory_write", profile(PolicyProfileName::Dev)),
        ("embedder_tool", PolicyEngineMode::DenyAll),
        (
            "embedder_tool",
            PolicyEngineMode::Configured(Default::default()),
        ),
    ] {
        let ran = Arc::new(AtomicBool::new(false));
        let tool = Box::new(Undeclared {
            name,
            ran: Arc::clone(&ran),
        });
        let out = run(tool, name, memory_args(), mode.clone(), tmp.path(), None).await;
        assert!(!ran.load(Ordering::SeqCst), "{name} ran under {mode:?}");
        assert_eq!(out.tool_calls, 0);
        assert_eq!(out.gates.len(), 1, "{:?}", out.gates);
        assert_eq!(out.gates[0].1, "denied");
    }
}

#[tokio::test]
async fn ask_followup_still_runs_and_its_gate_is_recorded() {
    let tmp = tempfile::tempdir().unwrap();
    for mode in [
        PolicyEngineMode::DenyAll,
        profile(PolicyProfileName::Prod),
        profile(PolicyProfileName::Dev),
    ] {
        let ran = Arc::new(AtomicBool::new(false));
        let tool = Box::new(Undeclared {
            name: "ask_followup",
            ran: Arc::clone(&ran),
        });
        let out = run(tool, "ask_followup", json!({}), mode, tmp.path(), None).await;
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(out.gates, [("tool:name".to_owned(), "allowed".to_owned())]);
    }
}

#[tokio::test]
async fn memory_write_needs_confirmation_and_a_denial_stops_it() {
    let tmp = tempfile::tempdir().unwrap();
    let ran = Arc::new(AtomicBool::new(false));
    let tool = Box::new(Undeclared {
        name: "memory_write",
        ran: Arc::clone(&ran),
    });
    let out = run(
        tool,
        "memory_write",
        memory_args(),
        PolicyEngineMode::AutoApproveReads {
            confirm_writes: true,
        },
        tmp.path(),
        Some(PolicyVerdict::Deny),
    )
    .await;
    assert!(!ran.load(Ordering::SeqCst));
    assert_eq!(out.gates, [("interactive".to_owned(), "denied".to_owned())]);
}

/// The path shown for confirmation must be the file the tool really writes. The tool resolves the
/// home directory itself, so the check runs in a child process with a throwaway `HOME`.
#[test]
fn memory_write_is_gated_on_the_file_it_writes() {
    let home = tempfile::tempdir().unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "memory_write_target_child", "--ignored"])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("AKMON_TEST_THROWAWAY_HOME", home.path())
        .status()
        .unwrap();
    assert!(status.success());
}

#[tokio::test]
#[ignore = "run by memory_write_is_gated_on_the_file_it_writes with a throwaway HOME"]
async fn memory_write_target_child() {
    let Some(home) = std::env::var_os("AKMON_TEST_THROWAWAY_HOME") else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let out = run(
        Box::new(MemoryWriteTool),
        "memory_write",
        memory_args(),
        PolicyEngineMode::Interactive,
        root.path(),
        Some(PolicyVerdict::Allow),
    )
    .await;
    assert_eq!(out.tool_calls, 1);
    let dir = std::path::Path::new(&home)
        .join(".akmon/memory")
        .join(akmon_tools::project_hash_for_root(root.path()));
    let written: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(written.len(), 1);
    let shown = out
        .events
        .iter()
        .find_map(|e| match e {
            AgentEvent::ConfirmationRequired { request, .. } => Some(request.description()),
            _ => None,
        })
        .expect("confirmation");
    assert!(
        shown.contains(&written[0].display().to_string()),
        "{shown} vs {written:?}"
    );
}

/// The provider layer marks arguments that were not valid JSON. They must not reach a tool as if
/// the model had sent an object, nor ask the user to approve anything.
#[tokio::test]
async fn a_call_with_invalid_json_arguments_does_not_run() {
    let root = tempfile::tempdir().unwrap();
    let ran = Arc::new(AtomicBool::new(false));
    let raw = r#"{"path":"src/z.txt","content":"trunc"#;
    let arguments = json!({ "akmon_invalid_json_arguments": raw });
    assert_eq!(akmon_models::invalid_tool_arguments(&arguments), Some(raw));
    let out = run(
        Box::new(Undeclared {
            name: "custom",
            ran: Arc::clone(&ran),
        }),
        "custom",
        arguments,
        PolicyEngineMode::Interactive,
        root.path(),
        Some(PolicyVerdict::Allow),
    )
    .await;
    assert!(!ran.load(Ordering::SeqCst));
    assert!(
        out.events.iter().any(|e| matches!(
            e,
            AgentEvent::ToolCallCompleted { success: false, message, .. }
                if message.contains("not valid JSON") && message.contains("did not run")
        )),
        "{:?}",
        out.events
    );
}
