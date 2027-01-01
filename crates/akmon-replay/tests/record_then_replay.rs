//! Records sessions through the real provider adapters against a local mock server, then replays
//! them. Tools that would act are real while recording; the replay must not run them again.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use akmon_core::{
    AgentConfig, InteractivePolicyReply, McpPolicyConfig, PatternRuleSet, Permission, PolicyConfig,
    PolicyEngine, PolicyEngineMode, PolicyVerdict, Sandbox, Secret,
};
use akmon_journal::{
    AttemptStatus, Event, EventKind, Hash, HashAlgorithm, MemoryObjectStore, MemorySessionGraph,
    ObjectStore, SessionGraph,
};
use akmon_models::stream_record::StreamChunkRecord;
use akmon_models::{AnthropicBackend, LlmProvider, OllamaBackend, OpenAiCompatBackend};
use akmon_query::{AgentSession, JournalHandle};
use akmon_replay::{ReplayEngine, ReplayEngineConfig, ReplayMode, ReplayReportV1, SourceSession};
use akmon_tools::{McpPolicyContext, ReadFileTool, Tool, ToolContext, ToolOutput, WriteFileTool};
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

type Calls = Vec<(&'static str, Value)>;
type Source = SourceSession<MemoryObjectStore, MemorySessionGraph>;

#[derive(Clone, Copy, Debug)]
enum Wire {
    OpenAi,
    /// Usage in its own chunk after the finish reason, as OpenAI sends it.
    OpenAiLateUsage,
    Anthropic,
    Ollama,
}

const WIRES: [Wire; 4] = [
    Wire::OpenAi,
    Wire::OpenAiLateUsage,
    Wire::Anthropic,
    Wire::Ollama,
];
const MODES: [ReplayMode; 2] = [ReplayMode::Default, ReplayMode::Strict];

impl Wire {
    fn path(self) -> &'static str {
        match self {
            Wire::OpenAi | Wire::OpenAiLateUsage => "/chat/completions",
            Wire::Anthropic => "/v1/messages",
            Wire::Ollama => "/api/chat",
        }
    }

    fn backend(self, url: String) -> Arc<dyn LlmProvider + Send + Sync> {
        match self {
            Wire::OpenAi | Wire::OpenAiLateUsage => Arc::new(OpenAiCompatBackend::custom(
                url,
                "k".into(),
                "gpt-4o".into(),
            )),
            Wire::Anthropic => Arc::new(AnthropicBackend::with_base_url(
                Secret::new("k".into()),
                "claude-x",
                url,
            )),
            Wire::Ollama => Arc::new(OllamaBackend::new(url, "qwen")),
        }
    }

    /// Streamed body with text, usage and either tool calls or the end of the turn.
    fn body(self, calls: &Calls) -> String {
        let sse = |v: Value| format!("data: {v}\n\n");
        match self {
            Wire::OpenAi | Wire::OpenAiLateUsage => {
                let tool_calls: Vec<Value> = calls
                    .iter()
                    .enumerate()
                    .map(|(i, (name, args))| {
                        json!({"index": i, "id": format!("c{i}"),
                            "function": {"name": name, "arguments": args.to_string()}})
                    })
                    .collect();
                let finish = if calls.is_empty() {
                    "stop"
                } else {
                    "tool_calls"
                };
                let usage = json!({"prompt_tokens": 11, "completion_tokens": 7});
                sse(json!({"choices": [{"delta": {"content": "ok", "tool_calls": tool_calls}}]}))
                    + &if matches!(self, Wire::OpenAi) {
                        sse(json!({"choices": [{"delta": {}, "finish_reason": finish}],
                            "usage": usage}))
                    } else {
                        sse(json!({"choices": [{"delta": {}, "finish_reason": finish}],
                            "usage": null}))
                            + &sse(json!({"choices": [], "usage": usage}))
                    }
                    + "data: [DONE]\n\n"
            }
            Wire::Anthropic => {
                let mut out = sse(json!({"type": "message_start",
                    "message": {"usage": {"input_tokens": 11, "output_tokens": 0}}}));
                out += &sse(json!({"type": "content_block_delta", "index": 0,
                    "delta": {"type": "text_delta", "text": "ok"}}));
                for (i, (name, args)) in calls.iter().enumerate() {
                    let index = i + 1;
                    out += &sse(json!({"type": "content_block_start", "index": index,
                        "content_block": {"type": "tool_use", "id": format!("c{i}"), "name": name}}));
                    out += &sse(json!({"type": "content_block_delta", "index": index,
                        "delta": {"type": "input_json_delta", "partial_json": args.to_string()}}));
                    out += &sse(json!({"type": "content_block_stop", "index": index}));
                }
                let stop = if calls.is_empty() {
                    "end_turn"
                } else {
                    "tool_use"
                };
                out + &sse(
                    json!({"type": "message_delta", "delta": {"stop_reason": stop},
                    "usage": {"output_tokens": 7}}),
                )
            }
            Wire::Ollama => {
                let tool_calls: Vec<Value> = calls
                    .iter()
                    .enumerate()
                    .map(|(i, (name, args))| {
                        json!({"id": format!("c{i}"),
                            "function": {"name": name, "arguments": args}})
                    })
                    .collect();
                let first = json!({"message": {"role": "assistant", "content": "ok",
                    "tool_calls": tool_calls}, "done": false});
                let last = json!({"message": {"role": "assistant", "content": ""}, "done": true,
                    "done_reason": "stop", "prompt_eval_count": 11, "eval_count": 7});
                format!("{first}\n{last}\n")
            }
        }
    }
}

/// MCP-style proxy that counts its executions.
struct CountingMcp(Arc<AtomicUsize>);

#[async_trait]
impl Tool for CountingMcp {
    fn name(&self) -> &str {
        "mcp_tool"
    }
    fn description(&self) -> &str {
        "counts"
    }
    fn required_permissions(&self) -> &[Permission] {
        &[]
    }
    fn mcp_policy_context(&self) -> Option<McpPolicyContext> {
        Some(McpPolicyContext {
            server: "srv".into(),
            tool: "count".into(),
        })
    }
    async fn execute(&self, _args: Value, _ctx: &ToolContext) -> ToolOutput {
        self.0.fetch_add(1, Ordering::SeqCst);
        ToolOutput::Success {
            content: "counted".into(),
        }
    }
}

struct Recorded {
    store: Arc<MemoryObjectStore>,
    graph: Arc<Mutex<MemorySessionGraph>>,
    id: Uuid,
    history: Vec<(Hash, Event)>,
    mcp_runs: Arc<AtomicUsize>,
    /// Input and output tokens the live session counted.
    live_tokens: (u32, u32),
}

impl Recorded {
    fn source(&self) -> Source {
        SourceSession::new(
            self.id,
            Arc::clone(&self.store),
            Arc::clone(&self.graph),
            self.history.clone(),
        )
    }

    fn gates(&self) -> Vec<(&str, &str)> {
        self.history
            .iter()
            .filter_map(|(_, e)| match &e.kind {
                EventKind::PermissionGate {
                    policy_id,
                    decision,
                    ..
                } => Some((policy_id.as_str(), decision.as_str())),
                _ => None,
            })
            .collect()
    }

    fn executed(&self) -> usize {
        self.history
            .iter()
            .filter(|(_, e)| matches!(e.kind, EventKind::ToolCall { .. }))
            .count()
    }
}

/// Runs one user turn whose model responses request `batches` in order and then stop.
async fn record(
    wire: Wire,
    root: &Path,
    mode: PolicyEngineMode,
    replies: &[PolicyVerdict],
    batches: Vec<Calls>,
) -> Recorded {
    let end = wire.body(&Vec::new());
    record_with_end(wire, root, mode, replies, batches, end).await
}

/// [`record`] with an explicit last response body.
async fn record_with_end(
    wire: Wire,
    root: &Path,
    mode: PolicyEngineMode,
    replies: &[PolicyVerdict],
    batches: Vec<Calls>,
    end: String,
) -> Recorded {
    let mut server = mockito::Server::new_async().await;
    let bodies: Vec<String> = batches.iter().map(|b| wire.body(b)).collect();
    let next = AtomicUsize::new(0);
    let _mock = server
        .mock("POST", wire.path())
        .with_status(200)
        .with_body_from_request(move |_| {
            let i = next.fetch_add(1, Ordering::SeqCst);
            bodies.get(i).unwrap_or(&end).clone().into_bytes()
        })
        .expect_at_least(1)
        .create_async()
        .await;
    let id = Uuid::new_v4();
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let graph = Arc::new(Mutex::new(MemorySessionGraph::open_new(
        Arc::clone(&store),
        id,
    )));
    let mcp_runs = Arc::new(AtomicUsize::new(0));
    let mut session = AgentSession::new(
        AgentConfig {
            session_id: id,
            ..AgentConfig::default()
        },
        Arc::new(PolicyEngine::new(mode)),
        wire.backend(server.url()),
        vec![
            Box::new(ReadFileTool::new()),
            Box::new(WriteFileTool),
            Box::new(CountingMcp(Arc::clone(&mcp_runs))),
        ],
        Arc::new(Sandbox::new(root)),
        None,
        false,
        JournalHandle::new(Arc::clone(&store), Arc::clone(&graph)),
    )
    .expect("session");
    let (reply_tx, reply_rx) = mpsc::channel(8);
    for verdict in replies {
        reply_tx
            .try_send(InteractivePolicyReply {
                verdict: *verdict,
                remember_for_session: false,
                allow_all_writes_session: false,
                shell_allow_prefix: None,
                denial_reason: None,
            })
            .expect("queue reply");
    }
    let (tx, _rx) = mpsc::channel(1024);
    session
        .run("task".into(), tx, &mut Some(reply_rx), &mut None, None)
        .await
        .expect("run");
    session.end(None).expect("end");
    let live_tokens = (session.total_input_tokens(), session.total_output_tokens());
    let history = graph.lock().unwrap().history().unwrap();
    Recorded {
        store,
        graph,
        id,
        history,
        mcp_runs,
        live_tokens,
    }
}

async fn replay(source: Source, mode: ReplayMode) -> ReplayReportV1 {
    ReplayEngine::new(
        source,
        ReplayEngineConfig {
            mode,
            persist: false,
            persist_journal_dir: None,
        },
    )
    .expect("engine")
    .run_to_report()
    .await
    .expect("report")
}

async fn assert_replays(recorded: &Recorded, label: &str) {
    for mode in MODES {
        let report = replay(recorded.source(), mode).await;
        assert!(report.passed, "{label} {mode:?}: {report:#?}");
        assert!(
            report.divergences.is_empty(),
            "{label} {mode:?}: {report:#?}"
        );
    }
}

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in ["a.txt", "b.txt"] {
        std::fs::write(dir.path().join(name), name).unwrap();
    }
    dir
}

fn auto_reads() -> PolicyEngineMode {
    PolicyEngineMode::AutoApproveReads {
        confirm_writes: true,
    }
}

fn read(path: &str) -> (&'static str, Value) {
    ("read_file", json!({"path": path}))
}

fn write(path: &str) -> (&'static str, Value) {
    ("write_file", json!({"path": path, "content": "new"}))
}

#[tokio::test]
async fn session_without_tools_replays_through_every_adapter() {
    for wire in WIRES {
        let dir = project();
        let rec = record(wire, dir.path(), auto_reads(), &[], vec![]).await;
        if !matches!(wire, Wire::Ollama) {
            assert_eq!(rec.live_tokens, (11, 7), "{wire:?}");
        }
        assert_replays(&rec, &format!("{wire:?}")).await;
    }
}

/// After its tool calls a model may have nothing to add; Ollama then ends with an empty message.
#[tokio::test]
async fn ollama_empty_final_reply_completes_and_replays() {
    let dir = project();
    let empty = json!({"message": {"role": "assistant", "content": ""}, "done": true,
        "done_reason": "stop"});
    let rec = record_with_end(
        Wire::Ollama,
        dir.path(),
        auto_reads(),
        &[],
        vec![vec![read("a.txt")]],
        format!("{empty}\n"),
    )
    .await;
    assert_eq!(rec.executed(), 1);
    let calls: Vec<_> = rec
        .history
        .iter()
        .filter_map(|(_, e)| match &e.kind {
            EventKind::ProviderCall { attempts, .. } => Some(attempts),
            _ => None,
        })
        .collect();
    assert_eq!(calls.len(), 2);
    assert!(
        calls
            .iter()
            .all(|a| a.len() == 1 && a[0].status == AttemptStatus::Success),
        "{calls:?}"
    );
    assert_replays(&rec, "empty end").await;
}

#[tokio::test]
async fn session_with_an_allowed_read_replays_through_every_adapter() {
    for wire in WIRES {
        let dir = project();
        let rec = record(
            wire,
            dir.path(),
            auto_reads(),
            &[],
            vec![vec![read("a.txt")]],
        )
        .await;
        assert_eq!(rec.executed(), 1, "{wire:?}");
        assert_eq!(rec.gates().len(), 1, "{wire:?}");
        assert_replays(&rec, &format!("{wire:?}")).await;
    }
}

#[tokio::test]
async fn confirmed_write_replays_without_writing_again() {
    for wire in WIRES {
        let dir = project();
        let rec = record(
            wire,
            dir.path(),
            auto_reads(),
            &[PolicyVerdict::Allow],
            vec![vec![write("out.txt")]],
        )
        .await;
        let target = dir.path().join("out.txt");
        assert_eq!(rec.gates(), [("interactive", "allowed")]);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
        std::fs::remove_file(&target).unwrap();
        assert_replays(&rec, &format!("{wire:?}")).await;
        assert!(!target.exists(), "{wire:?}: replay ran the real tool");
    }
}

#[tokio::test]
async fn refused_write_replays_as_refused() {
    let dir = project();
    let rec = record(
        Wire::OpenAi,
        dir.path(),
        auto_reads(),
        &[PolicyVerdict::Deny],
        vec![vec![write("out.txt")]],
    )
    .await;
    assert_eq!(rec.gates(), [("interactive", "denied")]);
    assert_eq!(rec.executed(), 0);
    assert_replays(&rec, "refused").await;
    assert!(!dir.path().join("out.txt").exists());
}

#[tokio::test]
async fn mixed_batches_replay_in_recorded_order() {
    let dir = project();
    let invalid = ("read_file", json!({"path": 7}));
    let unknown = ("no_such_tool", json!({}));
    let rec = record(
        Wire::OpenAi,
        dir.path(),
        auto_reads(),
        &[PolicyVerdict::Deny, PolicyVerdict::Allow],
        vec![
            vec![read("a.txt"), read("b.txt"), read("a.txt"), read("missing")],
            vec![
                invalid,
                unknown,
                write("one.txt"),
                read("b.txt"),
                write("one.txt"),
            ],
        ],
    )
    .await;
    assert_eq!(rec.executed(), 6);
    std::fs::remove_file(dir.path().join("one.txt")).unwrap();
    assert_replays(&rec, "mixed").await;
    assert!(!dir.path().join("one.txt").exists());
}

#[tokio::test]
async fn mcp_call_replays_without_contacting_the_server() {
    let allow = || PatternRuleSet {
        allow: vec!["*".into()],
        deny: vec![],
    };
    let dir = project();
    let rec = record(
        Wire::OpenAi,
        dir.path(),
        PolicyEngineMode::Configured(PolicyConfig {
            mcp: McpPolicyConfig {
                servers: allow(),
                tools: allow(),
            },
            ..PolicyConfig::default()
        }),
        &[],
        vec![vec![("mcp_tool", json!({"x": 1}))]],
    )
    .await;
    assert_eq!(rec.mcp_runs.load(Ordering::SeqCst), 1, "{:?}", rec.gates());
    assert_replays(&rec, "mcp").await;
    assert_eq!(rec.mcp_runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn recorded_working_directory_need_not_exist_anymore() {
    let dir = project();
    let rec = record(
        Wire::OpenAi,
        dir.path(),
        auto_reads(),
        &[],
        vec![vec![read("a.txt")]],
    )
    .await;
    drop(dir);
    assert_replays(&rec, "moved").await;
}

/// Stores `value` and returns its hash.
fn put<T: serde::Serialize>(store: &MemoryObjectStore, value: &T) -> Hash {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).unwrap();
    store.put(&bytes).unwrap()
}

/// Rewrites every recorded stream, as an older release or a tampering party would have left it.
fn map_streams(rec: &mut Recorded, edit: impl Fn(&mut StreamChunkRecord)) {
    let rewrite = |hash: &mut Option<Hash>| {
        let Some(h) = hash.as_ref() else { return };
        let list = rec.store.get(h).unwrap().unwrap();
        let chunks: Vec<Hash> = ciborium::de::from_reader(list.as_ref()).unwrap();
        let chunks: Vec<Hash> = chunks
            .iter()
            .map(|c| {
                let bytes = rec.store.get(c).unwrap().unwrap();
                let mut chunk = ciborium::de::from_reader(bytes.as_ref()).unwrap();
                edit(&mut chunk);
                put(&rec.store, &chunk)
            })
            .collect();
        *hash = Some(put(&rec.store, &chunks));
    };
    for (_, event) in &mut rec.history {
        if let EventKind::ProviderCall {
            attempts,
            stream_hash,
            ..
        } = &mut event.kind
        {
            rewrite(stream_hash);
            for attempt in attempts {
                rewrite(&mut attempt.stream_hash);
            }
        }
    }
}

/// Journals written up to 3.0.0 have `usage_report` chunks without the numbers.
#[tokio::test]
async fn journal_without_usage_values_still_replays() {
    let dir = project();
    let mut rec = record(
        Wire::Anthropic,
        dir.path(),
        auto_reads(),
        &[],
        vec![vec![read("a.txt")]],
    )
    .await;
    let before = rec.history.clone();
    map_streams(&mut rec, |chunk| chunk.usage = None);
    assert_ne!(rec.history, before);
    assert_replays(&rec, "legacy").await;
}

/// The tolerance for missing usage must not hide any other difference.
#[tokio::test]
async fn altered_gate_or_text_still_fails() {
    let dir = project();
    let mut rec = record(
        Wire::OpenAi,
        dir.path(),
        auto_reads(),
        &[],
        vec![vec![read("a.txt")]],
    )
    .await;
    let untouched = rec.history.clone();
    map_streams(&mut rec, |chunk| {
        chunk.usage = None;
        if let Some(text) = &mut chunk.text {
            text.push('!');
        }
    });
    for mode in MODES {
        assert!(!replay(rec.source(), mode).await.passed, "text, {mode:?}");
    }
    rec.history = untouched;
    for (_, event) in &mut rec.history {
        if let EventKind::PermissionGate { decision, .. } = &mut event.kind {
            *decision = "denied".into();
        }
    }
    for mode in MODES {
        assert!(!replay(rec.source(), mode).await.passed, "gate, {mode:?}");
    }
}
