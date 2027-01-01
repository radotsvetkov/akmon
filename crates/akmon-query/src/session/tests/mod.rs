//! Session tests: shared mock providers, tools and journals. The tests are in the submodules.

mod approvals;
mod gating;
mod journal_gates;
mod journal_lifecycle;
mod journal_turns;
mod tool_execution;
mod turns;

use super::permissions::concrete_permissions;
use super::*;

use akmon_core::{
    FilesystemPolicyConfig, PatternRuleSet, PolicyConfig, PolicyEngine, PolicyEngineMode,
    PolicyVerdict, ToolPolicyConfig,
};
use akmon_journal::{
    AttemptStatus, EventKind, Hash, HashAlgorithm, JournalError, MemoryObjectStore,
    MemorySessionGraph, ObjectStore, SessionGraph, VerificationReport,
};
use akmon_models::ModelToolCall;
use akmon_tools::{ToolContext, ToolOutput};
use async_trait::async_trait;
use futures::stream;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use uuid::Uuid;

use crate::journal::JournalHandle;

fn test_sandbox(dir: &std::path::Path) -> Arc<Sandbox> {
    Arc::new(Sandbox::new(dir))
}

fn test_journal_sid(session_id: Uuid) -> JournalHandle<MemoryObjectStore, MemorySessionGraph> {
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let graph = Arc::new(Mutex::new(MemorySessionGraph::open_new(
        Arc::clone(&store),
        session_id,
    )));
    JournalHandle::new(store, graph)
}

fn test_journal() -> JournalHandle<MemoryObjectStore, MemorySessionGraph> {
    test_journal_sid(Uuid::nil())
}

/// [`SessionGraph`] that rejects [`EventKind::UserTurn`] after [`MemorySessionGraph`] accepted `SessionStart`.
struct RejectUserTurnAppend {
    inner: MemorySessionGraph,
}

impl SessionGraph for RejectUserTurnAppend {
    fn session_id(&self) -> Uuid {
        self.inner.session_id()
    }

    fn append(&mut self, kind: EventKind) -> akmon_journal::Result<Hash> {
        if matches!(kind, EventKind::UserTurn { .. }) {
            return Err(JournalError::Verification(
                "test reject UserTurn append".into(),
            ));
        }
        self.inner.append(kind)
    }

    fn head(&self) -> akmon_journal::Result<Option<Hash>> {
        self.inner.head()
    }

    fn history(&self) -> akmon_journal::Result<Vec<(Hash, akmon_journal::Event)>> {
        self.inner.history()
    }

    fn verify(&self) -> akmon_journal::Result<VerificationReport> {
        self.inner.verify()
    }

    fn import_verified_linear_history(
        &mut self,
        events: &[(Hash, akmon_journal::Event)],
    ) -> akmon_journal::Result<()> {
        self.inner.import_verified_linear_history(events)
    }
}

fn test_journal_reject_user_turn_append(
    session_id: Uuid,
) -> JournalHandle<MemoryObjectStore, RejectUserTurnAppend> {
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let inner = MemorySessionGraph::open_new(Arc::clone(&store), session_id);
    let graph = Arc::new(Mutex::new(RejectUserTurnAppend { inner }));
    JournalHandle::new(store, graph)
}

/// [`SessionGraph`] that rejects [`EventKind::PermissionGate`] only (other events delegate).
struct RejectPermissionGateAppend {
    inner: MemorySessionGraph,
}

impl SessionGraph for RejectPermissionGateAppend {
    fn session_id(&self) -> Uuid {
        self.inner.session_id()
    }

    fn append(&mut self, kind: EventKind) -> akmon_journal::Result<Hash> {
        if matches!(kind, EventKind::PermissionGate { .. }) {
            return Err(JournalError::Verification(
                "test reject PermissionGate append".into(),
            ));
        }
        self.inner.append(kind)
    }

    fn head(&self) -> akmon_journal::Result<Option<Hash>> {
        self.inner.head()
    }

    fn history(&self) -> akmon_journal::Result<Vec<(Hash, akmon_journal::Event)>> {
        self.inner.history()
    }

    fn verify(&self) -> akmon_journal::Result<VerificationReport> {
        self.inner.verify()
    }

    fn import_verified_linear_history(
        &mut self,
        events: &[(Hash, akmon_journal::Event)],
    ) -> akmon_journal::Result<()> {
        self.inner.import_verified_linear_history(events)
    }
}

fn test_journal_reject_permission_gate(
    session_id: Uuid,
) -> JournalHandle<MemoryObjectStore, RejectPermissionGateAppend> {
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let inner = MemorySessionGraph::open_new(Arc::clone(&store), session_id);
    let graph = Arc::new(Mutex::new(RejectPermissionGateAppend { inner }));
    JournalHandle::new(store, graph)
}

/// [`SessionGraph`] that rejects [`EventKind::AssistantTurn`] only.
struct RejectAssistantTurnAppend {
    inner: MemorySessionGraph,
}

impl SessionGraph for RejectAssistantTurnAppend {
    fn session_id(&self) -> Uuid {
        self.inner.session_id()
    }

    fn append(&mut self, kind: EventKind) -> akmon_journal::Result<Hash> {
        if matches!(kind, EventKind::AssistantTurn { .. }) {
            return Err(JournalError::Verification(
                "test reject AssistantTurn append".into(),
            ));
        }
        self.inner.append(kind)
    }

    fn head(&self) -> akmon_journal::Result<Option<Hash>> {
        self.inner.head()
    }

    fn history(&self) -> akmon_journal::Result<Vec<(Hash, akmon_journal::Event)>> {
        self.inner.history()
    }

    fn verify(&self) -> akmon_journal::Result<VerificationReport> {
        self.inner.verify()
    }

    fn import_verified_linear_history(
        &mut self,
        events: &[(Hash, akmon_journal::Event)],
    ) -> akmon_journal::Result<()> {
        self.inner.import_verified_linear_history(events)
    }
}

fn test_journal_reject_assistant_turn(
    session_id: Uuid,
) -> JournalHandle<MemoryObjectStore, RejectAssistantTurnAppend> {
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let inner = MemorySessionGraph::open_new(Arc::clone(&store), session_id);
    let graph = Arc::new(Mutex::new(RejectAssistantTurnAppend { inner }));
    JournalHandle::new(store, graph)
}

fn journal_event_kind_tags(h: &[(Hash, akmon_journal::Event)]) -> Vec<&'static str> {
    h.iter()
        .map(|(_, e)| match &e.kind {
            EventKind::SessionStart { .. } => "SessionStart",
            EventKind::UserTurn { .. } => "UserTurn",
            EventKind::ProviderCall { .. } => "ProviderCall",
            EventKind::ToolCall { .. } => "ToolCall",
            EventKind::PermissionGate { .. } => "PermissionGate",
            EventKind::AssistantTurn { .. } => "AssistantTurn",
            EventKind::RetrievalCall { .. } => "RetrievalCall",
            EventKind::SessionEnd { .. } => "SessionEnd",
        })
        .collect()
}

fn last_permission_gate_before_tool_call(
    h: &[(Hash, akmon_journal::Event)],
) -> Option<(&str, &str)> {
    let tc_i = h
        .iter()
        .position(|(_, e)| matches!(e.kind, EventKind::ToolCall { .. }))?;
    let mut out = None;
    for (_, e) in h.iter().take(tc_i) {
        if let EventKind::PermissionGate {
            policy_id,
            decision,
            ..
        } = &e.kind
        {
            out = Some((policy_id.as_str(), decision.as_str()));
        }
    }
    out
}

struct StubProvider {
    events: Vec<Result<StreamEvent, ModelError>>,
}

impl StubProvider {
    fn empty_end_turn() -> Self {
        Self {
            events: vec![Ok(StreamEvent::Done {
                stop_reason: StopReason::EndTurn,
                tool_calls: vec![],
            })],
        }
    }
}

#[async_trait]
impl LlmProvider for StubProvider {
    fn name(&self) -> &str {
        "stub"
    }

    fn context_window_tokens(&self) -> usize {
        200_000
    }

    fn completion_model_id(&self) -> &str {
        "stub-model"
    }

    async fn complete(
        &self,
        _messages: &[Message],
        _config: &CompletionConfig,
    ) -> Result<CompletionStream, ModelError> {
        let v = self.events.clone();
        Ok(Box::pin(stream::iter(v)))
    }
}

/// Drives [`ContextManager::needs_summarization`] true while delegating completions to [`StubProvider`].
struct HighEstimateProvider(StubProvider);

impl HighEstimateProvider {
    fn for_summarization_test() -> Self {
        Self(StubProvider::empty_end_turn())
    }
}

#[async_trait]
impl LlmProvider for HighEstimateProvider {
    fn name(&self) -> &str {
        "ollama"
    }

    fn context_window_tokens(&self) -> usize {
        2_500
    }

    fn completion_model_id(&self) -> &str {
        self.0.completion_model_id()
    }

    fn estimate_tokens(&self, _messages: &[Message]) -> Option<usize> {
        Some(50_000)
    }

    async fn complete(
        &self,
        messages: &[Message],
        config: &CompletionConfig,
    ) -> Result<CompletionStream, ModelError> {
        self.0.complete(messages, config).await
    }
}

/// Returns a fresh stream per [`LlmProvider::complete`] call from `sequences[call_index]`.
struct SeqProvider {
    sequences: Vec<Vec<Result<StreamEvent, ModelError>>>,
    call: AtomicUsize,
}

impl SeqProvider {
    fn new(sequences: Vec<Vec<Result<StreamEvent, ModelError>>>) -> Self {
        Self {
            sequences,
            call: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl LlmProvider for SeqProvider {
    fn name(&self) -> &str {
        "seq"
    }

    fn context_window_tokens(&self) -> usize {
        200_000
    }

    fn completion_model_id(&self) -> &str {
        "seq-model"
    }

    async fn complete(
        &self,
        _messages: &[Message],
        _config: &CompletionConfig,
    ) -> Result<CompletionStream, ModelError> {
        let i = self.call.fetch_add(1, Ordering::SeqCst);
        let events = self.sequences.get(i).cloned().unwrap_or_default();
        Ok(Box::pin(stream::iter(events)))
    }
}

/// Test-only tool that sleeps then returns a marker (for parallel timing / ordering tests).
struct DelayTool {
    id: &'static str,
    ms: u64,
}

fn delay_tool_perms() -> &'static [Permission] {
    static CELL: std::sync::OnceLock<Vec<Permission>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        vec![Permission::ReadFile {
            path: PathBuf::from("."),
        }]
    })
    .as_slice()
}

#[async_trait]
impl Tool for DelayTool {
    fn name(&self) -> &str {
        self.id
    }

    fn description(&self) -> &str {
        "delay test tool"
    }

    fn required_permissions(&self) -> &[Permission] {
        delay_tool_perms()
    }

    async fn execute(&self, _args: Value, _ctx: &ToolContext) -> ToolOutput {
        tokio::time::sleep(std::time::Duration::from_millis(self.ms)).await;
        ToolOutput::Success {
            content: format!("done-{}", self.id),
        }
    }
}

/// Minimal tool for journal `ToolCall` integration tests (fixed success body).
struct JournalEmitTool {
    id: &'static str,
}

#[async_trait]
impl Tool for JournalEmitTool {
    fn name(&self) -> &str {
        self.id
    }

    fn description(&self) -> &str {
        "journal emit test tool"
    }

    fn required_permissions(&self) -> &[Permission] {
        delay_tool_perms()
    }

    async fn execute(&self, _args: Value, _ctx: &ToolContext) -> ToolOutput {
        ToolOutput::Success {
            content: "journal-fixed".into(),
        }
    }
}

struct TimeoutTool;

#[async_trait]
impl Tool for TimeoutTool {
    fn name(&self) -> &str {
        "timeout_tool"
    }

    fn description(&self) -> &str {
        "returns timeout-like error"
    }

    fn required_permissions(&self) -> &[Permission] {
        delay_tool_perms()
    }

    async fn execute(&self, _args: Value, _ctx: &ToolContext) -> ToolOutput {
        ToolOutput::Error {
            code: akmon_tools::ToolErrorCode::SubprocessFailed,
            message: "command timed out after 30s".into(),
        }
    }
}

struct TestMcpTool {
    call_count: Arc<AtomicUsize>,
    server: String,
    tool: String,
}

fn test_mcp_perms() -> &'static [Permission] {
    static CELL: std::sync::OnceLock<Vec<Permission>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        vec![Permission::NetworkFetch {
            url: "https://mcp.example.test".into(),
        }]
    })
    .as_slice()
}

#[async_trait]
impl Tool for TestMcpTool {
    fn name(&self) -> &str {
        "mcp_tool"
    }

    fn description(&self) -> &str {
        "test MCP tool"
    }

    fn required_permissions(&self) -> &[Permission] {
        test_mcp_perms()
    }

    async fn execute(&self, _args: Value, _ctx: &ToolContext) -> ToolOutput {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        ToolOutput::Success {
            content: "mcp-ok".into(),
        }
    }

    fn mcp_policy_context(&self) -> Option<akmon_tools::McpPolicyContext> {
        Some(akmon_tools::McpPolicyContext {
            server: self.server.clone(),
            tool: self.tool.clone(),
        })
    }
}

fn default_test_agent_config() -> AgentConfig {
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
    }
}

fn journal_test_canonical_cbor<T: serde::Serialize + ?Sized>(v: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(v, &mut bytes).expect("cbor");
    bytes
}
