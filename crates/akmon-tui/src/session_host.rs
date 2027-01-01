//! The agent session that holds the journal, and how `/reset`, `/model`, `/resume` and `/architect`
//! replace it.
//!
//! The journal has one writer, and a closed session cannot be extended without failing
//! verification. So the running session is always closed before another one opens, and a
//! conversation that outlives its session (a new model, an edited `AKMON.md`, an `/architect` turn,
//! `/resume`, `--continue`) continues under a new session id.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use akmon_core::{
    AgentConfig, AgentError, AgentEvent, InteractivePolicyReply, McpServerConfig, PolicyEngine,
    PolicyEngineMode, Sandbox, redact_url,
};
use akmon_models::{Message, MessageRole};
use akmon_query::{AgentSession, DefaultAgentSession, open_default_journal_handle};
use akmon_tools::{
    ApplyPatchTool, AskFollowupTool, EditTool, GitTool, ListDirectoryTool, MemoryWriteTool,
    PatchTool, ReadFileTool, SearchTool, ShellTool, TodoWriteTool, WebFetchTool, WriteFileTool,
    discover_mcp_tools,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::agent::BridgeMsg;
use crate::config::TuiLaunchConfig;
use crate::message::TuiMessage;
use crate::session_persist::default_audit_log_path;

/// Where the UI finds the sender for answers to policy prompts of the running session.
pub(crate) type PolicySenderSlot =
    Arc<tokio::sync::Mutex<Option<mpsc::Sender<InteractivePolicyReply>>>>;

pub(crate) fn tui_messages_to_model_messages(msgs: &[TuiMessage]) -> Vec<Message> {
    msgs.iter()
        .filter_map(|m| match m {
            TuiMessage::User { content } => Some(Message {
                role: MessageRole::User,
                content: content.clone(),
            }),
            TuiMessage::Assistant {
                content,
                complete: true,
                ..
            } => Some(Message {
                role: MessageRole::Assistant,
                content: content.clone(),
            }),
            _ => None,
        })
        .collect()
}

fn build_tool_registry(
    shell_allow: &[String],
    web_fetch: bool,
    has_git_root: bool,
    plan_mode: bool,
) -> Vec<Box<dyn akmon_tools::Tool>> {
    if plan_mode {
        let mut tools: Vec<Box<dyn akmon_tools::Tool>> = vec![
            Box::new(ReadFileTool::new()),
            Box::new(ListDirectoryTool::new()),
            Box::new(SearchTool::new()),
            Box::new(AskFollowupTool),
            Box::new(TodoWriteTool),
            Box::new(MemoryWriteTool),
        ];
        if web_fetch {
            tools.push(Box::new(WebFetchTool::new()));
        }
        return tools;
    }
    let mut tools: Vec<Box<dyn akmon_tools::Tool>> = vec![
        Box::new(ReadFileTool::new()),
        Box::new(WriteFileTool::new()),
        Box::new(ListDirectoryTool::new()),
        Box::new(SearchTool::new()),
        Box::new(EditTool::new()),
        Box::new(PatchTool::new()),
        Box::new(ApplyPatchTool::new()),
        Box::new(AskFollowupTool),
        Box::new(TodoWriteTool),
        Box::new(MemoryWriteTool),
    ];
    if web_fetch {
        tools.push(Box::new(WebFetchTool::new()));
    }
    if !shell_allow.is_empty() {
        tools.push(Box::new(ShellTool::new(shell_allow.to_vec())));
    }
    if has_git_root {
        tools.push(Box::new(GitTool::new()));
    }
    tools
}

/// Every tool of a normal turn, including those of the configured MCP servers.
async fn full_tools(config: &TuiLaunchConfig) -> Vec<Box<dyn akmon_tools::Tool>> {
    let mut tools = build_tool_registry(
        &config.shell_allow,
        config.web_fetch,
        config.sandbox_has_git_root,
        false,
    );
    for url in &config.mcp_servers {
        let server = McpServerConfig {
            name: redact_url(url),
            url: url.clone(),
            description: String::new(),
        };
        if let Ok(mcp_tools) = discover_mcp_tools(&server).await {
            for t in mcp_tools {
                tools.push(Box::new(t));
            }
        }
    }
    tools
}

/// What differs between a main session and an `/architect` planning session.
struct SessionSpec<'a> {
    id: Uuid,
    /// Closed session whose conversation this one goes on from; recorded in the journal.
    continues: Option<Uuid>,
    model: &'a str,
    plan_mode: bool,
    context: Vec<Message>,
}

/// An open agent session and the channel that delivers its policy answers.
pub(crate) struct OpenSession {
    pub(crate) session: DefaultAgentSession,
    pub(crate) policy_rx: Option<mpsc::Receiver<InteractivePolicyReply>>,
    /// Configuration the session was opened with.
    pub(crate) config: TuiLaunchConfig,
}

async fn open_session(
    config: TuiLaunchConfig,
    policy_tx_slot: &PolicySenderSlot,
    spec: SessionSpec<'_>,
) -> Result<OpenSession, String> {
    let provider = config
        .llm_connect_for_model(spec.model.to_string())
        .resolve()
        .map_err(|e| e.to_string())?;
    let policy_mode = if config.auto_yes {
        if config.web_fetch && config.yes_web {
            PolicyEngineMode::AutoApproveReadsAndFetch {
                confirm_writes: true,
            }
        } else {
            PolicyEngineMode::AutoApproveReads {
                confirm_writes: true,
            }
        }
    } else {
        PolicyEngineMode::Interactive
    };
    let sandbox = Arc::new(Sandbox::with_git_root(
        config.project_root.clone(),
        config.sandbox_has_git_root,
    ));
    let tools = if spec.plan_mode {
        plan_tools(&config)
    } else {
        full_tools(&config).await
    };
    let agent_config = AgentConfig {
        max_iterations: config.max_iterations,
        confirmation_timeout_secs: 30,
        session_id: spec.id,
        auto_commit: config.auto_commit && !spec.plan_mode,
        model_estimates: config.model_estimates.clone(),
        ..AgentConfig::default()
    };
    let mut journal = open_default_journal_handle(spec.id).map_err(|e| format!("journal: {e}"))?;
    journal.continues = spec.continues;
    let mut session = AgentSession::new(
        agent_config,
        Arc::new(PolicyEngine::new(policy_mode)),
        provider,
        tools,
        sandbox,
        config.akmon_md.clone(),
        spec.plan_mode,
        journal,
    )
    .map_err(|e| format!("session: {e}"))?;
    if !spec.context.is_empty() {
        session.restore_context_from_messages(spec.context);
    }
    let (policy_tx, policy_rx) = mpsc::channel::<InteractivePolicyReply>(32);
    *policy_tx_slot.lock().await = Some(policy_tx);
    Ok(OpenSession {
        session,
        policy_rx: Some(policy_rx),
        config,
    })
}

fn plan_tools(config: &TuiLaunchConfig) -> Vec<Box<dyn akmon_tools::Tool>> {
    build_tool_registry(
        &config.shell_allow,
        config.web_fetch,
        config.sandbox_has_git_root,
        true,
    )
}

impl OpenSession {
    /// Selects the tools for the next turn: read-only for `/plan`, everything otherwise.
    pub(crate) async fn select_tools(&mut self, plan_only: bool) {
        let tools = if plan_only {
            plan_tools(&self.config)
        } else {
            full_tools(&self.config).await
        };
        self.session.replace_tools(tools);
        self.session.set_plan_mode(plan_only);
    }
}

fn lock_config(shared: &Mutex<TuiLaunchConfig>) -> std::sync::MutexGuard<'_, TuiLaunchConfig> {
    shared
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn short_id(id: Uuid) -> String {
    id.to_string().chars().take(8).collect()
}

/// Shows `message` as a recoverable error in the transcript.
pub(crate) fn report_error(bridge_tx: &std::sync::mpsc::SyncSender<BridgeMsg>, message: String) {
    let _ = bridge_tx.send(BridgeMsg::Agent(AgentEvent::Error {
        error: AgentError::SessionFailed { message },
        recoverable: true,
    }));
}

/// Owns the main agent session and the conversation that outlives it.
pub(crate) struct SessionHost {
    shared: Arc<Mutex<TuiLaunchConfig>>,
    policy_tx_slot: PolicySenderSlot,
    bridge_tx: std::sync::mpsc::SyncSender<BridgeMsg>,
    open: Option<OpenSession>,
    /// Session id last opened in the journal; it is never reopened once closed.
    last_opened: Option<Uuid>,
    /// Conversation to restore into the next session, and the session id it belongs to.
    context: Vec<Message>,
    context_id: Option<Uuid>,
    /// Closed session that the session `context_id` goes on from.
    continues: Option<Uuid>,
    custom_audit_log: CustomAuditLog,
}

/// The file chosen with `--audit-log`. It holds one session, because a session writes its whole
/// log, so it belongs to the first session that records anything.
enum CustomAuditLog {
    /// Not chosen, or already left behind.
    None,
    /// Waiting for a session that records something.
    Reserved(PathBuf),
    /// The session that filled it is closed; the user has not been told where logging continues.
    Filled(PathBuf),
}

impl SessionHost {
    pub(crate) fn new(
        shared: Arc<Mutex<TuiLaunchConfig>>,
        policy_tx_slot: PolicySenderSlot,
        bridge_tx: std::sync::mpsc::SyncSender<BridgeMsg>,
    ) -> Self {
        let custom_audit_log = {
            let config = lock_config(&shared);
            if config.audit_log_path
                == default_audit_log_path(&config.project_root, config.session_id)
            {
                CustomAuditLog::None
            } else {
                CustomAuditLog::Reserved(config.audit_log_path.clone())
            }
        };
        Self {
            shared,
            policy_tx_slot,
            bridge_tx,
            open: None,
            last_opened: None,
            context: Vec::new(),
            context_id: None,
            continues: None,
            custom_audit_log,
        }
    }

    /// The running session, if one is open.
    pub(crate) fn current(&self) -> Option<&OpenSession> {
        self.open.as_ref()
    }

    /// The running session, opened first when there is none.
    pub(crate) async fn ensure_open(&mut self) -> Result<&mut OpenSession, String> {
        let open = match self.open.take() {
            Some(open) => open,
            None => self.open_configured().await?,
        };
        Ok(self.open.insert(open))
    }

    /// Applies a changed launch configuration (`/reset`, `/model`, `/resume`, edited `AKMON.md`).
    ///
    /// When the same conversation continues but its new model has no usable provider, the running
    /// session and its model stay.
    pub(crate) async fn reload(&mut self) -> Result<(), String> {
        let config = lock_config(&self.shared).clone();
        if let Some(open) = &self.open
            && open.config.session_id == config.session_id
            && !config.journal_resume
            && let Err(e) = config
                .llm_connect_for_model(config.model_name.clone())
                .resolve()
        {
            let model = open.config.model_name.clone();
            lock_config(&self.shared).model_name.clone_from(&model);
            let _ = self.bridge_tx.send(BridgeMsg::SessionChanged);
            return Err(format!(
                "{e} (cannot use {}; still using {model})",
                config.model_name
            ));
        }
        self.close();
        self.ensure_open().await.map(|_| ())
    }

    /// Ends the running session in the journal, releases the journal, and keeps the conversation.
    fn close(&mut self) {
        if let Some(open) = self.open.take() {
            self.context = open.session.context_messages().to_vec();
            self.context_id = Some(open.config.session_id);
            self.continues = None;
            if let CustomAuditLog::Reserved(path) = &self.custom_audit_log
                && !open.session.audit_events().is_empty()
            {
                self.custom_audit_log = CustomAuditLog::Filled(path.clone());
            }
        }
    }

    /// Forgets the conversation (`/clear`). Files on disk are kept.
    pub(crate) fn clear_conversation(&mut self) {
        self.context.clear();
        self.continues = None;
        if let Some(open) = &mut self.open {
            open.session.clear_transcript_soft();
        }
    }

    /// Closes the main session and opens a read-only planning session with its own id.
    pub(crate) async fn open_planner(&mut self, model: &str) -> Result<OpenSession, String> {
        let config = self.ensure_open().await?.config.clone();
        // Checked before closing: an unusable planner must not end the main session.
        config
            .llm_connect_for_model(model.to_string())
            .resolve()
            .map_err(|e| format!("planner model {model}: {e}"))?;
        self.close();
        let spec = SessionSpec {
            id: Uuid::new_v4(),
            // The planner works from this conversation when there is one.
            continues: self.context_id.filter(|_| !self.context.is_empty()),
            model,
            plan_mode: true,
            context: self.context.clone(),
        };
        let mut planner = open_session(config, &self.policy_tx_slot, spec).await?;
        // The main session that follows tells the user where the conversation is recorded.
        planner.session.take_continuation_notice();
        Ok(planner)
    }

    async fn open_configured(&mut self) -> Result<OpenSession, String> {
        let mut config = lock_config(&self.shared).clone();
        self.adopt_resumed_transcript(&config);
        while config.journal_resume || self.last_opened == Some(config.session_id) {
            config = self.continue_under_new_id(config.session_id);
            self.adopt_resumed_transcript(&config);
        }
        if self.context_id != Some(config.session_id) {
            self.context.clear();
            self.continues = None;
        }
        self.assign_custom_audit_log(&mut config);
        let id = config.session_id;
        let model = config.model_name.clone();
        let spec = SessionSpec {
            id,
            continues: self.continues,
            model: &model,
            plan_mode: false,
            context: self.context.clone(),
        };
        let open = open_session(config, &self.policy_tx_slot, spec).await?;
        self.last_opened = Some(id);
        if let CustomAuditLog::Filled(path) = &self.custom_audit_log {
            let _ = self.bridge_tx.send(BridgeMsg::StatusInfo(format!(
                "The audit log {} is complete with the closed session; session {} writes {}.",
                path.display(),
                short_id(id),
                open.config.audit_log_path.display()
            )));
            self.custom_audit_log = CustomAuditLog::None;
        }
        Ok(open)
    }

    /// Gives the session about to open the `--audit-log` file while no session has filled it.
    fn assign_custom_audit_log(&self, config: &mut TuiLaunchConfig) {
        let CustomAuditLog::Reserved(path) = &self.custom_audit_log else {
            return;
        };
        if config.audit_log_path == *path {
            return;
        }
        config.audit_log_path.clone_from(path);
        {
            let mut shared = lock_config(&self.shared);
            if shared.session_id != config.session_id {
                return;
            }
            shared.audit_log_path.clone_from(path);
        }
        let _ = self.bridge_tx.send(BridgeMsg::SessionChanged);
    }

    fn adopt_resumed_transcript(&mut self, config: &TuiLaunchConfig) {
        if config.journal_resume
            && let Some(messages) = &config.resume_messages
        {
            self.context = tui_messages_to_model_messages(messages);
            self.context_id = Some(config.session_id);
            self.continues = None;
        }
    }

    /// Gives the conversation of the closed session `old` a new session id and audit log.
    ///
    /// Returns the configuration unchanged when the user picked another session meanwhile.
    fn continue_under_new_id(&mut self, old: Uuid) -> TuiLaunchConfig {
        let config = {
            let mut shared = lock_config(&self.shared);
            if shared.session_id != old {
                return shared.clone();
            }
            shared.session_id = Uuid::new_v4();
            shared.audit_log_path = default_audit_log_path(&shared.project_root, shared.session_id);
            shared.journal_resume = false;
            shared.resume_messages = None;
            shared.clone()
        };
        if self.context_id == Some(old) {
            self.context_id = Some(config.session_id);
            // The agent session tells the user about this when its first turn starts.
            if !self.context.is_empty() {
                self.continues = Some(old);
            }
        }
        let _ = self.bridge_tx.send(BridgeMsg::SessionChanged);
        config
    }
}
