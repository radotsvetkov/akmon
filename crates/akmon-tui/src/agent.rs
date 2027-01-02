//! Tokio task that runs [`AgentSession`](akmon_query::AgentSession) and bridges events to the
//! blocking TUI thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use akmon_core::{
    AgentError, AgentEvent, AuditEvent, InteractivePolicyReply, prepare_project_output,
    save_plan_markdown, write_audit_jsonl,
};
use akmon_models::OllamaProbe;
use akmon_query::write_handoff_file;
use tokio::sync::Notify;
use tokio::sync::mpsc;

use crate::command::UiCommand;
use crate::config::TuiLaunchConfig;
use crate::session_host::{OpenSession, PolicySenderSlot, SessionHost, report_error};
use crate::session_persist::default_audit_log_path;

/// Planner used for `/architect` when none is configured.
const DEFAULT_PLANNER_MODEL: &str = "llama3.2";

/// One user-submitted agent invocation from the TUI input loop.
#[derive(Debug, Clone)]
pub struct AgentTurn {
    /// Prompt text for the model.
    pub task: String,
    /// Read-only plan pass (matches `--plan` / `/plan`).
    pub plan_only: bool,
    /// Run a cheap planner model first, then the main model (matches `--architect`).
    pub architect: bool,
}

/// Message from the agent task to the terminal loop (over a `std::sync::mpsc` bridge).
#[derive(Debug)]
pub enum BridgeMsg {
    /// One streamed FSM / UI event.
    Agent(AgentEvent),
    /// Status line for long operations (e.g. architect mode).
    StatusInfo(String),
    /// The current user task finished (the session wrote audit + snapshot on the agent side).
    RunFinished {
        /// When set, the TUI stores this as a pending implementation plan (`/implement`).
        captured_plan: Option<String>,
        /// Filesystem path when the plan body was saved under `.akmon/plans/`.
        plan_saved_path: Option<std::path::PathBuf>,
    },
    /// `/init` or `/new` project tooling finished; lines are shown as system info.
    ProjectJobDone {
        /// Human-readable status lines for the transcript.
        lines: Vec<String>,
        /// When `true`, reload `AKMON.md` from disk into [`TuiLaunchConfig`] and rebuild the agent session.
        reload_akmon_md: bool,
    },
    /// The agent session now has the id, audit log and model found in the shared launch
    /// configuration.
    SessionChanged,
    /// Ollama `/api/tags` probe finished (startup background refresh or explicit `/model`).
    OllamaCatalog(OllamaProbe),
}

type QuestionAnswerSenderSlot = Arc<tokio::sync::Mutex<Option<mpsc::Sender<String>>>>;

/// Runs tasks on agent sessions and streams their events to the UI.
struct TurnRunner {
    bridge_tx: std::sync::mpsc::SyncSender<BridgeMsg>,
    question_tx_slot: QuestionAnswerSenderSlot,
    interrupt: Arc<AtomicBool>,
}

impl TurnRunner {
    async fn run(&self, open: &mut OpenSession, task: String) -> Result<(), AgentError> {
        let (ev_tx, mut ev_rx) = mpsc::channel::<AgentEvent>(256);
        let bridge_ev = self.bridge_tx.clone();
        let forward = tokio::spawn(async move {
            while let Some(ev) = ev_rx.recv().await {
                if bridge_ev.send(BridgeMsg::Agent(ev)).is_err() {
                    break;
                }
            }
        });
        let (q_tx, q_rx) = mpsc::channel::<String>(8);
        *self.question_tx_slot.lock().await = Some(q_tx);
        let outcome = open
            .session
            .run(
                task,
                ev_tx,
                &mut open.policy_rx,
                &mut Some(q_rx),
                Some(Arc::clone(&self.interrupt)),
            )
            .await;
        *self.question_tx_slot.lock().await = None;
        let _ = forward.await;
        outcome
    }

    fn status(&self, message: String) {
        let _ = self.bridge_tx.send(BridgeMsg::StatusInfo(message));
    }

    fn write_audit(&self, root: &std::path::Path, path: &std::path::Path, events: &[AuditEvent]) {
        if let Err(e) =
            prepare_project_output(root, path).and_then(|()| write_audit_jsonl(path, events))
        {
            report_error(&self.bridge_tx, format!("audit write: {e}"));
        }
    }

    /// Plain or `/plan` turn. Returns the plan text of a successful `/plan` turn.
    async fn run_turn(
        &self,
        host: &mut SessionHost,
        turn: &AgentTurn,
    ) -> Result<Option<String>, String> {
        let open = host.ensure_open().await?;
        open.select_tools(turn.plan_only).await;
        // A failed run has already reported its error as an event.
        let outcome = self.run(open, turn.task.clone()).await;
        Ok((turn.plan_only && outcome.is_ok()).then(|| open.session.result_text().to_string()))
    }

    /// `/architect` turn: a planning session, then the plan on the main model.
    async fn run_architect(&self, host: &mut SessionHost, turn: &AgentTurn) -> Result<(), String> {
        let configured = host.ensure_open().await?.config.planner_model.clone();
        let planner_model = match configured.trim() {
            "" => DEFAULT_PLANNER_MODEL,
            model => model,
        };
        self.status(format!("Planner: {planner_model} — analyzing…"));
        let mut planner = host.open_planner(planner_model).await?;
        let outcome = self.run(&mut planner, turn.task.clone()).await;
        let audit_path =
            default_audit_log_path(&planner.config.project_root, planner.session.session_id());
        self.write_audit(
            &planner.config.project_root,
            &audit_path,
            planner.session.audit_events(),
        );
        let plan = planner.session.result_text().to_string();
        // The journal has one writer: close the planner before the main session opens again.
        drop(planner);
        if let Err(e) = outcome {
            return Err(format!("planning failed, nothing was implemented: {e}"));
        }
        if self.interrupt.load(Ordering::SeqCst) {
            self.status("Planning interrupted; nothing was implemented.".into());
            return Ok(());
        }
        let open = host.ensure_open().await?;
        open.select_tools(false).await;
        self.status(format!(
            "Implementer: {} — implementing…",
            open.config.model_name
        ));
        let task = format!(
            "Implement this plan exactly:\n\n{plan}\n\nOriginal task: {}\n\nFollow the plan step by step. Do not deviate from the plan without explaining why.",
            turn.task
        );
        // A failed run has already reported its error as an event.
        let _ = self.run(open, task).await;
        Ok(())
    }
}

/// The answer to a pending policy prompt that `cmd` stands for, if it is one.
fn policy_reply(cmd: UiCommand) -> Option<InteractivePolicyReply> {
    match cmd {
        UiCommand::Confirm {
            allow: true,
            remember_for_session,
            allow_all_writes_session,
            shell_allow_prefix,
        } => Some(InteractivePolicyReply {
            remember_for_session,
            allow_all_writes_session,
            shell_allow_prefix,
            ..InteractivePolicyReply::allow_once()
        }),
        UiCommand::Confirm { allow: false, .. } => Some(InteractivePolicyReply::deny()),
        UiCommand::DenyUnattended { reason } => {
            Some(InteractivePolicyReply::deny_unattended(reason))
        }
        UiCommand::QuestionAnswer { .. } | UiCommand::Interrupt => None,
    }
}

/// Owns the long-lived agent session and executes each user task sequentially.
///
/// `shared_config` is updated by the TUI (`/reset`, `/model`, `/resume`); `reload_notify` replaces
/// the agent session between turns (see [`crate::session_host`]).
///
/// The launch configuration is read when this is called, not when the returned future first runs.
/// A `/reset` typed in between would otherwise make the loop forget the `--audit-log` file.
pub fn run_agent_loop(
    shared_config: Arc<Mutex<TuiLaunchConfig>>,
    reload_notify: Arc<Notify>,
    task_rx: mpsc::UnboundedReceiver<AgentTurn>,
    ui_cmd_rx: mpsc::UnboundedReceiver<UiCommand>,
    session_effect_rx: mpsc::UnboundedReceiver<crate::command::SessionSideEffect>,
    bridge_tx: std::sync::mpsc::SyncSender<BridgeMsg>,
    interrupt: Arc<AtomicBool>,
) -> impl Future<Output = ()> + Send {
    let policy_tx_slot: PolicySenderSlot = Arc::new(tokio::sync::Mutex::new(None));
    let host = SessionHost::new(
        shared_config,
        Arc::clone(&policy_tx_slot),
        bridge_tx.clone(),
    );
    agent_loop(
        host,
        policy_tx_slot,
        reload_notify,
        task_rx,
        ui_cmd_rx,
        session_effect_rx,
        bridge_tx,
        interrupt,
    )
}

/// The body of [`run_agent_loop`], for a `host` that already knows the launch configuration.
#[allow(clippy::too_many_arguments)]
async fn agent_loop(
    mut host: SessionHost,
    policy_tx_slot: PolicySenderSlot,
    reload_notify: Arc<Notify>,
    mut task_rx: mpsc::UnboundedReceiver<AgentTurn>,
    mut ui_cmd_rx: mpsc::UnboundedReceiver<UiCommand>,
    mut session_effect_rx: mpsc::UnboundedReceiver<crate::command::SessionSideEffect>,
    bridge_tx: std::sync::mpsc::SyncSender<BridgeMsg>,
    interrupt: Arc<AtomicBool>,
) {
    let question_tx_slot: QuestionAnswerSenderSlot = Arc::new(tokio::sync::Mutex::new(None));
    let interrupt_ui = Arc::clone(&interrupt);
    let slot_for_ui = Arc::clone(&policy_tx_slot);
    let q_slot_for_ui = Arc::clone(&question_tx_slot);
    tokio::spawn(async move {
        while let Some(cmd) = ui_cmd_rx.recv().await {
            match cmd {
                UiCommand::QuestionAnswer { answer } => {
                    let guard = q_slot_for_ui.lock().await;
                    if let Some(tx) = guard.as_ref() {
                        let _ = tx.send(answer).await;
                    }
                }
                UiCommand::Interrupt => interrupt_ui.store(true, Ordering::SeqCst),
                verdict => {
                    let guard = slot_for_ui.lock().await;
                    if let (Some(tx), Some(reply)) = (guard.as_ref(), policy_reply(verdict)) {
                        let _ = tx.send(reply).await;
                    }
                }
            }
        }
    });

    let runner = TurnRunner {
        bridge_tx: bridge_tx.clone(),
        question_tx_slot,
        interrupt,
    };
    if let Err(e) = host.ensure_open().await {
        report_error(&bridge_tx, e);
    }

    loop {
        // In order: a task typed after `/model` or `/clear` must not run on the old session.
        tokio::select! {
            biased;
            _ = reload_notify.notified() => {
                if let Err(e) = host.reload().await {
                    report_error(&bridge_tx, e);
                }
            }
            Some(eff) = session_effect_rx.recv() => match eff {
                crate::command::SessionSideEffect::ClearAgentContext => {
                    if let Some(open) = host.current() {
                        let cfg = &open.config;
                        let _ =
                            write_handoff_file(&open.session, &cfg.project_root, &cfg.model_name);
                    }
                    host.clear_conversation();
                    runner.status(
                        "Agent context cleared. AKMON.md and .akmon/specs notes are unchanged."
                            .into(),
                    );
                }
            },
            recv = task_rx.recv() => {
                let Some(turn) = recv else {
                    break;
                };
                runner.interrupt.store(false, Ordering::SeqCst);
                let outcome = if turn.architect {
                    runner.run_architect(&mut host, &turn).await.map(|()| None)
                } else {
                    runner.run_turn(&mut host, &turn).await
                };
                let captured_plan = outcome.unwrap_or_else(|e| {
                    report_error(&bridge_tx, e);
                    None
                });
                let mut plan_saved_path = None;
                if let Some(open) = host.current() {
                    let cfg = &open.config;
                    if let Some(body) = &captured_plan {
                        match save_plan_markdown(&cfg.project_root, &turn.task, body) {
                            Ok(p) => plan_saved_path = Some(p),
                            Err(e) => runner.status(format!(
                                "Could not save plan under .akmon/plans/: {e}"
                            )),
                        }
                    }
                    runner.write_audit(&cfg.project_root, &cfg.audit_log_path, open.session.audit_events());
                    let _ = write_handoff_file(&open.session, &cfg.project_root, &cfg.model_name);
                }
                // Always sent: the input stays blocked until the UI sees it.
                let _ = bridge_tx.send(BridgeMsg::RunFinished {
                    captured_plan,
                    plan_saved_path,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
