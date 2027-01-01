//! Headless `--task` runs: one session helper shared by normal, `--plan` and `--architect` runs.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use akmon_config::AkmonGlobalConfig;
use akmon_core::UtcTimestamp;
use akmon_core::{
    AgentConfig, AgentError, AgentEvent, AuditEvent, InteractivePolicyReply, PolicyEngine,
    PolicyEngineMode, PolicyVerdict, Sandbox, escape_inline, escape_text, write_audit_jsonl,
};
use akmon_journal::{ObjectStore, SessionGraph};
use akmon_models::Message;
use akmon_query::{
    AgentSession, DefaultAgentSession, SessionRunExit, open_default_journal_handle,
    write_handoff_file,
};
use tokio::sync::mpsc;

use crate::agent_setup::{
    build_tool_registry, exit_early_config_error, exit_resume_session_error,
    load_user_global_config, merged_cli_model, merged_mcp_server_configs, planner_model_for_tui,
    register_mcp_tools, resolve_audit_log_path, resolve_llm, resolve_resumed_session,
    sandbox_for_cli, seed_project_dot_akmon_if_applicable,
};
use crate::cli_args::{Cli, OutputFormat};
use crate::project_root::load_akmon_md;
use crate::run_report::{
    RunTotals, UnattendedDenial, build_run_report, exit_code_for_agent_error, print_run_report,
    write_evidence_artifact,
};
use crate::{policy_cmd, session_transcript};

/// Everything the sessions of one headless invocation share.
struct HeadlessContext<'a> {
    cli: &'a Cli,
    global: AkmonGlobalConfig,
    task: &'a str,
    project_root: &'a Path,
    has_git_root: bool,
    akmon_md: Option<String>,
    policy: Arc<PolicyEngine>,
    sandbox: Arc<Sandbox>,
    no_approver: Option<&'static str>,
    audit_log_path: PathBuf,
    evidence_path: PathBuf,
    started_at: UtcTimestamp,
    /// Earlier session whose conversation this run continues.
    resumed_session_id: Option<uuid::Uuid>,
}

/// What differs between the sessions of a headless invocation.
struct SessionSpec {
    config: AgentConfig,
    model: String,
    /// Read-only tools, no MCP servers, no auto-commit.
    plan_mode: bool,
    /// The `--architect` planning session: the implementation session announces the resume.
    architect_planner: bool,
    /// Transcript restored into the model context before the run.
    context: Vec<Message>,
    task: String,
}

/// A session after its run, with everything the report needs.
struct FinishedSession {
    session: DefaultAgentSession,
    outcome: Result<(), AgentError>,
    unattended_denials: Vec<UnattendedDenial>,
}

/// The `--architect` planning run that preceded the implementation session.
struct PlannerRun {
    session_id: uuid::Uuid,
    audit: Vec<AuditEvent>,
    totals: RunTotals,
    unattended_denials: Vec<UnattendedDenial>,
}

impl HeadlessContext<'_> {
    /// Sets up one agent session and runs its task to completion.
    ///
    /// Setup failures (provider, journal, session) end the process with the usual early-error
    /// output; a failed run is returned in [`FinishedSession::outcome`].
    async fn run_session(&self, spec: SessionSpec) -> FinishedSession {
        let cli = self.cli;
        let provider = match resolve_llm(cli, &self.global, spec.model) {
            Ok(p) => p,
            Err(e) => exit_early_config_error(cli, e.to_string(), 2),
        };
        let mut tools = build_tool_registry(
            &cli.shell_allow,
            cli.web_fetch,
            self.has_git_root,
            spec.plan_mode,
        );
        if !spec.plan_mode {
            register_mcp_tools(&mut tools, &merged_mcp_server_configs(cli, &self.global)).await;
        }
        let config = AgentConfig {
            auto_commit: spec.config.auto_commit && !spec.plan_mode,
            ..spec.config
        };
        let journal = match open_default_journal_handle(config.session_id) {
            Ok(mut journal) => {
                journal.continues = self.resumed_session_id;
                journal
            }
            Err(e) => exit_early_config_error(cli, format!("journal: {e}"), 2),
        };
        let mut session = match AgentSession::new(
            config,
            Arc::clone(&self.policy),
            provider,
            tools,
            Arc::clone(&self.sandbox),
            self.akmon_md.clone(),
            spec.plan_mode,
            journal,
        ) {
            Ok(s) => s,
            Err(e) => exit_early_config_error(cli, format!("session: {e}"), 2),
        };
        // Printed here because the event printer shows no status lines with `--output json`.
        if let Some(notice) = session.take_continuation_notice()
            && !spec.architect_planner
        {
            eprintln!("{notice}");
        }
        if !spec.context.is_empty() {
            session.restore_context_from_messages(spec.context);
        }
        let (ev_tx, ev_rx) = mpsc::channel::<AgentEvent>(256);
        let (policy_tx, policy_rx) = mpsc::channel::<InteractivePolicyReply>(32);
        let printer = tokio::spawn(run_event_printer(
            ev_rx,
            policy_tx,
            cli.output,
            self.no_approver,
        ));
        let mut policy_opt = Some(policy_rx);
        let outcome = session
            .run(spec.task, ev_tx, &mut policy_opt, &mut None, None)
            .await;
        drop(policy_opt);
        FinishedSession {
            session,
            outcome,
            unattended_denials: printer.await.unwrap_or_default(),
        }
    }

    fn write_audit(&self, events: &[AuditEvent]) {
        if let Err(e) = write_audit_jsonl(&self.audit_log_path, events) {
            eprintln!(
                "akmon: failed to write audit log {}: {e}",
                self.audit_log_path.display()
            );
        }
    }

    /// Writes audit log, evidence, handoff and transcript, reports the run, and maps its outcome
    /// to the process exit code. `result` is the text shown as the report's `result`.
    fn finish(
        &self,
        finished: FinishedSession,
        planner: Option<PlannerRun>,
        result: String,
    ) -> ExitCode {
        let FinishedSession {
            session,
            outcome,
            unattended_denials,
        } = finished;
        let mut totals = RunTotals::of(&session);
        let mut denials = Vec::new();
        let mut planner_session_id = None;
        let mut audit = Vec::new();
        if let Some(planner) = planner {
            totals = planner.totals.then(totals);
            denials = planner.unattended_denials;
            planner_session_id = Some(planner.session_id);
            audit = planner.audit;
        }
        denials.extend(unattended_denials);
        audit.extend_from_slice(session.audit_events());

        self.write_audit(&audit);
        if outcome.is_ok()
            && let Err(e) =
                write_evidence_artifact(&session, &self.audit_log_path, &self.evidence_path)
        {
            eprintln!(
                "akmon: warning: failed to write evidence artifact {}: {e}",
                self.evidence_path.display()
            );
        }
        let _ = write_handoff_file(&session, self.project_root, &self.cli.model);
        headless_persist(
            self.project_root,
            &session,
            &self.cli.model,
            self.started_at,
        );
        self.report(
            &session,
            outcome,
            result,
            totals,
            denials,
            planner_session_id,
        )
    }

    /// Prints the JSON report, or the error in text mode, and returns the exit code.
    fn report(
        &self,
        session: &DefaultAgentSession,
        outcome: Result<(), AgentError>,
        result: String,
        totals: RunTotals,
        unattended_denials: Vec<UnattendedDenial>,
        planner_session_id: Option<uuid::Uuid>,
    ) -> ExitCode {
        if self.cli.output == OutputFormat::Json {
            let mut report = build_run_report(
                self.cli,
                session,
                &outcome,
                result,
                totals,
                &self.audit_log_path,
                unattended_denials,
            );
            report.planner_session_id = planner_session_id.map(|id| id.to_string());
            report.resumed_session_id = self.resumed_session_id.map(|id| id.to_string());
            print_run_report(&report);
        } else {
            if let Err(e) = &outcome {
                eprintln!("akmon: {}", escape_text(&e.to_string()));
            }
            let id = session.session_id();
            if let Some(planner) = planner_session_id.filter(|planner| *planner != id) {
                eprintln!("akmon: recorded planning session {planner}");
            }
            eprintln!("akmon: recorded session {id} (check it with `akmon verify {id}`)");
        }
        match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => exit_code_for_agent_error(&e),
        }
    }

    /// `--plan`: one read-only session whose answer is saved under `.akmon/plans/`.
    async fn run_plan(&self, spec: SessionSpec) -> ExitCode {
        let finished = self
            .run_session(SessionSpec {
                plan_mode: true,
                ..spec
            })
            .await;
        let plan_body = finished.session.result_text().to_string();
        let saved_path =
            match akmon_core::save_plan_markdown(self.project_root, self.task, &plan_body) {
                Ok(p) => p,
                Err(e) => {
                    exit_early_config_error(self.cli, format!("failed to save plan: {e}"), 2);
                }
            };
        if self.cli.output == OutputFormat::Text {
            println!("{}", escape_text(&plan_body));
            println!();
            println!("Plan saved to {}", saved_path.display());
            println!();
            println!("Review:  cat {}", saved_path.display());
            println!("Edit:    $EDITOR {}", saved_path.display());
            println!(
                "Implement: akmon --task 'implement the plan in {}'",
                saved_path.display()
            );
        }
        self.finish(finished, None, plan_body)
    }

    /// `--architect`: a read-only planning session, then an implementation session.
    async fn run_architect(&self, spec: SessionSpec) -> ExitCode {
        let planner_model = planner_model_for_tui(self.cli);
        // The planner records its own journal session: closing it ends that session, and a second
        // SessionEnd on the implementation session would make it fail verification.
        let planner_session_id = uuid::Uuid::new_v4();
        let planning = self
            .run_session(SessionSpec {
                config: AgentConfig {
                    session_id: planner_session_id,
                    ..spec.config.clone()
                },
                model: planner_model.clone(),
                plan_mode: true,
                architect_planner: true,
                context: spec.context.clone(),
                task: spec.task,
            })
            .await;
        // A planner that used up the budget may have stopped with half a plan: implement nothing.
        let over_budget = planning.session.last_run_exit() == SessionRunExit::BudgetLimit;
        if planning.outcome.is_err() || over_budget {
            if planning.outcome.is_ok() {
                eprintln!(
                    "akmon: planning used up --max-budget-usd; the implementation was not started"
                );
            }
            self.write_audit(planning.session.audit_events());
            return self.report(
                &planning.session,
                planning.outcome,
                planning.session.result_text().to_string(),
                RunTotals::of(&planning.session),
                planning.unattended_denials,
                Some(planner_session_id),
            );
        }
        let planner_cost = planning.session.total_cost_usd();
        let plan_text = planning.session.result_text().to_string();
        eprintln!("akmon: architect — plan complete (planner: {planner_model})");
        if let Err(e) = akmon_core::save_plan_markdown(self.project_root, self.task, &plan_text) {
            eprintln!("akmon: warning: failed to save plan file: {e}");
        }
        let planner = PlannerRun {
            session_id: planner_session_id,
            audit: planning.session.audit_events().to_vec(),
            totals: RunTotals::of(&planning.session),
            unattended_denials: planning.unattended_denials,
        };
        // The journal is single-writer: release the planner's handle before reopening it.
        drop(planning.session);
        let task = self.task;
        let finished = self
            .run_session(SessionSpec {
                context: spec.context,
                task: format!(
                    "Implement this plan exactly:\n\n{plan_text}\n\nOriginal task: {task}\n\nFollow the plan step by step.\nDo not deviate from the plan without explaining why."
                ),
                config: AgentConfig {
                    max_budget_usd: spec.config.max_budget_usd.map(|cap| cap - planner_cost),
                    ..spec.config
                },
                model: spec.model,
                plan_mode: false,
                architect_planner: false,
            })
            .await;
        let result = finished.session.result_text().to_string();
        self.finish(finished, Some(planner), result)
    }
}

/// Runs `--task` without a UI (`--plan`, `--architect`, or a normal run) and returns the process
/// exit code. `cwd` anchors relative policy paths.
pub(crate) async fn run_headless(
    cli: &Cli,
    task: &str,
    project_root: &Path,
    has_git_root: bool,
    cwd: &Path,
) -> ExitCode {
    seed_project_dot_akmon_if_applicable(project_root, has_git_root);

    let akmon_md = match load_akmon_md(project_root) {
        Ok(c) => c,
        Err(e) => {
            exit_early_config_error(cli, format!("failed to read AKMON.md: {e}"), 2);
        }
    };

    if cli.plan && cli.architect {
        exit_early_config_error(cli, "--plan cannot be combined with --architect".into(), 2);
    }

    if cli.output == OutputFormat::Text {
        eprintln!("akmon: project root: {}", project_root.display());
        match &akmon_md {
            Some(text) => eprintln!("akmon: AKMON.md loaded ({} bytes)", text.len()),
            None => eprintln!("akmon: AKMON.md not found (optional)"),
        }
    }

    let resumed = match resolve_resumed_session(cli, project_root) {
        Ok(x) => x,
        Err(e) => {
            exit_resume_session_error(cli, e);
        }
    };
    // A closed journal session cannot be extended without failing verification, so a resumed
    // conversation is recorded as a session of its own.
    let session_id = uuid::Uuid::new_v4();
    let started_at = UtcTimestamp::now();
    let (resumed_session_id, context) = match resumed {
        Some((resumed, messages)) => (Some(resumed), messages),
        None => (None, Vec::new()),
    };

    let global = load_user_global_config();
    let policy_mode = headless_policy_mode(cli, project_root, cwd, &global);
    let spec = SessionSpec {
        config: AgentConfig {
            session_id,
            auto_commit: cli.auto_commit,
            max_budget_usd: cli.max_budget_usd,
            fallback_model: cli.fallback_model.clone(),
            model_estimates: global.model_estimates.clone(),
            ..Default::default()
        },
        model: merged_cli_model(cli, &global),
        plan_mode: false,
        architect_planner: false,
        context,
        task: task.to_string(),
    };
    let ctx = HeadlessContext {
        cli,
        global,
        task,
        project_root,
        has_git_root,
        akmon_md,
        policy: Arc::new(PolicyEngine::new(policy_mode)),
        sandbox: sandbox_for_cli(project_root.to_path_buf(), has_git_root, &cli.add_dirs),
        no_approver: no_approver_reason(cli.output, std::io::stdin().is_terminal()),
        audit_log_path: resolve_audit_log_path(project_root, session_id, cli.audit_log.clone()),
        evidence_path: resolve_evidence_path(project_root, session_id, cli.evidence_path.clone()),
        started_at,
        resumed_session_id,
    };

    if cli.plan {
        return ctx.run_plan(spec).await;
    }
    if cli.architect {
        return ctx.run_architect(spec).await;
    }
    let finished = ctx.run_session(spec).await;
    let result = finished.session.result_text().to_string();
    ctx.finish(finished, None, result)
}

/// Policy for a headless run: configured profiles and packs first, then `--yes`, then ask.
fn headless_policy_mode(
    cli: &Cli,
    project_root: &Path,
    cwd: &Path,
    global: &AkmonGlobalConfig,
) -> PolicyEngineMode {
    let resolved_policy = policy_cmd::resolve_effective_policy(
        project_root,
        global,
        &policy_cmd::PolicyResolutionOptions {
            profile: cli.policy_profile.map(Into::into),
            pack_paths: cli.policy_pack.clone(),
            override_path: cli.policy_override.clone(),
        }
        .with_cli_paths_relative_to(cwd),
    );
    match resolved_policy {
        Ok(Some(resolved)) => PolicyEngineMode::Configured(resolved.effective),
        Ok(None) => {
            if cli.yes {
                if cli.web_fetch && cli.yes_web {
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
            }
        }
        Err(e) => {
            exit_early_config_error(cli, format!("failed to resolve effective policy: {e}"), 2);
        }
    }
}

/// Why a headless run cannot ask for approval, or `None` when it can prompt on the terminal.
fn no_approver_reason(output: OutputFormat, stdin_is_terminal: bool) -> Option<&'static str> {
    if output == OutputFormat::Json {
        Some("no interactive approver (--output json never prompts)")
    } else if !stdin_is_terminal {
        Some("no interactive approver (stdin is not a terminal)")
    } else {
        None
    }
}

/// Prints [`AgentEvent`]s for the TTY and forwards interactive policy replies.
///
/// Prompts go to stderr, so stdout carries only the agent's output. With `no_approver` set,
/// confirmations are denied without prompting and returned for the run report.
///
/// Model output, tool messages and prompts are escaped for the terminal. The record keeps the
/// original text.
async fn run_event_printer(
    mut ev_rx: mpsc::Receiver<AgentEvent>,
    policy_tx: mpsc::Sender<InteractivePolicyReply>,
    output: OutputFormat,
    no_approver: Option<&'static str>,
) -> Vec<UnattendedDenial> {
    let mut unattended = Vec::new();
    while let Some(ev) = ev_rx.recv().await {
        match ev {
            AgentEvent::TextDelta { text } => {
                if output == OutputFormat::Text {
                    print!("{}", escape_text(&text));
                    let _ = std::io::stdout().flush();
                }
            }
            AgentEvent::ToolCallDispatched { name, .. } => {
                if output == OutputFormat::Text {
                    println!("\n→ {}", escape_inline(&name));
                }
            }
            AgentEvent::ToolCallCompleted {
                name,
                success,
                message,
                ..
            } => {
                if output == OutputFormat::Text {
                    if success {
                        println!("✓ {}", escape_inline(&name));
                    } else {
                        eprintln!("✗ {}: {}", escape_inline(&name), escape_text(&message));
                    }
                }
            }
            AgentEvent::StatusInfo { message } => {
                if output == OutputFormat::Text {
                    eprintln!("{}", escape_text(&message));
                }
            }
            AgentEvent::SummarizationStarted => {
                if output == OutputFormat::Text {
                    eprintln!("akmon: context summarization started…");
                }
            }
            AgentEvent::ContextSummarized {
                messages_replaced,
                tokens_freed,
            } => {
                if output == OutputFormat::Text {
                    eprintln!(
                        "akmon: context summarized (messages_replaced={messages_replaced}, tokens_freed≈{tokens_freed})"
                    );
                }
            }
            AgentEvent::ConfirmationRequired {
                request,
                diff_preview,
            } => {
                eprintln!("{}", request.terminal_text());
                if let Some(diff) = diff_preview {
                    let colored = akmon_tools::colorize_unified_diff(&escape_text(&diff));
                    eprint!("{colored}");
                }
                if let Some(reason) = no_approver {
                    eprintln!(
                        "akmon: denied: {reason}; allow it with a policy (--policy-profile, --policy-pack)"
                    );
                    unattended.push(UnattendedDenial {
                        request: request.description(),
                        reason,
                    });
                    let _ = policy_tx
                        .send(InteractivePolicyReply::deny_unattended(reason))
                        .await;
                    continue;
                }
                let line: String = tokio::task::spawn_blocking(|| {
                    eprint!("Allow? [y=once / Y=remember session / n=N]: ");
                    let _ = std::io::stderr().flush();
                    let mut buf = String::new();
                    let _ = std::io::stdin().read_line(&mut buf);
                    buf
                })
                .await
                .unwrap_or_default();
                let t = line.trim();
                let reply = if t == "Y" {
                    InteractivePolicyReply {
                        verdict: PolicyVerdict::Allow,
                        remember_for_session: true,
                        allow_all_writes_session: false,
                        shell_allow_prefix: None,
                        denial_reason: None,
                    }
                } else if t.eq_ignore_ascii_case("y") {
                    InteractivePolicyReply::allow_once()
                } else {
                    InteractivePolicyReply::deny()
                };
                let _ = policy_tx.send(reply).await;
            }
            AgentEvent::UsageReport {
                input_tokens,
                cache_read_tokens,
                cache_creation_tokens,
                ..
            } => {
                if output == OutputFormat::Text
                    && (cache_read_tokens > 0 || cache_creation_tokens > 0)
                {
                    eprintln!(
                        "akmon: tokens — input:{input_tokens} cache_hit:{cache_read_tokens} cache_write:{cache_creation_tokens}"
                    );
                }
            }
            AgentEvent::Done => {
                if output == OutputFormat::Text {
                    println!("\nDone.");
                }
            }
            AgentEvent::Error { error, .. } => {
                if output == OutputFormat::Text {
                    eprintln!("{}", escape_text(&error.to_string()));
                }
            }
            _ => {}
        }
    }
    unattended
}

fn headless_persist<S, G>(
    project_root: &Path,
    session: &AgentSession<S, G>,
    model: &str,
    started_at: UtcTimestamp,
) where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    let msgs: Vec<Message> = session.context_messages().to_vec();
    let started_str = started_at.to_rfc3339();
    if let Err(e) = session_transcript::save_headless_session_file(
        session_transcript::HeadlessSessionSnapshot {
            session_id: session.session_id(),
            project_root,
            model,
            messages: &msgs,
            started_at_rfc3339: &started_str,
            total_input_tokens: session.total_input_tokens(),
            total_cache_read_tokens: session.total_cache_read_tokens(),
            total_output_tokens: session.total_output_tokens(),
        },
    ) {
        eprintln!("akmon: warning: could not save session snapshot: {e}");
        // `--continue` must keep pointing at a conversation that can be loaded.
        return;
    }
    let mut index = akmon_tui::SessionIndex::load();
    index.record(
        project_root,
        akmon_tui::SessionEntry {
            session_id: session.session_id().to_string(),
            model: model.into(),
            started_at: started_str,
            turn_count: session.user_turns_finished,
        },
    );
}

/// Default evidence path under `project_root`: `.akmon/evidence/{session_id}.json`.
pub(crate) fn default_evidence_path(project_root: &Path, session_id: uuid::Uuid) -> PathBuf {
    project_root
        .join(".akmon")
        .join("evidence")
        .join(format!("{session_id}.json"))
}

/// Resolves evidence output path: explicit `--evidence-path` or default under `.akmon/evidence/`.
pub(crate) fn resolve_evidence_path(
    project_root: &Path,
    session_id: uuid::Uuid,
    custom: Option<PathBuf>,
) -> PathBuf {
    match custom {
        Some(p) => p,
        None => default_evidence_path(project_root, session_id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_path_defaults_under_dot_akmon() {
        let root = std::path::Path::new("/tmp/proj");
        let session_id = uuid::Uuid::nil();
        let p = default_evidence_path(root, session_id);
        assert_eq!(
            p,
            root.join(".akmon/evidence/00000000-0000-0000-0000-000000000000.json")
        );
    }

    #[test]
    fn evidence_path_override_is_used() {
        let root = std::path::Path::new("/tmp/proj");
        let session_id = uuid::Uuid::nil();
        let custom = PathBuf::from("/tmp/custom-evidence.json");
        let p = resolve_evidence_path(root, session_id, Some(custom.clone()));
        assert_eq!(p, custom);
    }

    #[test]
    fn only_text_mode_on_a_terminal_can_prompt() {
        assert!(no_approver_reason(OutputFormat::Text, true).is_none());
        assert!(no_approver_reason(OutputFormat::Text, false).is_some());
        assert!(no_approver_reason(OutputFormat::Json, true).is_some());
        assert!(no_approver_reason(OutputFormat::Json, false).is_some());
    }
}
