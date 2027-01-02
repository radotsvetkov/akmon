//! `akmon chat`: launch configuration for the interactive terminal UI.

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use akmon_core::{AgentConfig, PolicyEngineMode};
use akmon_models::{Message, MessageRole};
use akmon_tui::TuiLaunchConfig;

use crate::active_policy::active_policy;
use crate::agent_setup::{
    coalesce_opt, effective_ollama_url, exit_early_config_error, exit_resume_session_error,
    load_user_global_config, merged_cli_model, merged_mcp_server_configs, planner_model_for_tui,
    refused_output, resolve_audit_log_path, resolve_resumed_session,
    seed_project_dot_akmon_if_applicable,
};
use crate::cli_args::Cli;
use crate::project_root::load_akmon_md;

const NEEDS_TERMINAL: &str = "the interactive agent needs a terminal. Run one task without it: \
akmon --task \"...\". Create signed evidence from a trace: akmon seal --help";

/// Opens the interactive terminal UI (`akmon` or `akmon chat`) and returns the exit code.
/// `cwd` anchors relative policy paths.
pub(crate) async fn run_chat(
    cli: &Cli,
    project_root: &Path,
    cwd: &Path,
    has_git_root: bool,
) -> ExitCode {
    if !std::io::stdout().is_terminal() {
        eprintln!("akmon: {NEEDS_TERMINAL}");
        return ExitCode::from(1);
    }
    seed_project_dot_akmon_if_applicable(project_root, has_git_root);
    let global = load_user_global_config();
    let (policy, project_notice) = match active_policy(cli, project_root, cwd, &global, true) {
        Ok(active) => active,
        Err(e) => exit_early_config_error(cli, e, 2),
    };
    let rules_decide =
        matches!(policy.mode(), PolicyEngineMode::Configured(_)) && policy.asks().is_none();
    let rules_notice = rules_decide.then(|| {
        "Policy active. What your rules allow runs without a question, and everything else is denied.".to_owned()
    });
    let mut notices: Vec<String> = rules_notice.into_iter().chain(project_notice).collect();
    let azure_ver = if cli.azure_api_version.is_empty() {
        global
            .azure_api_version
            .clone()
            .unwrap_or_else(|| "2024-02-01".into())
    } else {
        cli.azure_api_version.clone()
    };
    let akmon_content = match load_akmon_md(project_root) {
        Ok(c) => c,
        Err(e) => {
            notices.push(format!("AKMON.md is not in use: {e}."));
            None
        }
    };
    let has_akmon_md = akmon_content.is_some();
    let policy_notice = (!notices.is_empty()).then(|| notices.join(" "));

    let mode_label = match policy.mode() {
        PolicyEngineMode::Configured(_) => "POLICY",
        _ if cli.yes => "AUTO",
        _ => "INTERACTIVE",
    };
    let resumed = match resolve_resumed_session(cli, project_root) {
        Ok(x) => x,
        Err(e) => {
            exit_resume_session_error(cli, e);
        }
    };
    let (session_id, resume_messages) = match resumed {
        Some((id, messages)) => (id, Some(model_messages_to_tui(messages))),
        None => (uuid::Uuid::new_v4(), None),
    };
    let audit_log_path = resolve_audit_log_path(project_root, session_id, cli.audit_log.clone());
    if let Some(reason) = refused_output(project_root, &[(&audit_log_path, "--audit-log")], false) {
        exit_early_config_error(cli, reason, 2);
    }

    let tui_config = TuiLaunchConfig {
        version: env!("CARGO_PKG_VERSION").to_string(),
        project_root: project_root.to_path_buf(),
        model_name: merged_cli_model(cli, &global),
        mode_label: mode_label.to_string(),
        session_id,
        max_iterations: AgentConfig::default().max_iterations,
        anthropic_key: coalesce_opt(cli.anthropic_key.clone(), global.anthropic_api_key.clone()),
        openrouter_key: coalesce_opt(
            cli.openrouter_key.clone(),
            global.openrouter_api_key.clone(),
        ),
        openai_key: coalesce_opt(cli.openai_key.clone(), global.openai_api_key.clone()),
        groq_key: coalesce_opt(cli.groq_key.clone(), global.groq_api_key.clone()),
        azure_endpoint: coalesce_opt(
            cli.azure_endpoint.clone(),
            global.azure_openai_endpoint.clone(),
        ),
        azure_key: coalesce_opt(cli.azure_key.clone(), global.azure_openai_api_key.clone()),
        azure_api_version: azure_ver,
        bedrock: cli.bedrock,
        aws_region: cli.aws_region.clone(),
        openai_compatible_url: coalesce_opt(
            cli.openai_compatible_url.clone(),
            global.openai_compatible_url.clone(),
        ),
        openai_compatible_key: coalesce_opt(
            cli.openai_compatible_key.clone(),
            global.openai_compatible_api_key.clone(),
        ),
        ollama_url: effective_ollama_url(cli, &global),
        shell_allow: cli.shell_allow.clone(),
        web_fetch: cli.web_fetch,
        policy,
        policy_notice,
        mcp_servers: merged_mcp_server_configs(cli, &global),
        audit_log_path,
        akmon_md: akmon_content,
        has_akmon_md,
        sandbox_has_git_root: has_git_root,
        auto_commit: cli.auto_commit,
        planner_model: planner_model_for_tui(cli),
        display_theme: global.display.theme,
        session_display_name: cli.session_name.clone(),
        journal_resume: resume_messages.is_some(),
        resume_messages,
        model_estimates: global.model_estimates.clone(),
    };
    match akmon_tui::run_interactive(tui_config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("akmon: TUI error: {e}");
            if !std::io::stdin().is_terminal() {
                eprintln!("akmon: {NEEDS_TERMINAL}");
            }
            ExitCode::from(1)
        }
    }
}

fn model_messages_to_tui(msgs: Vec<Message>) -> Vec<akmon_tui::TuiMessage> {
    use akmon_tui::TuiMessage;
    msgs.into_iter()
        .filter_map(|m| match m.role {
            MessageRole::User => Some(TuiMessage::User { content: m.content }),
            MessageRole::Assistant => Some(TuiMessage::Assistant {
                content: m.content,
                complete: true,
            }),
            _ => None,
        })
        .collect()
}
