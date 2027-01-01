//! `akmon chat`: launch configuration for the interactive terminal UI.

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use akmon_core::AgentConfig;
use akmon_models::{Message, MessageRole};
use akmon_tui::TuiLaunchConfig;

use crate::agent_setup::{
    coalesce_opt, effective_ollama_url, exit_resume_session_error, load_user_global_config,
    merged_cli_model, merged_mcp_server_configs, planner_model_for_tui, resolve_audit_log_path,
    resolve_resume_session_id, seed_project_dot_akmon_if_applicable,
};
use crate::cli_args::Cli;
use crate::project_root::load_akmon_md;
use crate::session_transcript;

const NEEDS_TERMINAL: &str = "the interactive agent needs a terminal. Run one task without it: \
akmon --task \"...\". Create signed evidence from a trace: akmon seal --help";

/// Opens the interactive terminal UI (`akmon` or `akmon chat`) and returns the exit code.
pub(crate) async fn run_chat(cli: &Cli, project_root: &Path, has_git_root: bool) -> ExitCode {
    if !std::io::stdout().is_terminal() {
        eprintln!("akmon: {NEEDS_TERMINAL}");
        return ExitCode::from(1);
    }
    seed_project_dot_akmon_if_applicable(project_root, has_git_root);
    let global = load_user_global_config();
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
            eprintln!("akmon: warning: failed to read AKMON.md: {e}");
            None
        }
    };
    let has_akmon_md = project_root.join("AKMON.md").is_file();

    let mode_label = if cli.yes { "AUTO" } else { "INTERACTIVE" };
    let resolved_resume = match resolve_resume_session_id(cli, project_root) {
        Ok(x) => x,
        Err(e) => {
            exit_resume_session_error(cli, e);
        }
    };
    let session_id = resolved_resume.unwrap_or_else(uuid::Uuid::new_v4);
    let resume_messages = if resolved_resume.is_some() {
        match session_transcript::load_resume_messages(session_id, project_root) {
            Ok(m) => Some(model_messages_to_tui(m)),
            Err(e) => {
                eprintln!("akmon: warning: could not load session transcript: {e}");
                None
            }
        }
    } else {
        None
    };
    let audit_log_path = resolve_audit_log_path(project_root, session_id, cli.audit_log.clone());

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
        yes_web: cli.yes_web,
        auto_yes: cli.yes,
        mcp_servers: merged_mcp_server_configs(cli, &global)
            .into_iter()
            .map(|s| s.url)
            .collect(),
        audit_log_path,
        akmon_md: akmon_content,
        has_akmon_md,
        sandbox_has_git_root: has_git_root,
        auto_commit: cli.auto_commit,
        planner_model: planner_model_for_tui(cli),
        display_theme: global.display.theme,
        session_display_name: cli.session_name.clone(),
        resume_messages,
        journal_resume: resolved_resume.is_some(),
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
