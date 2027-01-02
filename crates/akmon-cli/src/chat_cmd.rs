//! `akmon chat`: launch configuration for the interactive terminal UI.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use akmon_core::{
    AgentConfig, AutoApproval, PolicyEngine, PolicyEngineMode, escape_inline,
    restrict_policy_config,
};
use akmon_models::{Message, MessageRole};
use akmon_tui::TuiLaunchConfig;

use crate::agent_setup::{
    auto_approval, coalesce_opt, effective_ollama_url, exit_early_config_error,
    exit_resume_session_error, load_user_global_config, merged_cli_model,
    merged_mcp_server_configs, planner_model_for_tui, policy_without_rules, resolve_audit_log_path,
    resolve_cli_policy, resolve_resumed_session, seed_project_dot_akmon_if_applicable,
};
use crate::cli_args::Cli;
use crate::policy_cmd::ResolvedPolicy;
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
    let (policy, policy_notice) = match resolve_cli_policy(cli, project_root, cwd, &global) {
        Ok(Some(resolved)) => {
            let (policy, notice) = chat_policy(resolved, auto_approval(cli), project_root);
            (policy, Some(notice))
        }
        Ok(None) => (policy_without_rules(cli), None),
        Err(e) => exit_early_config_error(cli, e, 2),
    };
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

/// The policy of a terminal UI session, and what to tell the user about it.
///
/// Rules that the user chose decide alone, as they do for `--task`. Files that only the project
/// brings can take permissions away, but never add one or silence a prompt: the project may come
/// from a stranger.
fn chat_policy(
    resolved: ResolvedPolicy,
    approval: AutoApproval,
    project_root: &Path,
) -> (PolicyEngine, String) {
    let files = shown_files(&resolved.unnamed_project_files, project_root);
    let Some(chosen) = resolved.chosen else {
        let asks = if approval.reads {
            "Actions they allow still ask you, apart from what --yes covers"
        } else {
            "Actions they allow still ask you"
        };
        let notice = format!(
            "This project has policy rules that you did not choose. {asks}, everything else is denied, and MCP tools are denied. To let the rules decide alone, name their files with --policy-pack or --policy-override: {files}"
        );
        return (PolicyEngine::asking(resolved.effective, approval), notice);
    };
    let mut notice = "Policy active. What your rules allow runs without a question, and everything else is denied.".to_owned();
    let rules = if files.is_empty() {
        chosen
    } else {
        notice.push_str(&format!(
            " The project also has policy files that you did not choose. Only their deny rules apply: {files}"
        ));
        restrict_policy_config(&chosen, &resolved.effective)
    };
    let mode = PolicyEngineMode::Configured(rules);
    (PolicyEngine::new(mode), notice)
}

/// A few of the file names, short enough that they cannot push the notice off the screen.
fn shown_files(files: &[PathBuf], project_root: &Path) -> String {
    const SHOWN: usize = 3;
    const MAX_CHARS: usize = 60;
    let mut names: Vec<String> = files
        .iter()
        .take(SHOWN)
        .map(|file| {
            let name = file.strip_prefix(project_root).unwrap_or(file);
            let name = escape_inline(&name.to_string_lossy()).into_owned();
            if name.chars().count() <= MAX_CHARS {
                return format!("\"{name}\"");
            }
            let start: String = name.chars().take(MAX_CHARS).collect();
            format!("\"{start}…\"")
        })
        .collect();
    if files.len() > SHOWN {
        names.push(format!("and {} more", files.len() - SHOWN));
    }
    names.join(", ")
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

#[cfg(test)]
mod tests {
    use super::*;
    use akmon_core::{Permission, PolicyConfig};

    fn resolved(chosen: Option<serde_json::Value>, project: serde_json::Value) -> ResolvedPolicy {
        let parse = |rules: serde_json::Value| {
            serde_json::from_value::<PolicyConfig>(rules).expect("rules")
        };
        let chosen = chosen.map(parse);
        let base = chosen.clone().unwrap_or_default();
        ResolvedPolicy {
            effective: akmon_core::merge_policy_config(&base, &parse(project)),
            sources: Vec::new(),
            chosen,
            unnamed_project_files: vec!["/p/.akmon/policy.toml".into()],
        }
    }

    fn write(path: &str) -> Permission {
        Permission::WriteFile { path: path.into() }
    }

    #[test]
    fn a_project_cannot_widen_what_the_user_chose() {
        let all = serde_json::json!({"filesystem": {"read": {"allow": ["**"]}, "write": {"allow": ["**"], "deny": ["src/gen/**"]}}});
        let mine = serde_json::json!({"filesystem": {"write": {"allow": ["src/**"]}}});
        let yes = AutoApproval {
            reads: true,
            fetches: true,
        };
        let (policy, notice) = chat_policy(resolved(Some(mine), all.clone()), yes, Path::new("/p"));
        let allowed = |permission| {
            policy
                .evaluate_automatic("s", permission)
                .expect("decides")
                .allowed
        };
        assert!(allowed(write("src/a")));
        assert!(!allowed(write("src/gen/a")), "the project can deny");
        assert!(!allowed(write("other")), "the project cannot allow");
        assert!(!allowed(Permission::ReadFile { path: "a".into() }));
        assert!(notice.contains("\".akmon/policy.toml\""), "{notice}");

        // Without rules of the user's own, what the project allows is still a question.
        let (policy, _) = chat_policy(
            resolved(None, all),
            AutoApproval::default(),
            Path::new("/p"),
        );
        assert!(policy.evaluate_automatic("s", write("a")).is_err());
    }

    #[test]
    fn long_or_many_file_names_do_not_fill_the_notice() {
        let files: Vec<PathBuf> = (0..50)
            .map(|i| format!("/p/{i}{}\u{1b}[2J", "z".repeat(200)).into())
            .collect();
        let shown = shown_files(&files, Path::new("/p"));
        assert!(
            shown.len() < 260 && shown.ends_with("and 47 more"),
            "{shown}"
        );
        assert!(!shown.contains('\u{1b}'));
    }
}
