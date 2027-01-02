//! Setup shared by headless and interactive agent runs: CLI flags merged with the user config,
//! provider, tools, sandbox, resume target, and early setup errors.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use akmon_config::AkmonGlobalConfig;
use akmon_core::{
    AutoApproval, McpServerConfig, PolicyEngine, PolicyEngineMode, Sandbox, escape_text, redact_url,
};
use akmon_models::{
    LlmConnectConfig, LlmProvider, Message, ProviderError, ProviderResolutionTrace,
};
use akmon_tools::{
    ApplyPatchTool, AskFollowupTool, EditTool, GitTool, ListDirectoryTool, MemoryWriteTool,
    PatchTool, ReadFileTool, SearchTool, ShellTool, TodoWriteTool, WebFetchTool, WriteFileTool,
    discover_mcp_tools,
};

use crate::cli_args::{Cli, OutputFormat};
use crate::policy_cmd::{PolicyResolutionOptions, ResolvedPolicy, resolve_effective_policy};
use crate::run_report::print_json_early_error_and_exit;
use crate::{cli_project, journal_errors, session_transcript};

/// Configuration / setup failure: stderr in text mode, JSON on stdout when `--output json`.
pub(crate) fn exit_early_config_error(cli: &Cli, error: String, text_exit_code: i32) -> ! {
    let error = journal_errors::with_journal_lock_hint(error);
    if cli.output == OutputFormat::Json {
        print_json_early_error_and_exit(error);
    }
    eprintln!("akmon: {}", escape_text(&error));
    std::process::exit(text_exit_code);
}

/// [`resolve_resumed_session`] failure (text mode prints two lines).
pub(crate) fn exit_resume_session_error(cli: &Cli, e: String) -> ! {
    if cli.output == OutputFormat::Json {
        print_json_early_error_and_exit(format!("{e}\nStart a new session: akmon"));
    }
    eprintln!("akmon: {e}");
    eprintln!("Start a new session: akmon");
    std::process::exit(1);
}

/// Builds the tool registry; [`ShellTool`] is registered only when at least one `--shell-allow` pattern is set
/// and `plan_mode` is `false`.
///
/// [`WebFetchTool`] is registered only when `web_fetch` is true (`--web-fetch`).
///
/// When `plan_mode` is `true`, only read-oriented tools are registered (no write, shell, git, MCP added here).
pub(crate) fn build_tool_registry(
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

pub(crate) fn load_user_global_config() -> AkmonGlobalConfig {
    let Some(path) = akmon_config::akmon_config_path() else {
        return AkmonGlobalConfig::default();
    };
    match akmon_config::load_config_from(&path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "akmon: warning: ignoring invalid config {}: {e}",
                path.display()
            );
            AkmonGlobalConfig::default()
        }
    }
}

const DEFAULT_CLI_MODEL: &str = "llama3.2";

const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";

pub(crate) fn merged_cli_model(cli: &Cli, global: &AkmonGlobalConfig) -> String {
    if cli.model != DEFAULT_CLI_MODEL {
        return cli.model.clone();
    }
    global
        .default_model
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cli.model.clone())
}

pub(crate) fn effective_ollama_url(cli: &Cli, global: &AkmonGlobalConfig) -> String {
    if cli.ollama_url != DEFAULT_OLLAMA_URL {
        return cli.ollama_url.clone();
    }
    global
        .ollama_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cli.ollama_url.clone())
}

/// The policy from the command line, the user's config and the project; `None` when there is none.
pub(crate) fn resolve_cli_policy(
    cli: &Cli,
    project_root: &Path,
    cwd: &Path,
    global: &AkmonGlobalConfig,
) -> Result<Option<ResolvedPolicy>, String> {
    let options = PolicyResolutionOptions {
        profile: cli.policy_profile.map(Into::into),
        pack_paths: cli.policy_pack.clone(),
        override_path: cli.policy_override.clone(),
    }
    .with_cli_paths_relative_to(cwd);
    resolve_effective_policy(project_root, global, &options)
        .map_err(|e| format!("failed to resolve effective policy: {e}"))
}

/// What runs without a question when no policy is configured: nothing, or what `--yes` covers.
pub(crate) fn policy_without_rules(cli: &Cli) -> PolicyEngine {
    let confirm_writes = true;
    PolicyEngine::new(match auto_approval(cli) {
        AutoApproval { fetches: true, .. } => {
            PolicyEngineMode::AutoApproveReadsAndFetch { confirm_writes }
        }
        AutoApproval { reads: true, .. } => PolicyEngineMode::AutoApproveReads { confirm_writes },
        AutoApproval { .. } => PolicyEngineMode::Interactive,
    })
}

/// What `--yes` and `--yes-web` approve.
pub(crate) fn auto_approval(cli: &Cli) -> AutoApproval {
    AutoApproval {
        reads: cli.yes,
        fetches: cli.yes && cli.web_fetch && cli.yes_web,
    }
}

pub(crate) fn merged_mcp_server_configs(
    cli: &Cli,
    global: &AkmonGlobalConfig,
) -> Vec<McpServerConfig> {
    let mut servers = Vec::new();
    for entry in &global.mcp {
        if entry.enabled {
            servers.push(McpServerConfig {
                name: entry.name.clone(),
                url: entry.url.clone(),
                description: String::new(),
            });
        }
    }
    for url in &cli.mcp_server {
        if !servers.iter().any(|s| s.url == *url) {
            servers.push(McpServerConfig {
                name: redact_url(url),
                url: url.clone(),
                description: String::new(),
            });
        }
    }
    servers
}

pub(crate) async fn register_mcp_tools(
    tools: &mut Vec<Box<dyn akmon_tools::Tool>>,
    servers: &[McpServerConfig],
) {
    for server in servers {
        match discover_mcp_tools(server).await {
            Ok(mcp_tools) => {
                eprintln!(
                    "akmon: MCP server {} — {} tools registered",
                    redact_url(&server.url),
                    mcp_tools.len()
                );
                for t in mcp_tools {
                    tools.push(Box::new(t));
                }
            }
            Err(e) => {
                eprintln!(
                    "akmon: MCP server {} unavailable: {e}",
                    redact_url(&server.url)
                );
            }
        }
    }
}

pub(crate) fn provider_resolution_for_cli(cli: &Cli) -> ProviderResolutionTrace {
    let global = load_user_global_config();
    llm_connect_from_cli(cli, &global, merged_cli_model(cli, &global)).explain_provider_resolution()
}

pub(crate) fn coalesce_opt(a: Option<String>, b: Option<String>) -> Option<String> {
    a.filter(|s| !s.trim().is_empty())
        .or_else(|| b.filter(|s| !s.trim().is_empty()))
}

/// Builds [`LlmConnectConfig`] from CLI flags merged with `~/.akmon/config.toml`.
pub(crate) fn llm_connect_from_cli(
    cli: &Cli,
    global: &AkmonGlobalConfig,
    model: String,
) -> LlmConnectConfig {
    let azure_ver = if cli.azure_api_version.is_empty() {
        global
            .azure_api_version
            .clone()
            .unwrap_or_else(|| "2024-02-01".into())
    } else {
        cli.azure_api_version.clone()
    };
    LlmConnectConfig {
        model,
        ollama_url: effective_ollama_url(cli, global),
        anthropic_api_key: coalesce_opt(
            cli.anthropic_key.clone(),
            global.anthropic_api_key.clone(),
        ),
        openrouter_api_key: coalesce_opt(
            cli.openrouter_key.clone(),
            global.openrouter_api_key.clone(),
        ),
        openai_api_key: coalesce_opt(cli.openai_key.clone(), global.openai_api_key.clone()),
        groq_api_key: coalesce_opt(cli.groq_key.clone(), global.groq_api_key.clone()),
        azure_openai_endpoint: coalesce_opt(
            cli.azure_endpoint.clone(),
            global.azure_openai_endpoint.clone(),
        ),
        azure_openai_api_key: coalesce_opt(
            cli.azure_key.clone(),
            global.azure_openai_api_key.clone(),
        ),
        azure_api_version: azure_ver,
        bedrock_explicit: cli.bedrock,
        aws_region: cli.aws_region.clone(),
        openai_compatible_url: coalesce_opt(
            cli.openai_compatible_url.clone(),
            global.openai_compatible_url.clone(),
        ),
        openai_compatible_api_key: coalesce_opt(
            cli.openai_compatible_key.clone(),
            global.openai_compatible_api_key.clone(),
        ),
    }
}

pub(crate) fn resolve_llm(
    cli: &Cli,
    global: &AkmonGlobalConfig,
    model: String,
) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    llm_connect_from_cli(cli, global, model).resolve()
}

/// Resolves the planner model for architect mode: `--planner-model`, then `~/.akmon/config.toml` `[architect]`, then `llama3.2`.
pub(crate) fn planner_model_for_tui(cli: &Cli) -> String {
    let global = load_user_global_config();
    cli.planner_model
        .clone()
        .or(global.architect.planner_model.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "llama3.2".into())
}

/// Default JSONL audit path under `project_root`: `.akmon/audit/{session_id}.jsonl`.
fn default_audit_log_path(project_root: &Path, session_id: uuid::Uuid) -> PathBuf {
    project_root
        .join(".akmon")
        .join("audit")
        .join(format!("{session_id}.jsonl"))
}

/// Resolves the audit file path: explicit `--audit-log` or the default under `.akmon/audit/`.
pub(crate) fn resolve_audit_log_path(
    project_root: &Path,
    session_id: uuid::Uuid,
    custom: Option<PathBuf>,
) -> PathBuf {
    match custom {
        Some(p) => p,
        None => default_audit_log_path(project_root, session_id),
    }
}

fn resolve_resume_session_id(cli: &Cli, project_root: &Path) -> Result<Option<uuid::Uuid>, String> {
    if cli.continue_last {
        let index = akmon_tui::SessionIndex::load();
        let Some(entry) = index.get_for_project(project_root) else {
            return Err("No previous session found for this directory.".into());
        };
        let u = uuid::Uuid::parse_str(&entry.session_id)
            .map_err(|e| format!("invalid session id in index: {e}"))?;
        return Ok(Some(u));
    }
    if let Some(ref s) = cli.resume_session {
        return session_transcript::resolve_session_id_from_cli_arg(s).map(Some);
    }
    Ok(None)
}

/// The session named by `--continue` or `--session` with its saved conversation, or `None` when
/// neither flag is given.
///
/// A named session whose conversation cannot be loaded is an error: starting without it would
/// answer as if nothing had been said, and the report would claim a link that does not exist.
pub(crate) fn resolve_resumed_session(
    cli: &Cli,
    project_root: &Path,
) -> Result<Option<(uuid::Uuid, Vec<Message>)>, String> {
    let Some(id) = resolve_resume_session_id(cli, project_root)? else {
        return Ok(None);
    };
    session_transcript::load_resume_messages(id, project_root)
        .map(|messages| Some((id, messages)))
        .map_err(|e| format!("cannot continue session {id}: {e}"))
}

pub(crate) fn sandbox_for_cli(
    project_root: PathBuf,
    has_git_root: bool,
    add_dirs: &[PathBuf],
) -> Arc<Sandbox> {
    let extra: Vec<PathBuf> = add_dirs
        .iter()
        .filter_map(|p| dunce::canonicalize(p).ok())
        .collect();
    if extra.is_empty() {
        Arc::new(Sandbox::with_git_root(project_root, has_git_root))
    } else {
        Arc::new(Sandbox::with_additional_roots_git(
            project_root,
            extra,
            has_git_root,
        ))
    }
}

pub(crate) fn seed_project_dot_akmon_if_applicable(project_root: &Path, has_git_root: bool) {
    if !cli_project::should_ensure_project_dot_akmon(project_root, has_git_root) {
        return;
    }
    if let Err(e) = akmon_core::ensure_dot_akmon_layout(project_root) {
        eprintln!("akmon: warning: could not create .akmon directories: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(
        shell_allow: &[String],
        web_fetch: bool,
        has_git_root: bool,
        plan_mode: bool,
    ) -> Vec<Box<dyn akmon_tools::Tool>> {
        build_tool_registry(shell_allow, web_fetch, has_git_root, plan_mode)
    }

    #[test]
    fn shell_tool_omitted_without_allow_flags() {
        let t = reg(&[], false, false, false);
        assert!(!t.iter().any(|x| x.name() == "shell"));
    }

    #[test]
    fn shell_tool_registered_when_allow_patterns_present() {
        let t = reg(&["echo *".into()], false, false, false);
        assert!(t.iter().any(|x| x.name() == "shell"));
    }

    #[test]
    fn web_fetch_tool_omitted_without_flag() {
        let t = reg(&[], false, false, false);
        assert!(!t.iter().any(|x| x.name() == "web_fetch"));
    }

    #[test]
    fn web_fetch_tool_registered_when_flag_set() {
        let t = reg(&[], true, false, false);
        assert!(t.iter().any(|x| x.name() == "web_fetch"));
    }

    #[test]
    fn git_tool_registered_when_has_git_root() {
        let t = reg(&[], false, true, false);
        assert!(t.iter().any(|x| x.name() == "git"));
        let t2 = reg(&[], false, false, false);
        assert!(!t2.iter().any(|x| x.name() == "git"));
    }

    #[test]
    fn plan_mode_registry_has_reads_only() {
        let t = reg(&["echo *".into()], true, true, true);
        assert!(t.iter().any(|x| x.name() == "read_file"));
        assert!(t.iter().any(|x| x.name() == "list_directory"));
        assert!(t.iter().any(|x| x.name() == "search"));
        assert!(t.iter().any(|x| x.name() == "web_fetch"));
        assert!(!t.iter().any(|x| x.name() == "write_file"));
        assert!(!t.iter().any(|x| x.name() == "shell"));
        assert!(!t.iter().any(|x| x.name() == "git"));
    }
}
