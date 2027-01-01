//! Akmon CLI — project discovery, optional `AKMON.md`, and headless `--task` runs.

mod audit_cmd;
mod bundle_attest;
mod bundle_cmd;
mod bundle_keygen;
mod bundle_prove;
mod cli_args;
mod cli_project;
mod config_cmd;
mod diff_cmd;
mod display;
mod doctor_cmd;
mod evidence_cmd;
mod headless;
mod inspect_cmd;
mod inspect_format;
mod inspect_report;
mod journal_errors;
mod otel_cmd;
mod policy_cmd;
mod redact_cmd;
mod replay_cmd;
mod run_report;
mod seal_cmd;
mod session_index;
mod session_transcript;
mod verify_cmd;

use crate::cli_args::{Cli, Commands, OutputFormat};
use crate::display::{format_iso_utc, truncate_hash};
use crate::inspect_cmd::run_inspect;
use crate::replay_cmd::run_replay;
use crate::verify_cmd::run_verify;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use crate::run_report::print_json_early_error_and_exit;
use akmon_config::AkmonGlobalConfig;
use akmon_core::{AgentConfig, McpServerConfig, Sandbox};
use akmon_models::{
    LlmConnectConfig, LlmProvider, Message, MessageRole, ProviderError, ProviderResolutionTrace,
};
use akmon_tools::{
    ApplyPatchTool, AskFollowupTool, EditTool, GitTool, ListDirectoryTool, MemoryWriteTool,
    PatchTool, ReadFileTool, SearchTool, ShellTool, TodoWriteTool, WebFetchTool, WriteFileTool,
    discover_mcp_tools,
};
use akmon_tui::TuiLaunchConfig;

/// Returns true if `path` is an existing `.git` directory or gitdir file (worktrees).
fn git_working_tree_marker_present(git_path: &Path) -> bool {
    match std::fs::symlink_metadata(git_path) {
        Ok(m) => m.is_dir() || m.is_file(),
        Err(_) => false,
    }
}

/// At most this many directories are checked when walking upward for `.git` (current dir first).
const GIT_ROOT_MAX_DIR_CHECKS: usize = 5;

/// Walks upward from `root` for at most [`GIT_ROOT_MAX_DIR_CHECKS`] directories.
///
/// If the environment variable `AKMON_DEBUG_GIT` is set (any value), prints each directory checked
/// and whether a `.git` marker was found to stderr (for troubleshooting discovery).
fn walk_up_for_git_limited(mut root: PathBuf, max_dir_checks: usize) -> Option<PathBuf> {
    let debug_git = std::env::var_os("AKMON_DEBUG_GIT").is_some();
    for _ in 0..max_dir_checks {
        let git_path = root.join(".git");
        let found = git_working_tree_marker_present(&git_path);
        if debug_git {
            eprintln!(
                "akmon: debug git: dir={} git_marker_present={} .git_path={}",
                root.display(),
                found,
                git_path.display()
            );
        }
        if found {
            return Some(root);
        }
        root = root.parent()?.to_path_buf();
    }
    None
}

fn push_git_walk_start(candidates: &mut Vec<PathBuf>, p: PathBuf) {
    if !candidates.iter().any(|c| c == &p) {
        candidates.push(p);
    }
}

/// Walks upward from `start` looking for a `.git` file or directory, at most
/// [`GIT_ROOT_MAX_DIR_CHECKS`] levels per candidate start path. Returns the directory that
/// contains `.git`, or [`None`] if none is found within that depth.
///
/// Tries several starting paths (`dunce::canonicalize`, [`Path::canonicalize`], and the logical
/// absolute path from [`std::env::current_dir`]) so a repo is found when only one representation
/// resolves correctly.
pub(crate) fn find_git_project_root(start: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(c) = dunce::canonicalize(start) {
        push_git_walk_start(&mut candidates, c);
    }

    if let Ok(c) = start.canonicalize() {
        push_git_walk_start(&mut candidates, c);
    }

    let logical = if start.is_absolute() {
        start.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(start),
            Err(_) => start.to_path_buf(),
        }
    };
    push_git_walk_start(&mut candidates, logical);

    for root in candidates {
        if let Some(found) = walk_up_for_git_limited(root, GIT_ROOT_MAX_DIR_CHECKS) {
            return Some(found);
        }
    }
    None
}

/// Reads `AKMON.md` from `project_root` when the file exists.
///
/// Warns when the file is large: it is reinjected on every model call, so oversized files can
/// dominate input cost despite prompt caching.
const AKMON_MD_MAX_CHARS: usize = 2000;

fn load_akmon_md(project_root: &Path) -> std::io::Result<Option<String>> {
    let path = project_root.join("AKMON.md");
    if path.is_file() {
        let content = std::fs::read_to_string(path)?;
        if content.len() > AKMON_MD_MAX_CHARS {
            tracing::warn!(
                akmon_md_chars = content.len(),
                akmon_md_tokens_estimate = content.len() / 4,
                "AKMON.md is large; files over {} chars (~500+ tokens) add more cost than they save — consider trimming",
                AKMON_MD_MAX_CHARS
            );
        }
        Ok(Some(content))
    } else {
        Ok(None)
    }
}

/// Configuration / setup failure: stderr in text mode, JSON on stdout when `--output json`.
fn exit_early_config_error(cli: &Cli, error: String, text_exit_code: i32) -> ! {
    let error = journal_errors::with_journal_lock_hint(error);
    if cli.output == OutputFormat::Json {
        print_json_early_error_and_exit(error);
    }
    eprintln!("akmon: {error}");
    std::process::exit(text_exit_code);
}

/// [`resolve_resume_session_id`] failure (text mode prints two lines).
fn exit_resume_session_error(cli: &Cli, e: String) -> ! {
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

fn load_user_global_config() -> AkmonGlobalConfig {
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

fn merged_cli_model(cli: &Cli, global: &AkmonGlobalConfig) -> String {
    if cli.model != DEFAULT_CLI_MODEL {
        return cli.model.clone();
    }
    global
        .default_model
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cli.model.clone())
}

fn effective_ollama_url(cli: &Cli, global: &AkmonGlobalConfig) -> String {
    if cli.ollama_url != DEFAULT_OLLAMA_URL {
        return cli.ollama_url.clone();
    }
    global
        .ollama_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cli.ollama_url.clone())
}

fn merged_mcp_server_configs(cli: &Cli, global: &AkmonGlobalConfig) -> Vec<McpServerConfig> {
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
                name: url.clone(),
                url: url.clone(),
                description: String::new(),
            });
        }
    }
    servers
}

async fn register_mcp_tools(
    tools: &mut Vec<Box<dyn akmon_tools::Tool>>,
    servers: &[McpServerConfig],
) {
    for server in servers {
        match discover_mcp_tools(server).await {
            Ok(mcp_tools) => {
                eprintln!(
                    "akmon: MCP server {} — {} tools registered",
                    server.url,
                    mcp_tools.len()
                );
                for t in mcp_tools {
                    tools.push(Box::new(t));
                }
            }
            Err(e) => {
                eprintln!("akmon: MCP server {} unavailable: {e}", server.url);
            }
        }
    }
}

fn provider_resolution_for_cli(cli: &Cli) -> ProviderResolutionTrace {
    let global = load_user_global_config();
    llm_connect_from_cli(cli, &global, merged_cli_model(cli, &global)).explain_provider_resolution()
}

fn coalesce_opt(a: Option<String>, b: Option<String>) -> Option<String> {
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

fn resolve_llm(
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
fn resolve_audit_log_path(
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
        let index = session_index::SessionIndex::load();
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

fn sandbox_for_cli(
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

fn seed_project_dot_akmon_if_applicable(project_root: &Path, has_git_root: bool) {
    if !cli_project::should_ensure_project_dot_akmon(project_root, has_git_root) {
        return;
    }
    if let Err(e) = akmon_core::ensure_dot_akmon_layout(project_root) {
        eprintln!("akmon: warning: could not create .akmon directories: {e}");
    }
}

/// Whether the "no git repository found" sandbox notice is relevant for `command` (F-15).
///
/// Only paths that run the agent in a project sandbox (`chat`, the bare command, `init`) print it.
fn sandbox_warning_applies(command: Option<&Commands>) -> bool {
    matches!(command, None | Some(Commands::Chat | Commands::Init))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::from_process_args();

    // Trust-path commands never touch the project sandbox: dispatch them before resolving the
    // working directory, so offline verification prints no git/sandbox noise (F-15).
    match &cli.command {
        Some(Commands::Seal(seal_args)) => return seal_cmd::run_seal(seal_args),
        Some(Commands::Bundle(bundle_args)) => return bundle_cmd::run_bundle(bundle_args),
        Some(Commands::Otel(otel_args)) => return otel_cmd::run_otel(otel_args),
        Some(Commands::Verify {
            session_id,
            journal,
            format,
            verbose,
        }) => {
            return run_verify(*session_id, journal.clone(), *format, *verbose);
        }
        Some(Commands::Inspect {
            session_id,
            journal,
            format,
            verbose,
            resolve,
            binary,
        }) => {
            return run_inspect(
                *session_id,
                journal.clone(),
                *format,
                *verbose,
                *resolve,
                *binary,
            );
        }
        Some(Commands::Redact(args)) => {
            return redact_cmd::run_redact(
                args.session_id,
                args.output.clone(),
                args.object.clone(),
                args.reason.clone(),
                args.journal.clone(),
                args.format,
            );
        }
        Some(Commands::Diff(args)) => {
            return diff_cmd::run_diff(args.clone());
        }
        Some(Commands::Replay(args)) => {
            return run_replay(args.clone()).await;
        }
        Some(Commands::Audit(a)) => {
            return audit_cmd::run_audit(a.clone(), cli.output == OutputFormat::Json);
        }
        Some(Commands::Evidence(e)) => {
            return evidence_cmd::run_evidence(e.clone(), cli.output == OutputFormat::Json);
        }
        Some(Commands::Config(c)) => {
            return config_cmd::run_config(c.clone(), &cli).await;
        }
        Some(Commands::Doctor(d)) => {
            let global = load_user_global_config();
            let connect = llm_connect_from_cli(&cli, &global, cli.model.clone());
            return doctor_cmd::run_doctor(d.clone(), cli.output == OutputFormat::Json, &connect)
                .await;
        }
        _ => {}
    }

    let cwd = match std::env::current_dir() {
        Ok(p) => p,
        Err(e) => {
            exit_early_config_error(&cli, format!("cannot read current directory: {e}"), 2);
        }
    };

    let (project_root, has_git_root) = cli_project::resolve_sandbox_root(&cwd);
    if !has_git_root && sandbox_warning_applies(cli.command.as_ref()) {
        eprintln!("akmon: no git repository found.");
        eprintln!(
            "Using cwd as sandbox: {}",
            dunce::canonicalize(&project_root)
                .unwrap_or_else(|_| project_root.clone())
                .display()
        );
        eprintln!("Run git init to enable git features.");
    }

    match &cli.command {
        Some(Commands::Init) => {
            return cli_project::run_init(&cli, &project_root).await;
        }
        Some(Commands::New(args)) => {
            return cli_project::run_new(&cli, args, &cwd).await;
        }
        Some(Commands::Policy(p)) => {
            let global = load_user_global_config();
            return policy_cmd::run_policy(
                p.clone(),
                cli.output == OutputFormat::Json,
                &project_root,
                &cwd,
                &global,
                &policy_cmd::PolicyResolutionOptions {
                    profile: cli.policy_profile.map(Into::into),
                    pack_paths: cli.policy_pack.clone(),
                    override_path: cli.policy_override.clone(),
                },
            );
        }
        // Dispatched above; listed so this match stays exhaustive.
        Some(
            Commands::Seal(_)
            | Commands::Bundle(_)
            | Commands::Otel(_)
            | Commands::Verify { .. }
            | Commands::Inspect { .. }
            | Commands::Redact(_)
            | Commands::Diff(_)
            | Commands::Replay(_)
            | Commands::Audit(_)
            | Commands::Evidence(_)
            | Commands::Config(_)
            | Commands::Doctor(_),
        ) => {}
        Some(Commands::Chat) | None => {}
    }

    let Some(task) = cli.task.clone() else {
        seed_project_dot_akmon_if_applicable(&project_root, has_git_root);
        let global = load_user_global_config();
        let azure_ver = if cli.azure_api_version.is_empty() {
            global
                .azure_api_version
                .clone()
                .unwrap_or_else(|| "2024-02-01".into())
        } else {
            cli.azure_api_version.clone()
        };
        let akmon_content = match load_akmon_md(&project_root) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("akmon: warning: failed to read AKMON.md: {e}");
                None
            }
        };
        let has_akmon_md = project_root.join("AKMON.md").is_file();

        let mode_label = if cli.yes { "AUTO" } else { "INTERACTIVE" };
        let resolved_resume = match resolve_resume_session_id(&cli, &project_root) {
            Ok(x) => x,
            Err(e) => {
                exit_resume_session_error(&cli, e);
            }
        };
        let session_id = resolved_resume.unwrap_or_else(uuid::Uuid::new_v4);
        let resume_messages = if resolved_resume.is_some() {
            match session_transcript::load_resume_messages(session_id, &project_root) {
                Ok(m) => Some(model_messages_to_tui(m)),
                Err(e) => {
                    eprintln!("akmon: warning: could not load session transcript: {e}");
                    None
                }
            }
        } else {
            None
        };
        let audit_log_path =
            resolve_audit_log_path(&project_root, session_id, cli.audit_log.clone());

        let tui_config = TuiLaunchConfig {
            version: env!("CARGO_PKG_VERSION").to_string(),
            project_root: project_root.clone(),
            model_name: merged_cli_model(&cli, &global),
            mode_label: mode_label.to_string(),
            session_id,
            max_iterations: AgentConfig::default().max_iterations,
            anthropic_key: coalesce_opt(
                cli.anthropic_key.clone(),
                global.anthropic_api_key.clone(),
            ),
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
            ollama_url: effective_ollama_url(&cli, &global),
            shell_allow: cli.shell_allow.clone(),
            web_fetch: cli.web_fetch,
            yes_web: cli.yes_web,
            auto_yes: cli.yes,
            mcp_servers: merged_mcp_server_configs(&cli, &global)
                .into_iter()
                .map(|s| s.url)
                .collect(),
            audit_log_path,
            akmon_md: akmon_content,
            has_akmon_md,
            sandbox_has_git_root: has_git_root,
            auto_commit: cli.auto_commit,
            planner_model: planner_model_for_tui(&cli),
            display_theme: global.display.theme,
            session_display_name: cli.session_name.clone(),
            resume_messages,
            journal_resume: resolved_resume.is_some(),
            model_estimates: global.model_estimates.clone(),
        };
        return match akmon_tui::run_interactive(tui_config).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("akmon: TUI error: {e}");
                ExitCode::from(1)
            }
        };
    };

    headless::run_headless(&cli, &task, &project_root, has_git_root, &cwd).await
}

#[cfg(test)]
mod tests {

    use super::*;

    use clap::Parser;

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

    #[test]
    fn sandbox_notice_only_for_agent_paths() {
        assert!(sandbox_warning_applies(None));
        assert!(sandbox_warning_applies(Some(&Commands::Chat)));
        assert!(sandbox_warning_applies(Some(&Commands::Init)));
        let cli = Cli::try_parse_from(["akmon", "policy", "show-effective"]).expect("parse");
        assert!(!sandbox_warning_applies(cli.command.as_ref()));
        let cli = Cli::try_parse_from(["akmon", "verify", "550e8400-e29b-41d4-a716-446655440000"])
            .expect("parse");
        assert!(!sandbox_warning_applies(cli.command.as_ref()));
    }
}
