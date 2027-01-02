//! Native `git` tool: structured status, diff, log, and safe mutating commands inside the sandbox.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use akmon_core::UtcTimestamp;
use akmon_core::{AuditEvent, Sandbox};
use async_trait::async_trait;
use regex::Regex;
use serde_json::{Value as JsonValue, json};
use tokio::process::Command as TokioCommand;

use crate::Tool;
use crate::context::ToolContext;
use crate::git_args::{GitArgs, Grammar, Role, stash_ref, validate_revision};
use crate::git_filter::{
    Overwrite, SAFE_DIFF, argv, commit_excludes, diff_excludes, filtered_log, pathspecs,
    refuse_denied_writes,
};
use crate::git_guard::{guard, hint, notes, without_submodules};
use crate::output::{ToolErrorCode, ToolOutput};

/// Wall-clock limit for each git subprocess.
const GIT_TIMEOUT_SECS: u64 = 30;
/// Max diff/show text returned before truncation notice.
const MAX_DIFF_CHARS: usize = 8000;
/// Max `git log` lines returned.
pub(crate) const MAX_LOG_LINES: usize = 50;

/// Subcommands that must never be forwarded to git.
const DISALLOWED: &[&str] = &[
    "push",
    "pull",
    "fetch",
    "clone",
    "remote",
    "config",
    "credential",
    "filter-branch",
];

/// Runs git in `root` with non-interactive env and a wall-clock timeout.
///
/// Calls that only read start no program that the repository's own configuration names.
async fn run_git(root: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    let timeout = Duration::from_secs(GIT_TIMEOUT_SECS);
    let guard = guard(root, args, timeout).await?;
    let mut all: Vec<&str> = guard.config.iter().map(String::as_str).collect();
    all.extend(FORCED_CONFIG);
    all.extend(without_submodules(args));
    run_command_with_timeout("git", root, &all, &guard.env, timeout).await
}

/// Configuration forced for every command built from tool arguments: file names relative to the
/// repository root, and no extra output or contents switched on by user configuration.
const FORCED_CONFIG: [&str; 6] = [
    "-c",
    "diff.relative=false",
    "-c",
    "diff.submodule=short",
    "-c",
    "log.showSignature=false",
];

/// [`run_git`] for owned arguments.
pub(crate) async fn run_git_args(
    root: &Path,
    args: &[String],
) -> Result<std::process::Output, String> {
    let all: Vec<&str> = args.iter().map(String::as_str).collect();
    run_git(root, &all).await
}

/// Runs git and returns its standard output, or a tool error when it fails.
pub(crate) async fn run_git_text(
    root: &Path,
    args: &[String],
    label: &str,
) -> Result<String, ToolOutput> {
    run_git_args(root, args)
        .await
        .and_then(|out| output_json_or_err(out, label))
        .map_err(|e| git_error(ToolErrorCode::SubprocessFailed, e))
}

/// Shorthand for a [`ToolOutput::Error`].
pub(crate) fn git_error(code: ToolErrorCode, message: String) -> ToolOutput {
    ToolOutput::Error { code, message }
}

/// Runs `program` in `root` with non-interactive env and `timeout`.
///
/// Drives the child through `tokio::process` with `kill_on_drop(true)`: when the timeout
/// elapses, `tokio::time::timeout` drops the in-flight output future, which drops the child
/// handle and kills it. Without this a stuck git process (a stale lock file, a stalled network
/// mount) would leak both the process and a blocking-pool thread indefinitely.
///
/// Takes `program` and `timeout` as parameters (rather than hardcoding `"git"` and
/// [`GIT_TIMEOUT_SECS`]) so the timeout/kill behavior itself can be exercised deterministically
/// in tests without waiting out a real multi-second hang.
pub(crate) async fn run_command_with_timeout(
    program: &str,
    root: &Path,
    args: &[&str],
    env: &[(&str, &str)],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let output = TokioCommand::new(program)
        .args(args)
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "echo")
        .envs(env.iter().copied())
        // These change how the pathspecs built by this crate are interpreted.
        .env_remove("GIT_LITERAL_PATHSPECS")
        .env_remove("GIT_GLOB_PATHSPECS")
        .env_remove("GIT_NOGLOB_PATHSPECS")
        .env_remove("GIT_ICASE_PATHSPECS")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(timeout, output).await {
        Ok(Ok(o)) => Ok(o),
        Ok(Err(e)) => Err(format!("git I/O error: {e}")),
        Err(_) => Err(format!("git timed out after {timeout:?}")),
    }
}

fn output_json_or_err(out: std::process::Output, ctx: &str) -> Result<String, String> {
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let hint = err.trim();
        if hint.is_empty() {
            return Err(format!("git {ctx} failed (exit {})", out.status));
        }
        return Err(format!("git {ctx}: {hint}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Structured git operations in the project repository.
pub struct GitTool;

impl GitTool {
    /// Creates a [`GitTool`] instance (stateless).
    pub fn new() -> Self {
        Self
    }
}

impl Default for GitTool {
    fn default() -> Self {
        Self::new()
    }
}

fn git_placeholder_permissions() -> &'static [akmon_core::Permission] {
    use std::sync::OnceLock;
    static CELL: OnceLock<[akmon_core::Permission; 1]> = OnceLock::new();
    CELL.get_or_init(|| {
        [akmon_core::Permission::ExecuteCommand {
            command: "git".into(),
            cwd: PathBuf::new(),
        }]
    })
    .as_slice()
}

/// The `args` array. Anything but strings is an error, so the tool never runs a command that
/// differs from the one the policy check saw.
fn string_args(args: Option<&JsonValue>) -> Result<Vec<String>, String> {
    let invalid = || "\"args\" must be an array of strings".to_string();
    match args {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or_else(invalid))
            .collect(),
        Some(_) => Err(invalid()),
    }
}

/// Whether a `git` tool call with these arguments only reads, as policy should treat it.
///
/// True only when the tool would accept the arguments for a reading subcommand. Anything else,
/// including a flag that is not on the allowlist or an unknown subcommand, counts as a write.
#[must_use]
pub fn git_call_is_read_only(args: &JsonValue) -> bool {
    let Ok(argv) = string_args(args.get("args")) else {
        return false;
    };
    let accepts = |grammar, argv: &[String]| GitArgs::parse(grammar, argv).is_ok();
    match args.get("subcommand").and_then(JsonValue::as_str) {
        // Takes no arguments; the tool ignores them.
        Some("status") => true,
        Some("diff") => accepts(Grammar::Diff, &argv),
        Some("log") => accepts(Grammar::Log, &argv),
        Some("show") => accepts(Grammar::Show, &argv),
        Some("branch") => argv.is_empty(),
        Some("stash") => argv.split_first().is_some_and(|(action, rest)| {
            action == "list"
                && GitArgs::parse(Grammar::StashList, rest).is_ok_and(|a| a.operands.is_empty())
        }),
        _ => false,
    }
}

/// The command line that a `git` tool call asks for, quoted like a shell command, so that a prompt
/// can show all of it.
#[must_use]
pub fn git_command_line(args: &JsonValue) -> String {
    let text = |v: &JsonValue| match v.as_str() {
        Some(s) => shell_quoted(s),
        None => shell_quoted(&v.to_string()),
    };
    let mut line = "git".to_owned();
    let mut push = |word: &str| {
        line.push(' ');
        line.push_str(word);
    };
    let subcommand = args.get("subcommand");
    if let Some(sub) = subcommand {
        push(&text(sub));
    }
    if subcommand.and_then(JsonValue::as_str) == Some("commit")
        && let Some(message) = args.get("message")
    {
        push("-m");
        push(&text(message));
    }
    match args.get("args") {
        None | Some(JsonValue::Null) => {}
        Some(JsonValue::Array(items)) => items.iter().for_each(|item| push(&text(item))),
        Some(other) => push(&text(other)),
    }
    line
}

fn shell_quoted(word: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@%+,^~{}".contains(c);
    if !word.is_empty() && word.chars().all(is_plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

fn validate_subcommand(sub: &str) -> Result<(), String> {
    if DISALLOWED.contains(&sub) {
        return Err(format!(
            "git {sub} is not allowed. Allowed: status, diff, log, add, commit, branch, stash, show, restore"
        ));
    }
    Ok(())
}

fn validate_paths_in_sandbox(ctx: &ToolContext, paths: &[String]) -> Result<(), ToolOutput> {
    for p in paths {
        if ctx.resolve_path(p).is_err() {
            return Err(git_error(
                ToolErrorCode::InvalidArgs,
                format!("path escapes sandbox or is invalid: {p}"),
            ));
        }
    }
    Ok(())
}

/// Parses `argv` for a subcommand whose operands are all paths.
fn parse_with_paths(
    ctx: &ToolContext,
    grammar: Grammar,
    argv: &[String],
) -> Result<GitArgs, ToolOutput> {
    let parsed = parse_args(grammar, argv)?;
    validate_paths_in_sandbox(ctx, &parsed.operands)?;
    Ok(parsed)
}

fn parse_args(grammar: Grammar, argv: &[String]) -> Result<GitArgs, ToolOutput> {
    GitArgs::parse(grammar, argv).map_err(|m| git_error(ToolErrorCode::InvalidArgs, m))
}

fn no_operands(parsed: &GitArgs, what: &str) -> Result<(), ToolOutput> {
    match parsed.operands.first() {
        None => Ok(()),
        Some(extra) => Err(git_error(
            ToolErrorCode::InvalidArgs,
            format!("git {what} takes no argument: {extra}"),
        )),
    }
}

/// Cuts contents to [`MAX_DIFF_CHARS`]; returns whether it did.
fn truncate_diff(text: &mut String) -> bool {
    let truncated = text.len() > MAX_DIFF_CHARS;
    if truncated {
        akmon_core::truncate_string_at_char_boundary(text, MAX_DIFF_CHARS);
        text.push_str("\n[diff truncated — use args to narrow scope]");
    }
    truncated
}

/// Serializes a result, adding the number of files withheld by policy when there are any.
fn success(mut payload: JsonValue, withheld: usize) -> ToolOutput {
    if withheld > 0
        && let Some(map) = payload.as_object_mut()
    {
        map.insert("files_withheld_by_policy".into(), json!(withheld));
    }
    ToolOutput::Success {
        content: serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
    }
}

async fn git_diff(
    ctx: &ToolContext,
    root: &Path,
    args: &[String],
) -> Result<ToolOutput, ToolOutput> {
    let parsed = parse_with_paths(ctx, Grammar::Diff, args)?;
    let sides = parsed.args_with(&[Role::Select]);
    let excludes = diff_excludes(ctx, root, &sides, &parsed.operands).await?;
    let mut tail = argv(&SAFE_DIFF, &parsed.flag_args());
    tail.extend(excludes.pathspecs(&parsed.operands));
    let (files, insertions, deletions) = parse_diff_stat(root, &tail).await;
    let mut diff = run_git_text(root, &argv(&["diff"], &tail), "diff").await?;
    let truncated = truncate_diff(&mut diff);
    Ok(success(
        json!({
            "args": args,
            "diff": diff,
            "truncated": truncated,
            "files_changed": files,
            "insertions": insertions,
            "deletions": deletions,
        }),
        excludes.count(),
    ))
}

/// Whether the output depends on file contents. Besides printing them, `-S` and `-G` disclose
/// whether a file contains a given text.
fn reveals_contents(parsed: &GitArgs) -> bool {
    parsed.has_role(Role::Patch) || parsed.has(&["-S", "-G"])
}

async fn git_log(
    ctx: &ToolContext,
    root: &Path,
    args: &[String],
) -> Result<ToolOutput, ToolOutput> {
    let parsed = parse_with_paths(ctx, Grammar::Log, args)?;
    let (log, withheld, more) = if ctx.has_configured_policy() && reveals_contents(&parsed) {
        filtered_log(ctx, root, &parsed).await?
    } else {
        let mut git = argv(&["log"], &[]);
        git.extend(SAFE_DIFF.map(String::from));
        if args.is_empty() {
            git.extend(["--oneline".to_string(), "-10".to_string()]);
        }
        git.extend(parsed.flag_args());
        git.extend(pathspecs(&parsed.operands));
        (run_git_text(root, &git, "log").await?, 0, false)
    };
    let shown: Vec<&str> = log.lines().take(MAX_LOG_LINES).collect();
    Ok(success(
        json!({
            "args": if args.is_empty() { json!(["--oneline", "-10"]) } else { json!(args) },
            "log": shown.join("\n"),
            "truncated": more || log.lines().count() > MAX_LOG_LINES,
        }),
        withheld,
    ))
}

async fn git_show(
    ctx: &ToolContext,
    root: &Path,
    args: &[String],
) -> Result<ToolOutput, ToolOutput> {
    let parsed = parse_with_paths(ctx, Grammar::Show, args)?;
    let mut git = argv(&["show", "--stat"], &[]);
    git.extend(SAFE_DIFF.map(String::from));
    git.extend(parsed.flag_args());
    let withheld = if reveals_contents(&parsed) {
        // Resolve HEAD once so the files checked belong to the commit that is shown.
        let head = argv(&["rev-parse", "--verify", "HEAD"], &[]);
        let commit = run_git_text(root, &head, "show").await?.trim().to_string();
        let excludes = commit_excludes(ctx, root, std::slice::from_ref(&commit)).await?;
        git.push(commit);
        git.extend(excludes.pathspecs(&parsed.operands));
        excludes.count()
    } else {
        git.push("HEAD".into());
        git.extend(pathspecs(&parsed.operands));
        0
    };
    let mut text = run_git_text(root, &git, "show").await?;
    let truncated = truncate_diff(&mut text);
    Ok(success(
        json!({
            "commit": "HEAD",
            "author": "",
            "date": "",
            "message": "",
            "diff": text,
            "truncated": truncated,
        }),
        withheld,
    ))
}

async fn git_add(
    ctx: &ToolContext,
    root: &Path,
    args: &[String],
) -> Result<ToolOutput, ToolOutput> {
    if args
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "-p" || a == "--patch")
    {
        return Err(git_error(
            ToolErrorCode::InvalidArgs,
            "Interactive git add is not supported. Pass specific file paths instead.".into(),
        ));
    }
    let parsed = parse_with_paths(ctx, Grammar::Add, args)?;
    let mut git = argv(&["add"], &parsed.flag_args());
    git.extend(pathspecs(&parsed.operands));
    run_git_text(root, &git, "add").await?;
    Ok(success(
        json!({ "staged": parsed.operands, "success": true }),
        0,
    ))
}

async fn git_restore(
    ctx: &ToolContext,
    root: &Path,
    args: &[String],
) -> Result<ToolOutput, ToolOutput> {
    let parsed = parse_with_paths(ctx, Grammar::Restore, args)?;
    if parsed.operands.is_empty() {
        return Err(git_error(
            ToolErrorCode::InvalidArgs,
            "restore requires at least one file path in args".into(),
        ));
    }
    let mut source = None;
    for flag in &parsed.flags {
        if matches!(flag.name, "-s" | "--source")
            && let Some(rev) = flag.value.as_deref()
        {
            validate_revision(rev).map_err(|m| git_error(ToolErrorCode::InvalidArgs, m))?;
            source = Some(rev);
        }
    }
    let index_only = parsed.has(&["-S", "--staged"]) && !parsed.has(&["-W", "--worktree"]);
    if !index_only {
        let paths = &parsed.operands;
        refuse_denied_writes(ctx, root, Overwrite::Restore { source, paths }).await?;
    }
    let mut git = argv(&["restore"], &parsed.flag_args());
    git.extend(pathspecs(&parsed.operands));
    run_git_text(root, &git, "restore").await?;
    Ok(success(
        json!({ "restored": parsed.operands, "success": true }),
        0,
    ))
}

async fn git_branch(root: &Path, args: &[String]) -> Result<ToolOutput, ToolOutput> {
    let parsed = parse_args(Grammar::Branch, args)?;
    if let Some(bad) = parsed.operands.iter().find(|o| o.starts_with('-')) {
        return Err(git_error(
            ToolErrorCode::InvalidArgs,
            format!("invalid git revision or branch name: {bad:?}"),
        ));
    }
    let mut git = argv(&["branch"], &parsed.flag_args());
    git.extend(parsed.operands.iter().cloned());
    let stdout = run_git_text(root, &git, "branch").await?;
    if args.is_empty() {
        let current = run_git(root, &["branch", "--show-current"])
            .await
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let branches: Vec<&str> = stdout
            .lines()
            .map(|l| l.trim().trim_start_matches('*').trim())
            .filter(|l| !l.is_empty())
            .collect();
        return Ok(success(
            json!({ "current": current, "branches": branches }),
            0,
        ));
    }
    let action = if parsed.has(&["-d", "-D", "--delete"]) {
        "deleted"
    } else {
        "created"
    };
    Ok(success(
        json!({
            "success": true,
            "action": action,
            "branch": parsed.operands.first().cloned().unwrap_or_default(),
        }),
        0,
    ))
}

async fn git_stash(
    ctx: &ToolContext,
    root: &Path,
    args: &[String],
) -> Result<ToolOutput, ToolOutput> {
    let invalid = |m: String| git_error(ToolErrorCode::InvalidArgs, m);
    // `git stash` and `git stash -u` mean `git stash push ...`.
    let (action, rest) = match args.split_first() {
        Some((first, rest)) if !first.starts_with('-') => (first.as_str(), rest),
        _ => ("push", args),
    };
    let mut withheld = 0;
    let git = match action {
        "list" => {
            let parsed = parse_args(Grammar::StashList, rest)?;
            no_operands(&parsed, "stash list")?;
            argv(&["stash", "list"], &parsed.flag_args())
        }
        "show" => {
            // `git stash show` accepts no pathspec, so show the equivalent diff instead.
            let parsed = parse_args(Grammar::StashShow, rest)?;
            let stash = stash_ref(&parsed.operands).map_err(invalid)?;
            let sides = [format!("{stash}^1"), stash];
            let excludes = diff_excludes(ctx, root, &sides, &[]).await?;
            withheld = excludes.count();
            let mut git = argv(&["diff"], &[]);
            git.extend(SAFE_DIFF.map(String::from));
            if parsed.flags.is_empty() {
                git.push("--stat".into());
            }
            git.extend(parsed.flag_args());
            git.extend(sides);
            git.extend(excludes.pathspecs(&[]));
            git
        }
        "push" | "save" => {
            let mut parsed = parse_args(Grammar::StashPush, rest)?;
            let mut git = argv(&["stash", "push"], &parsed.flag_args());
            if action == "save" && !parsed.operands.is_empty() {
                git.push(format!("--message={}", parsed.operands.join(" ")));
                parsed.operands.clear();
            }
            validate_paths_in_sandbox(ctx, &parsed.operands)?;
            let change = Overwrite::StashPush {
                untracked: parsed.has(&["-u", "--include-untracked"]),
                paths: &parsed.operands,
            };
            refuse_denied_writes(ctx, root, change).await?;
            git.extend(pathspecs(&parsed.operands));
            git
        }
        "pop" | "apply" => {
            let parsed = parse_args(Grammar::StashPop, rest)?;
            let stash = stash_ref(&parsed.operands).map_err(invalid)?;
            let change = Overwrite::StashApply { stash: &stash };
            refuse_denied_writes(ctx, root, change).await?;
            let mut git = argv(&["stash", action], &parsed.flag_args());
            git.push(stash);
            git
        }
        "drop" => {
            let parsed = parse_args(Grammar::StashDrop, rest)?;
            let mut git = argv(&["stash", "drop"], &parsed.flag_args());
            git.push(stash_ref(&parsed.operands).map_err(invalid)?);
            git
        }
        "clear" if rest.is_empty() => argv(&["stash", "clear"], &[]),
        other => {
            return Err(invalid(format!(
                "git stash {other} is not allowed. Allowed: list, show, push, save, pop, apply, drop, clear"
            )));
        }
    };
    let mut text = run_git_text(root, &git, "stash").await?;
    truncate_diff(&mut text);
    Ok(success(
        json!({ "success": true, "action": action, "output": text.trim() }),
        withheld,
    ))
}

/// After a successful `edit` or `write_file`, stage and commit the touched file (best-effort).
///
/// Returns an [`AuditEvent::AgentStep`] when a commit was created or when a failure should be recorded.
pub async fn try_auto_commit_after_file_tool(
    sandbox: &Sandbox,
    session_id: &str,
    tool_name: &str,
    args: &JsonValue,
) -> Option<AuditEvent> {
    if !matches!(tool_name, "edit" | "write_file" | "apply_patch") {
        return None;
    }
    let path_storage: String = if tool_name == "apply_patch" {
        args.get("file_path")?.as_str()?.to_string()
    } else {
        args.get("path")?.as_str()?.to_string()
    };
    let resolved = sandbox.resolve(&path_storage).ok()?;
    let path_cow = resolved.to_string_lossy();
    let path = path_cow.as_ref();
    let root = sandbox.primary_root();
    let old_str = args.get("old_str").and_then(|v| v.as_str());
    let snippet = old_str.map(collapse_for_message).unwrap_or_default();
    let file_part = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path_storage.as_str());
    let msg_tail = if snippet.is_empty() {
        file_part.to_string()
    } else {
        format!("{file_part} — {snippet}")
    };
    let message = format!("akmon: {tool_name} {msg_tail}");

    let add_out = match run_git(root, &["add", "--", path]).await {
        Ok(o) => o,
        Err(e) => {
            return Some(AuditEvent::AgentStep {
                session_id: session_id.to_string(),
                timestamp: UtcTimestamp::now(),
                description: format!("akmon auto-commit: git add failed: {e}"),
            });
        }
    };
    if !add_out.status.success() {
        let e = String::from_utf8_lossy(&add_out.stderr);
        return Some(AuditEvent::AgentStep {
            session_id: session_id.to_string(),
            timestamp: UtcTimestamp::now(),
            description: format!("akmon auto-commit: git add failed: {}", e.trim()),
        });
    }

    let commit_out = match run_git(root, &["commit", "-m", &message]).await {
        Ok(o) => o,
        Err(e) => {
            return Some(AuditEvent::AgentStep {
                session_id: session_id.to_string(),
                timestamp: UtcTimestamp::now(),
                description: format!("akmon auto-commit: git commit failed: {e}"),
            });
        }
    };
    if !commit_out.status.success() {
        let e = String::from_utf8_lossy(&commit_out.stderr);
        return Some(AuditEvent::AgentStep {
            session_id: session_id.to_string(),
            timestamp: UtcTimestamp::now(),
            description: format!("akmon auto-commit: {}", e.trim()),
        });
    }

    let hash_out = run_git(root, &["rev-parse", "--short", "HEAD"])
        .await
        .ok()?;
    let hash = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();
    Some(AuditEvent::AgentStep {
        session_id: session_id.to_string(),
        timestamp: UtcTimestamp::now(),
        description: format!("akmon auto-commit: committed {hash}"),
    })
}

fn collapse_for_message(s: &str) -> String {
    let t: String = s.chars().filter(|c| !c.is_control()).collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    t.chars().take(60).collect()
}

async fn parse_diff_stat(root: &Path, diff_args: &[String]) -> (u32, u32, u32) {
    let Ok(out) = run_git_args(root, &argv(&["diff", "--stat"], diff_args)).await else {
        return (0, 0, 0);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let files_re = Regex::new(r"(\d+)\s+files?\s+changed").ok();
    let ins_re = Regex::new(r"(\d+)\s+insertions?\(\+\)").ok();
    let del_re = Regex::new(r"(\d+)\s+deletions?\(-\)").ok();
    let fc = files_re
        .as_ref()
        .and_then(|r| r.captures(&text))
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    let ins = ins_re
        .as_ref()
        .and_then(|r| r.captures(&text))
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    let del = del_re
        .as_ref()
        .and_then(|r| r.captures(&text))
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    (fc, ins, del)
}

#[async_trait]
impl Tool for GitTool {
    fn name(&self) -> &str {
        "git"
    }

    fn description(&self) -> &str {
        "Run git operations in the project repository. Supports status, diff, log, add, commit, branch, and stash. Use git status before editing to understand the current state. Use git diff after editing to verify changes before committing."
    }

    fn required_permissions(&self) -> &[akmon_core::Permission] {
        git_placeholder_permissions()
    }

    fn parameters_schema(&self) -> JsonValue {
        serde_json::json!({
            "type": "object",
            "properties": {
                "subcommand": {
                    "type": "string",
                    "description": "Git subcommand",
                    "enum": ["status", "diff", "log", "add", "commit", "branch", "stash", "show", "restore"]
                },
                "args": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Additional arguments for the subcommand."
                },
                "message": {
                    "type": "string",
                    "description": "Commit message (required for commit)."
                }
            },
            "required": ["subcommand"]
        })
    }

    async fn execute(&self, args: JsonValue, ctx: &ToolContext) -> ToolOutput {
        let output = execute_git(&args, ctx).await;
        if !git_call_is_read_only(&args) {
            return output;
        }
        match output {
            ToolOutput::Success { content } if compares_working_tree(&args) => {
                let timeout = Duration::from_secs(GIT_TIMEOUT_SECS);
                let notes = notes(&ctx.primary_root(), timeout).await;
                ToolOutput::Success {
                    content: with_notes(content, &notes),
                }
            }
            ToolOutput::Error { code, message } => git_error(
                code,
                match hint(&message) {
                    Some(hint) => format!("{message}\n{hint}"),
                    None => message,
                },
            ),
            other => other,
        }
    }
}

fn compares_working_tree(args: &JsonValue) -> bool {
    let of_index = |v: &JsonValue| v == "--cached" || v == "--staged";
    match args.get("subcommand").and_then(JsonValue::as_str) {
        Some("status") => true,
        Some("diff") => !args
            .get("args")
            .and_then(JsonValue::as_array)
            .is_some_and(|args| args.iter().any(of_index)),
        _ => false,
    }
}

/// Adds `notes` to the JSON object `content`.
fn with_notes(content: String, notes: &[&str]) -> String {
    if notes.is_empty() {
        return content;
    }
    match serde_json::from_str::<JsonValue>(&content) {
        Ok(JsonValue::Object(mut map)) => {
            map.insert("notes".into(), json!(notes));
            serde_json::to_string_pretty(&map).unwrap_or(content)
        }
        _ => content,
    }
}

async fn execute_git(args: &JsonValue, ctx: &ToolContext) -> ToolOutput {
    {
        let root = ctx.primary_root();
        let sub = match args.get("subcommand").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => s,
            _ => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: "missing \"subcommand\" field".into(),
                };
            }
        };

        if let Err(msg) = validate_subcommand(sub) {
            return ToolOutput::Error {
                code: ToolErrorCode::InvalidArgs,
                message: msg,
            };
        }

        let argv = match string_args(args.get("args")) {
            Ok(argv) => argv,
            Err(m) => return git_error(ToolErrorCode::InvalidArgs, m),
        };

        match sub {
            "status" => match run_git(&root, &["status", "--porcelain=v1"]).await {
                Ok(out) => {
                    let porcelain = String::from_utf8_lossy(&out.stdout);
                    let branch_out = run_git(&root, &["branch", "--show-current"]).await.ok();
                    let branch = branch_out
                        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "(detached)".into());
                    let mut staged = Vec::new();
                    let mut unstaged = Vec::new();
                    let mut untracked = Vec::new();
                    for line in porcelain.lines() {
                        if line.is_empty() {
                            continue;
                        }
                        if let Some(rest) = line.strip_prefix("?? ") {
                            untracked.push(json!({"path": rest}));
                            continue;
                        }
                        if line.len() < 4 {
                            continue;
                        }
                        let xs = line.chars().take(2).collect::<String>();
                        let path = line[3..].trim();
                        let idx = xs.chars().next().unwrap_or(' ');
                        let wt = xs.chars().nth(1).unwrap_or(' ');
                        if idx != ' ' && idx != '?' {
                            staged.push(json!({"status": idx.to_string(), "path": path}));
                        }
                        if wt != ' ' && wt != '?' {
                            unstaged.push(json!({"status": wt.to_string(), "path": path}));
                        }
                    }
                    let clean = staged.is_empty() && unstaged.is_empty() && untracked.is_empty();
                    ToolOutput::Success {
                        content: serde_json::to_string_pretty(&json!({
                            "branch": branch,
                            "clean": clean,
                            "staged": staged,
                            "unstaged": unstaged,
                            "untracked": untracked,
                        }))
                        .unwrap_or_else(|_| "{}".into()),
                    }
                }
                Err(e) => ToolOutput::Error {
                    code: ToolErrorCode::SubprocessFailed,
                    message: format!("git status: {e}"),
                },
            },
            "diff" => git_diff(ctx, &root, &argv).await.unwrap_or_else(|e| e),
            "log" => git_log(ctx, &root, &argv).await.unwrap_or_else(|e| e),
            "show" => git_show(ctx, &root, &argv).await.unwrap_or_else(|e| e),
            "add" => git_add(ctx, &root, &argv).await.unwrap_or_else(|e| e),
            "restore" => git_restore(ctx, &root, &argv).await.unwrap_or_else(|e| e),
            "branch" => git_branch(&root, &argv).await.unwrap_or_else(|e| e),
            "stash" => git_stash(ctx, &root, &argv).await.unwrap_or_else(|e| e),
            "commit" => {
                let msg = match args.get("message").and_then(|v| v.as_str()) {
                    Some(m) if !m.trim().is_empty() => m.to_string(),
                    _ => {
                        return ToolOutput::Error {
                            code: ToolErrorCode::InvalidArgs,
                            message: "commit requires a message field".into(),
                        };
                    }
                };
                let st = match run_git(&root, &["status", "--porcelain"]).await {
                    Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
                    Err(e) => {
                        return ToolOutput::Error {
                            code: ToolErrorCode::SubprocessFailed,
                            message: format!("git status: {e}"),
                        };
                    }
                };
                let staged_lines = st
                    .lines()
                    .filter(|l| !l.starts_with("??") && !l.is_empty())
                    .count();
                if staged_lines == 0 {
                    return ToolOutput::Error {
                        code: ToolErrorCode::InvalidArgs,
                        message: format!(
                            "nothing staged. Use git add to stage files first. Current status: {}",
                            if st.trim().is_empty() {
                                "clean"
                            } else {
                                "has unstaged/untracked"
                            }
                        ),
                    };
                }
                let out = match run_git(&root, &["commit", "-m", &msg]).await {
                    Ok(o) => o,
                    Err(e) => {
                        return ToolOutput::Error {
                            code: ToolErrorCode::SubprocessFailed,
                            message: e,
                        };
                    }
                };
                if let Err(e) = output_json_or_err(out, "commit") {
                    return ToolOutput::Error {
                        code: ToolErrorCode::SubprocessFailed,
                        message: e,
                    };
                }
                let hash_out = run_git(&root, &["rev-parse", "--short", "HEAD"]).await.ok();
                let hash = hash_out
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                let br = run_git(&root, &["branch", "--show-current"]).await.ok();
                let branch = br
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                let stat = parse_diff_stat(&root, &["HEAD~1".into(), "HEAD".into()]).await;
                let (fc, ins, del) = stat;
                ToolOutput::Success {
                    content: serde_json::to_string_pretty(&json!({
                        "hash": hash,
                        "branch": branch,
                        "message": msg,
                        "files_changed": fc,
                        "insertions": ins,
                        "deletions": del,
                    }))
                    .unwrap_or_else(|_| "{}".into()),
                }
            }
            _ => ToolOutput::Error {
                code: ToolErrorCode::InvalidArgs,
                message: format!("unsupported subcommand: {sub}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akmon_core::PolicyEngine;
    use serde_json::json;

    async fn repo_with_commit() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path();
        let _ = run_git(root, &["init"]).await.expect("init");
        let _ = run_git(root, &["config", "user.email", "t@t"])
            .await
            .expect("cfg");
        let _ = run_git(root, &["config", "user.name", "t"])
            .await
            .expect("cfg");
        std::fs::write(root.join("f.txt"), "a\n").expect("w");
        let _ = run_git(root, &["add", "f.txt"]).await.expect("add");
        let _ = run_git(root, &["commit", "-m", "init"])
            .await
            .expect("commit");
        dir
    }

    fn ctx(root: &Path) -> ToolContext {
        ToolContext::new(
            akmon_core::Sandbox::new(root),
            std::sync::Arc::new(PolicyEngine::new(akmon_core::PolicyEngineMode::DenyAll)),
        )
    }

    #[test]
    fn only_allowlisted_reading_calls_count_as_reads() {
        let read = |sub: &str, args: &[&str]| {
            git_call_is_read_only(&json!({"subcommand": sub, "args": args}))
        };
        for (sub, args) in [
            ("status", &[][..]),
            ("diff", &["--stat", "--", "src"]),
            ("log", &["-5", "--oneline"]),
            ("show", &[]),
            ("branch", &[]),
            ("stash", &["list"]),
            ("stash", &["list", "-n", "2"]),
        ] {
            assert!(read(sub, args), "{sub} {args:?}");
        }
        for (sub, args) in [
            ("diff", &["--output=x"][..]),
            ("log", &["--output", "x"]),
            ("show", &["--ext-diff"]),
            ("stash", &["list", "--output=x"]),
            ("stash", &["list", "extra"]),
            ("stash", &[]),
            ("stash", &["pop"]),
            ("branch", &["new"]),
            ("commit", &[]),
            ("push", &[]),
            ("", &[]),
        ] {
            assert!(!read(sub, args), "{sub} {args:?}");
        }
        assert!(!git_call_is_read_only(
            &json!({"subcommand": "log", "args": [1]})
        ));
        assert!(!git_call_is_read_only(&json!({})));
    }

    #[tokio::test]
    async fn git_status_structured_json() {
        let dir = repo_with_commit().await;
        let t = GitTool::new();
        let out = t
            .execute(json!({"subcommand": "status"}), &ctx(dir.path()))
            .await;
        let ToolOutput::Success { content } = out else {
            panic!("expected success");
        };
        assert!(content.contains("\"branch\""));
        assert!(content.contains("\"clean\""));
    }

    #[tokio::test]
    async fn git_diff_returns_text() {
        let dir = repo_with_commit().await;
        std::fs::write(dir.path().join("f.txt"), "b\n").expect("w");
        let t = GitTool::new();
        let out = t
            .execute(json!({"subcommand": "diff"}), &ctx(dir.path()))
            .await;
        let ToolOutput::Success { content } = out else {
            panic!("expected success");
        };
        assert!(content.contains("\"diff\""));
    }

    /// Truncating a large non-ASCII diff at MAX_DIFF_CHARS must not panic. Shifting the
    /// content by 0..4 ASCII bytes guarantees the cut lands inside a 4-byte emoji at least
    /// three times.
    #[tokio::test]
    async fn git_diff_truncation_is_char_boundary_safe() {
        let dir = repo_with_commit().await;
        let t = GitTool::new();
        for pad in 0..4 {
            let body = format!("{}{}\n", "x".repeat(pad), "😀".repeat(4000));
            std::fs::write(dir.path().join("f.txt"), body).expect("w");
            let out = t
                .execute(json!({"subcommand": "diff"}), &ctx(dir.path()))
                .await;
            let ToolOutput::Success { content } = out else {
                panic!("expected success, got {out:?}");
            };
            assert!(content.contains("diff truncated"), "pad={pad}");
        }
    }

    #[tokio::test]
    async fn git_log_defaults_to_ten_lines() {
        let dir = repo_with_commit().await;
        let t = GitTool::new();
        let out = t
            .execute(json!({"subcommand": "log"}), &ctx(dir.path()))
            .await;
        let ToolOutput::Success { content } = out else {
            panic!("expected success");
        };
        assert!(content.contains("--oneline"));
    }

    #[tokio::test]
    async fn git_add_rejects_patch_mode() {
        let dir = repo_with_commit().await;
        let t = GitTool::new();
        let out = t
            .execute(
                json!({"subcommand": "add", "args": ["-p"]}),
                &ctx(dir.path()),
            )
            .await;
        let ToolOutput::Error { message, .. } = out else {
            panic!("expected err");
        };
        assert!(message.contains("Interactive git add"));
    }

    #[test]
    fn the_command_line_shows_every_argument() {
        for (args, line) in [
            (
                json!({"subcommand": "restore", "args": ["."]}),
                "git restore .",
            ),
            (
                json!({"subcommand": "commit", "message": "it's done\nnow"}),
                r"git commit -m 'it'\''s done
now'",
            ),
            (
                json!({"subcommand": "add", "args": ["a b", "", "-f"]}),
                "git add 'a b' '' -f",
            ),
            (json!({"subcommand": "add", "args": "x"}), "git add x"),
            (json!({}), "git"),
        ] {
            assert_eq!(git_command_line(&args), line);
        }
    }

    #[tokio::test]
    async fn git_commit_requires_message() {
        let dir = repo_with_commit().await;
        let t = GitTool::new();
        let out = t
            .execute(json!({"subcommand": "commit"}), &ctx(dir.path()))
            .await;
        let ToolOutput::Error { message, .. } = out else {
            panic!("expected err");
        };
        assert!(message.contains("message"));
    }

    #[tokio::test]
    async fn git_commit_nothing_staged_errors() {
        let dir = repo_with_commit().await;
        let t = GitTool::new();
        let out = t
            .execute(
                json!({"subcommand": "commit", "message": "x"}),
                &ctx(dir.path()),
            )
            .await;
        let ToolOutput::Error { message, .. } = out else {
            panic!("expected err");
        };
        assert!(message.contains("nothing staged"));
    }

    #[tokio::test]
    async fn git_push_disallowed() {
        let dir = repo_with_commit().await;
        let t = GitTool::new();
        let out = t
            .execute(json!({"subcommand": "push"}), &ctx(dir.path()))
            .await;
        let ToolOutput::Error { message, .. } = out else {
            panic!("expected err");
        };
        assert!(message.contains("not allowed"));
    }

    fn configured_ctx(root: &Path, policy: akmon_core::PolicyConfig) -> ToolContext {
        ToolContext::new(
            akmon_core::Sandbox::new(root),
            std::sync::Arc::new(PolicyEngine::new(akmon_core::PolicyEngineMode::Configured(
                policy,
            ))),
        )
    }

    /// Everything allowed except `.env` files.
    fn env_denied() -> akmon_core::PolicyConfig {
        let mut policy = akmon_core::PolicyConfig::default();
        for rules in [&mut policy.filesystem.read, &mut policy.filesystem.write] {
            rules.allow = vec!["**".into()];
            rules.deny = vec!["**/.env*".into()];
        }
        policy
    }

    async fn git(root: &Path, args: &[&str]) {
        let out = run_git(root, args).await.expect("git");
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    async fn call(ctx: &ToolContext, sub: &str, args: &[&str]) -> Result<JsonValue, String> {
        let out = GitTool::new()
            .execute(json!({"subcommand": sub, "args": args}), ctx)
            .await;
        match out {
            ToolOutput::Success { content } => {
                Ok(serde_json::from_str(&content).expect("json output"))
            }
            ToolOutput::Error { message, .. } => Err(message),
            other => panic!("unexpected output {other:?}"),
        }
    }

    /// `f.txt` and `sub/.env` are tracked, changed in the last commit and again in the work tree.
    async fn repo_with_tracked_env() -> tempfile::TempDir {
        let dir = repo_with_commit().await;
        let root = dir.path();
        std::fs::create_dir(root.join("sub")).expect("mkdir");
        std::fs::write(root.join("sub/.env"), "KEY=committed-secret\n").expect("w");
        std::fs::write(root.join("f.txt"), "visible-commit\n").expect("w");
        git(root, &["add", "."]).await;
        git(root, &["commit", "-m", "second"]).await;
        std::fs::write(root.join("sub/.env"), "KEY=worktree-secret\n").expect("w");
        std::fs::write(root.join("f.txt"), "visible-worktree\n").expect("w");
        dir
    }

    #[tokio::test]
    async fn read_subcommands_cannot_write_files() {
        let dir = repo_with_commit().await;
        let root = dir.path();
        std::fs::write(root.join("f.txt"), "stash me\n").expect("w");
        git(root, &["stash"]).await;
        std::fs::write(root.join("f.txt"), "changed\n").expect("w");
        std::fs::write(root.join("existing"), "keep\n").expect("w");
        let outside = tempfile::tempdir().expect("tmp");
        let target = outside.path().join("pwned");
        let hook = root.join(".git/hooks/pre-commit");
        let ctx = ctx(root);
        for file in [&target, &hook] {
            let attached = format!("--output={}", file.display());
            let separate = file.display().to_string();
            for (sub, prefix) in [
                ("log", &["-1", "--format=tformat:PAYLOAD"][..]),
                ("diff", &[]),
                ("show", &["--format=PAYLOAD"]),
                ("stash", &["list"]),
                ("stash", &["show"]),
            ] {
                for tail in [&[attached.as_str()][..], &["--output", separate.as_str()]] {
                    let args: Vec<&str> = prefix.iter().chain(tail).copied().collect();
                    let err = call(&ctx, sub, &args).await.expect_err("must be rejected");
                    assert!(err.contains("not allowed"), "{sub} {args:?}: {err}");
                    assert!(!file.exists(), "{sub} {args:?}");
                }
            }
        }
        for sub in ["log", "diff", "show"] {
            assert!(call(&ctx, sub, &["--output", "existing"]).await.is_err());
        }
        assert_eq!(
            std::fs::read_to_string(root.join("existing")).expect("r"),
            "keep\n"
        );
    }

    #[tokio::test]
    async fn non_string_arguments_are_rejected() {
        let dir = repo_with_commit().await;
        for args in [json!("--output=x"), json!([1, "-1"]), json!({"a": 1})] {
            let out = GitTool::new()
                .execute(json!({"subcommand": "log", "args": args}), &ctx(dir.path()))
                .await;
            assert!(matches!(
                out,
                ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    ..
                }
            ));
        }
    }

    #[tokio::test]
    async fn configured_diff_drivers_are_not_run() {
        let dir = repo_with_commit().await;
        let root = dir.path();
        git(root, &["config", "diff.external", "touch external-ran"]).await;
        git(
            root,
            &["config", "diff.conv.textconv", "touch textconv-ran; cat"],
        )
        .await;
        std::fs::write(root.join(".gitattributes"), "*.txt diff=conv\n").expect("w");
        std::fs::write(root.join("f.txt"), "b\n").expect("w");
        let ctx = ctx(root);
        let diff = call(&ctx, "diff", &[]).await.expect("diff");
        assert!(diff["diff"].as_str().expect("diff").contains("+b"));
        call(&ctx, "log", &["-p"]).await.expect("log");
        call(&ctx, "show", &["-p"]).await.expect("show");
        assert!(!root.join("external-ran").exists());
        assert!(!root.join("textconv-ran").exists());
    }

    #[tokio::test]
    async fn ordinary_commands_still_work() {
        let dir = repo_with_commit().await;
        let root = dir.path();
        std::fs::create_dir(root.join("sub")).expect("mkdir");
        std::fs::write(root.join("sub/g.txt"), "g\n").expect("w");
        let ctx = ctx(root);
        let added = call(&ctx, "add", &["."]).await.expect("add");
        assert_eq!(added["staged"], json!(["."]));
        let diff = call(&ctx, "diff", &["--cached", "-U0", "--", "sub"])
            .await
            .expect("diff");
        assert!(diff["diff"].as_str().expect("diff").contains("+g"));
        assert_eq!(diff["files_changed"], 1);
        let log = call(&ctx, "log", &["-n", "1", "--oneline", "--graph", "f.txt"])
            .await
            .expect("log");
        assert!(log["log"].as_str().expect("log").contains("init"));
        let show = call(&ctx, "show", &["-p"]).await.expect("show");
        assert!(show["diff"].as_str().expect("diff").contains("+a"));

        std::fs::write(root.join("f.txt"), "edited\n").expect("w");
        call(&ctx, "restore", &["--worktree", "f.txt"])
            .await
            .expect("restore");
        assert_eq!(
            std::fs::read_to_string(root.join("f.txt")).expect("r"),
            "a\n"
        );

        call(&ctx, "branch", &["topic"]).await.expect("branch");
        let branches = call(&ctx, "branch", &[]).await.expect("branches");
        assert!(branches["branches"].to_string().contains("topic"));
        let deleted = call(&ctx, "branch", &["-D", "topic"])
            .await
            .expect("delete");
        assert_eq!(deleted["action"], "deleted");

        std::fs::write(root.join("new.txt"), "n\n").expect("w");
        call(&ctx, "stash", &["-u", "-m", "wip"])
            .await
            .expect("stash");
        assert!(!root.join("new.txt").exists());
        let list = call(&ctx, "stash", &["list"]).await.expect("list");
        assert!(list["output"].as_str().expect("list").contains("wip"));
        let shown = call(&ctx, "stash", &["show", "-p"]).await.expect("show");
        assert!(shown["output"].as_str().expect("show").contains("+g"));
        call(&ctx, "stash", &["pop"]).await.expect("pop");
        assert!(root.join("new.txt").exists());
    }

    #[tokio::test]
    async fn contents_of_read_denied_files_are_withheld() {
        let dir = repo_with_tracked_env().await;
        let root = dir.path();
        let ctx = configured_ctx(root, env_denied());
        for (sub, args, visible) in [
            ("diff", &[][..], "visible-worktree"),
            ("diff", &["--", "f.txt", "sub/.env"], "visible-worktree"),
            ("log", &["-p"], "visible-commit"),
            ("log", &["-p", "-n1", "--reverse"], "visible-commit"),
            ("show", &["-p"], "visible-commit"),
        ] {
            let text = call(&ctx, sub, args).await.expect("ok").to_string();
            assert!(!text.contains("-secret"), "{sub} {args:?}: {text}");
            assert!(text.contains(visible), "{sub} {args:?}: {text}");
            assert!(text.contains("files_withheld_by_policy\":1"), "{text}");
        }
        // Naming only the denied file must not widen the result to other files either.
        let only = call(&ctx, "diff", &["sub/.env"]).await.expect("ok");
        assert_eq!(only["diff"], "");

        git(root, &["add", "."]).await;
        let staged = call(&ctx, "diff", &["--staged"]).await.expect("ok");
        assert!(!staged.to_string().contains("-secret"));
        git(root, &["stash"]).await;
        let stash = call(&ctx, "stash", &["show", "-p"]).await.expect("ok");
        assert!(!stash.to_string().contains("-secret"));
        assert!(stash.to_string().contains("visible-worktree"));
    }

    #[tokio::test]
    async fn log_limit_does_not_reach_unchecked_commits() {
        let dir = repo_with_commit().await;
        let root = dir.path();
        std::fs::write(root.join(".env.old"), "old-secret\n").expect("w");
        git(root, &["add", "-f", "."]).await;
        git(root, &["commit", "-m", "old"]).await;
        std::fs::write(root.join(".env"), "new-secret\n").expect("w");
        git(root, &["add", "-f", "."]).await;
        git(root, &["commit", "-m", "new"]).await;
        let ctx = configured_ctx(root, env_denied());
        let text = call(&ctx, "log", &["-p", "-1"])
            .await
            .expect("ok")
            .to_string();
        assert!(!text.contains("-secret"), "{text}");
    }

    #[tokio::test]
    async fn pickaxe_does_not_disclose_denied_contents() {
        let dir = repo_with_tracked_env().await;
        let ctx = configured_ctx(dir.path(), env_denied());
        let hit = call(&ctx, "log", &["--format=%s", "-S", "visible-commit"])
            .await
            .expect("ok");
        assert_eq!(hit["log"], "second");
        let miss = call(&ctx, "log", &["--format=%s", "-S", "committed-secret"])
            .await
            .expect("ok");
        let absent = call(&ctx, "log", &["--format=%s", "-S", "no-such-text"])
            .await
            .expect("ok");
        assert_eq!(miss["log"], "");
        assert_eq!(
            miss.as_object().map(|o| o.len()),
            absent.as_object().map(|o| o.len())
        );
    }

    #[tokio::test]
    async fn commands_that_overwrite_write_denied_files_are_refused() {
        let dir = repo_with_tracked_env().await;
        let root = dir.path();
        let ctx = configured_ctx(root, env_denied());
        for (sub, args) in [
            ("restore", &["sub"][..]),
            ("restore", &["--source=HEAD~1", "."]),
            ("stash", &[]),
            ("stash", &["push", "-u"]),
        ] {
            let err = call(&ctx, sub, args).await.expect_err("refused");
            assert!(err.contains("sub/.env"), "{sub} {args:?}: {err}");
        }
        let env = || std::fs::read_to_string(root.join("sub/.env")).expect("r");
        assert_eq!(env(), "KEY=worktree-secret\n");
        call(&ctx, "restore", &["f.txt"])
            .await
            .expect("allowed file");

        git(root, &["stash"]).await;
        assert!(call(&ctx, "stash", &["pop"]).await.is_err());
        assert_eq!(env(), "KEY=committed-secret\n");
    }

    #[tokio::test]
    async fn git_add_validates_sandbox_path() {
        let dir = repo_with_commit().await;
        let t = GitTool::new();
        let out = t
            .execute(
                json!({"subcommand": "add", "args": ["../escape.rs"]}),
                &ctx(dir.path()),
            )
            .await;
        assert!(matches!(out, ToolOutput::Error { .. }));
    }

    #[tokio::test]
    async fn auto_commit_creates_commit_after_write() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path();
        let _ = run_git(root, &["init"]).await.expect("init");
        let _ = run_git(root, &["config", "user.email", "t@t"])
            .await
            .expect("cfg");
        let _ = run_git(root, &["config", "user.name", "t"])
            .await
            .expect("cfg");
        std::fs::write(root.join("a.rs"), "//x\n").expect("w");
        let sandbox = akmon_core::Sandbox::with_git_root(root.to_path_buf(), true);
        let ev = try_auto_commit_after_file_tool(
            &sandbox,
            "sid",
            "write_file",
            &json!({"path": "a.rs"}),
        )
        .await;
        assert!(ev.is_some());
        let log = run_git(root, &["log", "--oneline", "-1"])
            .await
            .expect("log");
        let s = String::from_utf8_lossy(&log.stdout);
        assert!(s.contains("akmon:"));
    }

    /// A child that outlives the timeout is actually killed, not merely abandoned: a stuck git
    /// process must not leak a process or a runtime worker. Uses a fake "git" binary (a shell
    /// script that records its own pid, then sleeps far longer than the test's timeout) so this
    /// is deterministic and fast instead of waiting out a real multi-second hang.
    #[cfg(unix)]
    #[tokio::test]
    async fn timed_out_child_is_killed_not_leaked() {
        let dir = tempfile::tempdir().expect("tmp");
        let script = dir.path().join("slow-git");
        let pid_file = dir.path().join("pid");
        std::fs::write(
            &script,
            format!("echo $$ > {}\nsleep 30\n", pid_file.display()),
        )
        .expect("write script");

        // Run the script through /bin/sh rather than exec'ing the freshly written file. On Linux,
        // exec'ing a file that was just written can fail with ETXTBSY ("Text file busy") when a
        // test running in parallel forks while still holding an inherited write descriptor to it.
        // 2s is generous relative to `sh` fork/exec latency even under a fully parallel test
        // run, while staying far shorter than the script's 30s sleep, so the timeout branch
        // fires deterministically rather than racing process-startup scheduling delays.
        let script_path = script.to_string_lossy().to_string();
        let result = run_command_with_timeout(
            "/bin/sh",
            dir.path(),
            &[script_path.as_str()],
            &[],
            Duration::from_secs(2),
        )
        .await;
        assert!(
            matches!(&result, Err(e) if e.contains("timed out")),
            "expected a timeout error, got {result:?}"
        );

        let pid = poll_until_ok(Duration::from_secs(5), || {
            std::fs::read_to_string(&pid_file)
        })
        .await
        .expect("script must have written its pid before being killed");
        let pid = pid.trim().to_string();

        // Poll rather than a fixed sleep: robust to a slow reaper under load without wasting
        // time in the common fast case. Signal 0 only checks existence (no signal delivered).
        let gone = poll_until_ok(Duration::from_secs(5), || {
            let still_alive = std::process::Command::new("kill")
                .args(["-0", &pid])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if still_alive { Err(()) } else { Ok(()) }
        })
        .await;
        assert!(
            gone.is_some(),
            "child pid {pid} should have been killed on timeout"
        );
    }

    /// Polls `f` every 50ms until it returns `Ok`, or gives up after `budget` and returns `None`.
    #[cfg(unix)]
    async fn poll_until_ok<T, E>(
        budget: Duration,
        mut f: impl FnMut() -> Result<T, E>,
    ) -> Option<T> {
        let deadline = std::time::Instant::now() + budget;
        loop {
            if let Ok(v) = f() {
                return Some(v);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
