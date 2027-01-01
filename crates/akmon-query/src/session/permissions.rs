//! What a tool call needs permission for, and the tool-name policy that precedes it.

use std::path::{Path, PathBuf};

use akmon_core::{
    AuditEvent, Permission, PolicyDecision, PolicyEngine, PolicyEngineMode, PolicyVerdict,
};
use akmon_journal::{ObjectStore, SessionGraph};
use akmon_tools::Tool;
use chrono::Utc;
use serde_json::Value;

use super::AgentSession;

fn git_concrete_permissions(args: &Value) -> Vec<Permission> {
    let sub = args
        .get("subcommand")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let argv: Vec<String> = args
        .get("args")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let repo = PathBuf::from(".");
    match sub {
        "status" | "diff" | "log" | "show" => vec![Permission::ReadFile { path: repo }],
        "stash" => {
            if argv.first().map(|s| s.as_str()) == Some("list") {
                vec![Permission::ReadFile { path: repo }]
            } else {
                vec![Permission::WriteFile { path: repo }]
            }
        }
        "branch" => {
            if argv.is_empty() {
                vec![Permission::ReadFile { path: repo }]
            } else {
                vec![Permission::WriteFile { path: repo }]
            }
        }
        "add" | "commit" | "restore" => vec![Permission::WriteFile { path: repo }],
        _ => vec![Permission::ReadFile { path: repo }],
    }
}

/// Builds concrete [`Permission`] values for policy checks (paths from args when known).
///
/// Filesystem paths are mapped through [`akmon_core::policy_subject_path`] against the primary
/// sandbox root: absolute paths inside the workspace are relativized, and paths outside it (for
/// example into an `--add-dir` root, or a `..` that escapes the workspace) become normalized
/// absolute paths that policy globs can match explicitly.
///
/// Every filesystem permission is checked on BOTH the lexical subject the model supplied and the
/// canonical path it actually resolves to (symlinks followed, relativized against the canonical
/// root). When the two differ, both permissions are emitted, so the call is denied if either is
/// denied and allowed only if both are allowed. This closes intermediate-directory symlink
/// bypasses (`src -> .git` making `src/hooks/pre-commit` land in `.git/hooks/`) and in-repo links
/// to denied files (`docs/setup.txt -> ../.env`). The canonical subject is skipped only when both
/// subjects lie outside the workspace (absolute paths, e.g. into an `--add-dir` root), where
/// system-level symlinks such as `/tmp -> /private/tmp` would otherwise break absolute rules.
pub(super) fn concrete_permissions(
    tool: &dyn Tool,
    name: &str,
    args: &Value,
    sandbox_root: &Path,
) -> Vec<Permission> {
    let canonical_root = std::fs::canonicalize(sandbox_root).ok();
    let mut out = Vec::new();
    for permission in raw_concrete_permissions(tool, name, args, sandbox_root) {
        let (raw, rebuild): (PathBuf, fn(PathBuf) -> Permission) = match permission {
            Permission::ReadFile { path } => (path, |path| Permission::ReadFile { path }),
            Permission::ListDirectory { path } => (path, |path| Permission::ListDirectory { path }),
            Permission::WriteFile { path } => (path, |path| Permission::WriteFile { path }),
            other => {
                out.push(other);
                continue;
            }
        };
        let lexical = akmon_core::policy_subject_path(&raw, sandbox_root);
        let canonical = canonical_root
            .as_deref()
            .and_then(|root| canonical_policy_subject(&raw, root));
        out.push(rebuild(lexical.clone()));
        // Both subjects outside the workspace (absolute): the lexical subject plus sandbox
        // containment govern, so rules written against e.g. `/tmp/shared/**` keep working when
        // the OS spells the canonical path `/private/tmp/shared/...`.
        let in_workspace =
            !lexical.is_absolute() || canonical.as_deref().is_some_and(|c| !c.is_absolute());
        if let Some(canonical) = canonical
            && in_workspace
            && !akmon_core::policy_subjects_equivalent(&canonical, &lexical)
        {
            out.push(rebuild(canonical));
        }
    }
    out
}

/// The policy subject for the path `raw` actually resolves to: the longest existing prefix of
/// `<canonical_root>/<raw>` is canonicalized (following every symlink in it, and taking the
/// on-disk spelling), the not-yet-existing remainder is appended, and the result is relativized
/// with [`akmon_core::policy_subject_path`] against the canonical root.
///
/// Returns `None` when there is nothing to resolve (no existing prefix, or a `..` in the
/// non-existing remainder, which the OS would refuse anyway); the lexical check still applies.
fn canonical_policy_subject(raw: &Path, canonical_root: &Path) -> Option<PathBuf> {
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        canonical_root.join(raw)
    };
    let mut existing = joined.as_path();
    let mut remainder: Vec<&std::ffi::OsStr> = Vec::new();
    let resolved = loop {
        match std::fs::canonicalize(existing) {
            Ok(resolved) => break resolved,
            Err(_) => {
                remainder.push(existing.file_name()?);
                existing = existing.parent()?;
            }
        }
    };
    let mut full = resolved;
    for component in remainder.into_iter().rev() {
        full.push(component);
    }
    Some(akmon_core::policy_subject_path(&full, canonical_root))
}

/// Tools that touch nothing outside the conversation, so an empty permission list is accurate.
/// Any other tool without declared permissions is denied where policy is fail-closed.
const SIDE_EFFECT_FREE_TOOLS: &[&str] = &["ask_followup"];

/// Tool-name policy for one non-MCP call, evaluated before its permissions.
///
/// Only the fail-closed modes ([`PolicyEngineMode::DenyAll`] and [`PolicyEngineMode::Configured`])
/// decide here: a `[tools]` rule that denies the name ends the call, and a tool that declares no
/// permission is denied unless it is in [`SIDE_EFFECT_FREE_TOOLS`], because the per-permission
/// checks would otherwise never run for it. Returns `None` when the permissions decide.
pub(super) fn evaluate_tool_name_gate(
    policy: &PolicyEngine,
    session_id: &str,
    name: &str,
    perms: &[Permission],
    sandbox_root: &Path,
) -> Option<PolicyDecision> {
    let denied_by_name = match policy.mode() {
        PolicyEngineMode::Configured(cfg)
            if !(cfg.tools.allow.is_empty() && cfg.tools.deny.is_empty()) =>
        {
            let (verdict, reason) = cfg.evaluate_tool_name(name);
            matches!(verdict, PolicyVerdict::Deny).then_some(reason)
        }
        PolicyEngineMode::Configured(_) | PolicyEngineMode::DenyAll => None,
        PolicyEngineMode::Interactive
        | PolicyEngineMode::AutoApproveReads { .. }
        | PolicyEngineMode::AutoApproveReadsAndFetch { .. } => return None,
    };
    let (allowed, reason) = match denied_by_name {
        Some(reason) => (
            false,
            format!("denied: tool `{name}` blocked before permission check ({reason})"),
        ),
        None if !perms.is_empty() => return None,
        None if SIDE_EFFECT_FREE_TOOLS.contains(&name) => {
            (true, format!("allowed: tool `{name}` has no side effects"))
        }
        None => (
            false,
            format!("denied: tool `{name}` declares no permission for policy to evaluate"),
        ),
    };
    // The audit record needs a permission; without a declared one it names the tool call itself.
    let permission = perms
        .first()
        .cloned()
        .unwrap_or_else(|| Permission::ExecuteCommand {
            command: format!("tool://{name}"),
            cwd: sandbox_root.to_path_buf(),
        });
    let audit = AuditEvent::PolicyEvaluation {
        session_id: session_id.to_string(),
        timestamp: Utc::now(),
        permission,
        verdict: if allowed {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny
        },
        reason: reason.clone(),
        mcp_server: None,
        mcp_tool: None,
        decision_reason: Some(reason.clone()),
    };
    Some(PolicyDecision {
        allowed,
        reason,
        audit,
    })
}

/// File a `memory_write` call writes, mirroring how [`akmon_tools::MemoryWriteTool`] names it.
fn memory_write_target(args: &Value, sandbox_root: &Path) -> PathBuf {
    let field = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or_default();
    let slug: String = field("title")
        .to_lowercase()
        .replace(' ', "_")
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_')
        .take(40)
        .collect();
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/"))
        .join(".akmon/memory")
        .join(akmon_tools::project_hash_for_root(sandbox_root))
        .join(format!("{}__{slug}.md", field("type")))
}

fn raw_concrete_permissions(
    tool: &dyn Tool,
    name: &str,
    args: &Value,
    sandbox_root: &Path,
) -> Vec<Permission> {
    match name {
        "read_file" => {
            if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                vec![Permission::ReadFile {
                    path: PathBuf::from(p),
                }]
            } else {
                tool.required_permissions().to_vec()
            }
        }
        "write_file" => {
            if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                vec![Permission::WriteFile {
                    path: PathBuf::from(p),
                }]
            } else {
                tool.required_permissions().to_vec()
            }
        }
        "edit" => {
            if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                vec![Permission::WriteFile {
                    path: PathBuf::from(p),
                }]
            } else {
                tool.required_permissions().to_vec()
            }
        }
        "patch" => {
            if let Some(p) = args.get("patch").and_then(|v| v.as_str()) {
                match akmon_tools::patch_write_relative_paths(p) {
                    Some(paths) => paths
                        .into_iter()
                        .map(|path| Permission::WriteFile { path })
                        .collect(),
                    None => tool.required_permissions().to_vec(),
                }
            } else {
                tool.required_permissions().to_vec()
            }
        }
        "apply_patch" => {
            if let Some(p) = args.get("file_path").and_then(|v| v.as_str()) {
                vec![Permission::WriteFile {
                    path: PathBuf::from(p),
                }]
            } else {
                tool.required_permissions().to_vec()
            }
        }
        "list_directory" => {
            if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                vec![Permission::ListDirectory {
                    path: PathBuf::from(p),
                }]
            } else {
                tool.required_permissions().to_vec()
            }
        }
        "shell" => {
            if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
                vec![Permission::ExecuteCommand {
                    command: cmd.trim().to_string(),
                    cwd: sandbox_root.to_path_buf(),
                }]
            } else {
                tool.required_permissions().to_vec()
            }
        }
        "search" => {
            let p = args
                .get("path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            vec![Permission::ReadFile {
                path: PathBuf::from(p),
            }]
        }
        "web_fetch" => {
            if let Some(u) = args.get("url").and_then(|v| v.as_str()) {
                vec![Permission::NetworkFetch { url: u.to_string() }]
            } else {
                tool.required_permissions().to_vec()
            }
        }
        "git" => git_concrete_permissions(args),
        "memory_write" => vec![Permission::WriteFile {
            path: memory_write_target(args, sandbox_root),
        }],
        _ => tool.required_permissions().to_vec(),
    }
}

impl<S, G> AgentSession<S, G>
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    /// Best-effort [`akmon_journal::EventKind::PermissionGate`] emission; failures are logged and ignored.
    pub(super) fn warn_emit_permission_gate(
        &self,
        policy_id: &str,
        decision: &str,
        tool_name: &str,
        tool_input: &Value,
        decision_path: &str,
    ) {
        let bytes = match crate::journal::permission_gate_context_cbor(
            tool_name,
            tool_input,
            decision_path,
        ) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(
                    target: "akmon::session",
                    error = %e,
                    "PermissionGate context serialization failed; skipping journal event"
                );
                return;
            }
        };
        if let Err(e) =
            crate::journal::emit_permission_gate(&self.journal, policy_id, decision, &bytes)
        {
            tracing::warn!(
                target: "akmon::session",
                error = %e,
                "PermissionGate journal emission failed; continuing session"
            );
        }
    }
}
