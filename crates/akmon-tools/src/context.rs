//! Per-invocation environment shared by all tools.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use akmon_core::{
    Permission, PolicyConfig, PolicyEngine, PolicyEngineMode, PolicyVerdict, Sandbox, SandboxError,
    policy_subject_path,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// First 12 hex chars of SHA-256 of the project root display string (stable per checkout path).
#[must_use]
pub fn project_hash_for_root(root: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(root.display().to_string().as_bytes());
    let full = format!("{:x}", hasher.finalize());
    full.chars().take(12).collect()
}

/// Execution context: sandbox path rules and the active policy engine (for future pre-flight checks).
///
/// Tools interact only through methods on this type; internals are not exposed.
#[derive(Clone)]
pub struct ToolContext {
    sandbox: Sandbox,
    policy: Arc<PolicyEngine>,
    session_id: Uuid,
    interactive: bool,
    project_hash: String,
}

impl ToolContext {
    /// Creates a context for tools running under `sandbox` and `policy`.
    pub fn new(sandbox: Sandbox, policy: Arc<PolicyEngine>) -> Self {
        let project_hash = project_hash_for_root(sandbox.primary_root());
        Self {
            sandbox,
            policy,
            session_id: Uuid::nil(),
            interactive: false,
            project_hash,
        }
    }

    /// Sets session id and whether the run can show interactive prompts (TUI vs headless).
    #[must_use]
    pub fn with_session(mut self, session_id: Uuid, interactive: bool) -> Self {
        self.session_id = session_id;
        self.interactive = interactive;
        self
    }

    /// When `false`, tools such as [`crate::AskFollowupTool`] must not block on user input.
    #[must_use]
    pub fn is_interactive(&self) -> bool {
        self.interactive
    }

    /// Active session id (for per-session files such as todos).
    #[must_use]
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// Short id for filenames (first 8 hex digits of the UUID simple form).
    #[must_use]
    pub fn session_id_short(&self) -> String {
        self.session_id
            .as_simple()
            .to_string()
            .chars()
            .take(8)
            .collect()
    }

    /// Stable hash for cross-session memory storage under `~/.akmon/memory/<hash>/`.
    #[must_use]
    pub fn project_hash(&self) -> &str {
        &self.project_hash
    }

    /// Active policy engine for this tool invocation.
    #[must_use]
    pub fn policy_engine(&self) -> Arc<PolicyEngine> {
        Arc::clone(&self.policy)
    }

    /// Resolves a user-supplied path to an absolute path inside the sandbox (see [`Sandbox::resolve`]).
    pub fn resolve_path(&self, path: impl AsRef<Path>) -> Result<std::path::PathBuf, SandboxError> {
        self.sandbox.resolve(path)
    }

    /// Project (sandbox) root directory; subprocess tools use this as `current_dir`.
    pub fn primary_root(&self) -> PathBuf {
        self.sandbox.primary_root().to_path_buf()
    }

    /// Explicit rules in force, or `None` when the user approves actions instead (or nothing is
    /// allowed automatically), in which case the approval of the call itself governs.
    fn configured_policy(&self) -> Option<&PolicyConfig> {
        match self.policy.mode() {
            PolicyEngineMode::Configured(cfg) => Some(cfg),
            _ => None,
        }
    }

    /// Whether explicit policy rules are in force (see [`Self::policy_denies_read`]).
    pub(crate) fn has_configured_policy(&self) -> bool {
        self.configured_policy().is_some()
    }

    /// Whether configured rules deny reading `path`.
    ///
    /// The session checks only the paths named in a tool's arguments. A tool that reaches further
    /// files from there (a directory walk, a diff) must ask this for each of them.
    pub(crate) fn policy_denies_read(&self, path: &Path) -> bool {
        self.policy_denies(path, |path| Permission::ReadFile { path })
    }

    /// Whether a configured read deny rule matches `path`.
    ///
    /// Unlike [`Self::policy_denies_read`], text that no rule mentions is not denied. For strings
    /// that may or may not be a path, such as the arguments of a git command.
    pub(crate) fn policy_read_rule_denies(&self, path: &Path) -> bool {
        self.configured_policy().is_some_and(|cfg| {
            let mut only_deny = PolicyConfig::default();
            only_deny.filesystem.read.allow = vec!["**".into(), "*".into()];
            only_deny
                .filesystem
                .read
                .deny
                .clone_from(&cfg.filesystem.read.deny);
            let path = policy_subject_path(path, self.sandbox.primary_root());
            let (verdict, _) = only_deny.evaluate_permission(&Permission::ReadFile { path });
            matches!(verdict, PolicyVerdict::Deny)
        })
    }

    /// Whether configured rules deny writing `path` (see [`Self::policy_denies_read`]).
    pub(crate) fn policy_denies_write(&self, path: &Path) -> bool {
        self.policy_denies(path, |path| Permission::WriteFile { path })
    }

    fn policy_denies(&self, path: &Path, permission: fn(PathBuf) -> Permission) -> bool {
        self.configured_policy().is_some_and(|cfg| {
            let subject = policy_subject_path(path, self.sandbox.primary_root());
            let (verdict, _) = cfg.evaluate_permission(&permission(subject));
            matches!(verdict, PolicyVerdict::Deny)
        })
    }
}
