//! Persist cross-session project memory under `~/.akmon/memory/<project_hash>/`.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use akmon_core::Permission;
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value as JsonValue;

use crate::Tool;
use crate::context::ToolContext;
use crate::output::{ToolErrorCode, ToolOutput};

/// Store durable notes about the project (user prefs, decisions, patterns).
pub struct MemoryWriteTool;

#[derive(Deserialize)]
struct Input {
    #[serde(rename = "type")]
    memory_type: String,
    title: String,
    content: String,
}

/// Memory root relative to the home directory.
const MEMORY_DIR: &str = ".akmon/memory";

/// Static declaration: the directory every memory is written below. The exact file depends on the
/// project and the arguments, see [`memory_write_path`].
fn memory_write_permissions() -> &'static [Permission] {
    static CELL: OnceLock<[Permission; 1]> = OnceLock::new();
    CELL.get_or_init(|| {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("~"));
        [Permission::WriteFile {
            path: home.join(MEMORY_DIR),
        }]
    })
    .as_slice()
}

fn memory_file_name(memory_type: &str, title: &str) -> String {
    let slug: String = title
        .to_lowercase()
        .replace(' ', "_")
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_')
        .take(40)
        .collect();
    format!("{memory_type}__{slug}.md")
}

/// Absolute path `memory_write` writes for `args` in the project at `project_root`, for policy
/// checks.
///
/// Returns [`None`] when the arguments are invalid (the tool then writes nothing) or there is no
/// home directory.
#[must_use]
pub fn memory_write_path(project_root: &Path, args: &JsonValue) -> Option<PathBuf> {
    let input = parse_input(args.clone()).ok()?;
    let hash = crate::context::project_hash_for_root(project_root);
    Some(
        dirs::home_dir()?
            .join(MEMORY_DIR)
            .join(hash)
            .join(memory_file_name(&input.memory_type, &input.title)),
    )
}

fn parse_input(args: JsonValue) -> Result<Input, String> {
    let input: Input = serde_json::from_value(args).map_err(|e| format!("Invalid input: {e}"))?;
    let allowed = ["project", "user", "pattern", "decision"];
    if !allowed.contains(&input.memory_type.as_str()) {
        return Err(format!("type must be one of: {}", allowed.join(", ")));
    }
    Ok(input)
}

/// Creates `dir` (and missing parents) for the owner only, and tightens it if it already exists.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        builder.mode(0o700);
        builder.create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    builder.create(dir)
}

/// Replaces `path` with `content`, readable and writable by the owner only.
fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    // The creation mode does not apply to a file left by an earlier version.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content)
}

/// Writes one memory file; `path` lies in a project directory below `memory_root`.
fn save_memory(memory_root: &Path, path: &Path, content: &str) -> Result<(), String> {
    let project_dir = path.parent().unwrap_or(memory_root);
    for dir in [memory_root, project_dir] {
        create_private_dir(dir).map_err(|e| format!("create memory dir: {e}"))?;
    }
    write_private_file(path, content.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

#[async_trait]
impl Tool for MemoryWriteTool {
    fn name(&self) -> &str {
        "memory_write"
    }

    fn description(&self) -> &str {
        "Store a piece of knowledge about this project that should \
         persist across sessions. Use for: architectural decisions, \
         coding patterns specific to this project, user preferences, \
         known issues and their fixes. \
         Type must be: project | user | pattern | decision"
    }

    fn required_permissions(&self) -> &[Permission] {
        memory_write_permissions()
    }

    fn parameters_schema(&self) -> JsonValue {
        serde_json::json!({
            "type": "object",
            "properties": {
                "type": {
                    "type": "string",
                    "enum": ["project", "user", "pattern", "decision"]
                },
                "title": {"type": "string"},
                "content": {"type": "string"}
            },
            "required": ["type", "title", "content"]
        })
    }

    async fn execute(&self, input: JsonValue, ctx: &ToolContext) -> ToolOutput {
        let input = match parse_input(input) {
            Ok(v) => v,
            Err(message) => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message,
                };
            }
        };
        let Some(home) = dirs::home_dir() else {
            return ToolOutput::Error {
                code: ToolErrorCode::PermissionDenied,
                message: "could not resolve home directory".into(),
            };
        };
        store(&home, &input, ctx)
    }
}

/// Checks the exact target below `home` against policy and writes the memory.
fn store(home: &Path, input: &Input, ctx: &ToolContext) -> ToolOutput {
    let memory_root = home.join(MEMORY_DIR);
    let filename = memory_file_name(&input.memory_type, &input.title);
    let path = memory_root.join(ctx.project_hash()).join(&filename);
    // The declared permission names only the directory; rules may be narrower.
    if ctx.policy_denies_write(&path) {
        return ToolOutput::Error {
            code: ToolErrorCode::PermissionDenied,
            message: format!("policy denies writing {}", path.display()),
        };
    }

    let md_content = format!(
        "# {} ({})\n\n{}\n",
        input.title, input.memory_type, input.content
    );
    match save_memory(&memory_root, &path, &md_content) {
        Ok(()) => ToolOutput::Success {
            content: format!("Memory saved: {filename}"),
        },
        Err(message) => ToolOutput::Error {
            code: ToolErrorCode::PermissionDenied,
            message,
        },
    }
}

/// Loads memory file bodies relevant to the current task (caps at `max_files`).
#[must_use]
pub fn load_relevant_memories(
    memory_dir: &Path,
    task_keywords: &[&str],
    max_files: usize,
) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(memory_dir) else {
        return vec![];
    };
    let mut memories = vec![];
    for entry in entries.filter_map(|e| e.ok()) {
        let name = entry.file_name().to_string_lossy().to_string();
        let always_load = name.starts_with("user__");
        let keyword_match = task_keywords
            .iter()
            .any(|kw| !kw.is_empty() && name.contains(*kw));
        if !(always_load || keyword_match) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        memories.push(content);
        if memories.len() >= max_files {
            break;
        }
    }
    memories
}

/// Extracts crude keywords from the user task (whitespace tokens, len 3+).
fn task_keyword_tokens(task: &str) -> Vec<String> {
    task.split_whitespace()
        .map(|s| s.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|s| s.len() >= 3)
        .map(|s| s.to_lowercase())
        .collect()
}

/// Builds an optional system block with memories for the prompt.
#[must_use]
pub fn format_relevant_memories_block(project_root: &Path, task: &str) -> Option<String> {
    let hash = crate::context::project_hash_for_root(project_root);
    let home = dirs::home_dir()?;
    let memory_dir = home.join(MEMORY_DIR).join(&hash);
    let tokens: Vec<String> = task_keyword_tokens(task);
    let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
    let mems = load_relevant_memories(&memory_dir, &refs, 5);
    if mems.is_empty() {
        return None;
    }
    let body = mems.join("\n\n---\n\n");
    Some(format!("=== Project memory (relevant) ===\n{body}\n==="))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn memory_write_filename_format() {
        assert_eq!(
            memory_file_name("decision", "My Project Decisions"),
            "decision__my_project_decisions.md"
        );
        assert_eq!(
            memory_file_name("user", "../../.ssh/config"),
            "user__sshconfig.md"
        );
    }

    #[test]
    fn declares_a_write_permission_for_its_target() {
        let home = dirs::home_dir().unwrap();
        assert_eq!(
            MemoryWriteTool.required_permissions(),
            [Permission::WriteFile {
                path: home.join(".akmon/memory")
            }]
        );
        let root = Path::new("/some/project");
        let args = serde_json::json!({"type": "user", "title": "A b", "content": "c"});
        let path = memory_write_path(root, &args).unwrap();
        let hash = crate::context::project_hash_for_root(root);
        assert_eq!(
            path,
            home.join(".akmon/memory").join(hash).join("user__a_b.md")
        );
        let invalid = serde_json::json!({"type": "../x", "title": "A", "content": "c"});
        assert_eq!(memory_write_path(root, &invalid), None);
    }

    #[test]
    fn configured_rules_on_the_target_are_enforced() {
        let dir = TempDir::new().unwrap();
        let mut policy = akmon_core::PolicyConfig::default();
        policy.filesystem.write.allow = vec!["**".into()];
        policy.filesystem.write.deny = vec!["**/.akmon/memory/**".into()];
        let ctx = ToolContext::new(
            akmon_core::Sandbox::new(dir.path()),
            std::sync::Arc::new(akmon_core::PolicyEngine::new(
                akmon_core::PolicyEngineMode::Configured(policy),
            )),
        );
        let home = TempDir::new().unwrap();
        let input = Input {
            memory_type: "user".into(),
            title: "denied".into(),
            content: "c".into(),
        };
        let out = store(home.path(), &input, &ctx);
        assert!(
            matches!(&out, ToolOutput::Error { message, .. } if message.contains("policy denies")),
            "{out:?}"
        );
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn memories_are_private_and_loose_modes_are_tightened() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let loosen = |p: &Path, mode| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let home = TempDir::new().unwrap();
        let root = home.path().join(MEMORY_DIR);
        let path = root.join("abc/user__x.md");
        for content in ["first and longer", "second"] {
            save_memory(&root, &path, content).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
            assert_eq!(mode(&root), 0o700);
            assert_eq!(mode(&root.join("abc")), 0o700);
            assert_eq!(mode(&path), 0o600);
            loosen(&root, 0o755);
            loosen(&root.join("abc"), 0o755);
            loosen(&path, 0o644);
        }
    }

    #[test]
    fn memory_load_always_includes_user_type() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("user__prefs.md"), "# prefs\n\nbody").unwrap();
        std::fs::write(dir.path().join("project__other.md"), "# other").unwrap();
        let m = load_relevant_memories(dir.path(), &["zzznope"], 5);
        assert_eq!(m.len(), 1);
        assert!(m[0].contains("prefs"));
    }
}
