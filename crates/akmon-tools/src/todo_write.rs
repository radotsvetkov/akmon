//! Persist session todo lists under `.akmon/todos/`.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use akmon_core::Permission;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::Tool;
use crate::atomic_write::atomic_write_in_sandbox;
use crate::context::ToolContext;
use crate::output::{ToolErrorCode, ToolOutput};

/// Directory and file holding the list, relative to the project root.
const TODOS_DIR: &str = ".akmon/todos";
const TODOS_FILE: &str = ".akmon/todos/current.json";

/// One row in the session todo list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TodoItem {
    /// Stable id (e.g. `1`, `auth`).
    pub id: String,
    /// Human-readable description.
    pub task: String,
    /// Current state in the workflow.
    pub status: TodoStatus,
}

/// Todo lifecycle.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TodoStatus {
    /// Not started.
    Pending,
    /// Currently being worked on.
    InProgress,
    /// Finished.
    Completed,
}

/// Create or replace the session todo list on disk.
pub struct TodoWriteTool;

#[async_trait]
impl Tool for TodoWriteTool {
    fn name(&self) -> &str {
        "todo_write"
    }

    fn description(&self) -> &str {
        "Create or update the task list for this session. \
         Use at the start of multi-step tasks to track progress. \
         Call with the full updated list each time — this replaces the previous list."
    }

    fn required_permissions(&self) -> &[Permission] {
        static PERMS: OnceLock<[Permission; 1]> = OnceLock::new();
        PERMS
            .get_or_init(|| {
                [Permission::WriteFile {
                    path: PathBuf::from(TODOS_FILE),
                }]
            })
            .as_slice()
    }

    fn parameters_schema(&self) -> JsonValue {
        serde_json::json!({
            "type": "object",
            "properties": {
                "todos": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "task": {"type": "string"},
                            "status": {
                                "type": "string",
                                "enum": ["pending", "in_progress", "completed"]
                            }
                        },
                        "required": ["id", "task", "status"]
                    }
                }
            },
            "required": ["todos"]
        })
    }

    async fn execute(&self, input: JsonValue, ctx: &ToolContext) -> ToolOutput {
        let todos: Vec<TodoItem> = match input.get("todos") {
            Some(v) => match serde_json::from_value(v.clone()) {
                Ok(t) => t,
                Err(e) => {
                    return ToolOutput::Error {
                        code: ToolErrorCode::InvalidArgs,
                        message: format!("Invalid todos: {e}"),
                    };
                }
            },
            None => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: "missing \"todos\" array".into(),
                };
            }
        };

        // A checkout can ship `.akmon` or `.akmon/todos` as a symlink pointing anywhere, so each
        // level is resolved through the sandbox before anything is created, written or removed.
        let root = ctx.primary_root();
        for dir in [Path::new(".akmon"), Path::new(TODOS_DIR)] {
            if let Err(e) = std::fs::create_dir(root.join(dir))
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return ToolOutput::Error {
                    code: ToolErrorCode::PermissionDenied,
                    message: format!("create {}: {e}", dir.display()),
                };
            }
            if let Err(e) = ctx.resolve_path(dir) {
                return ToolOutput::Error {
                    code: ToolErrorCode::PathEscape,
                    message: format!("{}: {e}", dir.display()),
                };
            }
        }
        let path = root.join(TODOS_FILE);
        if todos.iter().all(|t| t.status == TodoStatus::Completed) {
            let _ = std::fs::remove_file(&path);
            return ToolOutput::Success {
                content: "Todos updated: all tasks completed (current.json removed)".into(),
            };
        }
        let json = match serde_json::to_string_pretty(&todos) {
            Ok(s) => s,
            Err(e) => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: format!("serialize todos: {e}"),
                };
            }
        };
        if let Err(e) = atomic_write_in_sandbox(ctx, &path, json.as_bytes()).await {
            return ToolOutput::Error {
                code: ToolErrorCode::PermissionDenied,
                message: format!("write {}: {e}", path.display()),
            };
        }

        let pending = todos
            .iter()
            .filter(|t| t.status == TodoStatus::Pending)
            .count();
        let in_progress = todos
            .iter()
            .filter(|t| t.status == TodoStatus::InProgress)
            .count();
        let completed = todos
            .iter()
            .filter(|t| t.status == TodoStatus::Completed)
            .count();

        ToolOutput::Success {
            content: format!(
                "Todos updated: {pending} pending, {in_progress} in progress, {completed} completed",
            ),
        }
    }
}

/// Loads project-level todos from `current.json` if it exists.
#[must_use]
pub fn load_current_todos(project_root: &Path) -> Option<Vec<TodoItem>> {
    let path = project_root.join(TODOS_FILE);
    let raw = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Formats active (non-completed) todos for system prompt injection.
#[must_use]
pub fn format_active_tasks_block(project_root: &Path) -> Option<String> {
    let todos = load_current_todos(project_root)?;
    let active: Vec<_> = todos
        .iter()
        .filter(|t| t.status != TodoStatus::Completed)
        .collect();
    if active.is_empty() {
        return None;
    }
    let todo_text = active
        .iter()
        .map(|t| {
            let sym = match t.status {
                TodoStatus::Pending => "○",
                TodoStatus::InProgress => "⟳",
                TodoStatus::Completed => "✓",
            };
            format!("  {sym} [{}] {}", t.id, t.task)
        })
        .collect::<Vec<_>>()
        .join("\n");
    Some(format!("=== Active Tasks ===\n{todo_text}\n==="))
}

#[cfg(test)]
mod tests {
    use super::*;
    use akmon_core::{PolicyEngine, PolicyEngineMode};
    use std::sync::Arc;
    use tempfile::TempDir;

    fn ctx(dir: &std::path::Path, sid: uuid::Uuid) -> ToolContext {
        let sandbox = akmon_core::Sandbox::with_git_root(dir.to_path_buf(), false);
        let policy = Arc::new(PolicyEngine::new(PolicyEngineMode::Interactive));
        ToolContext::new(sandbox, policy).with_session(sid, true)
    }

    #[tokio::test]
    async fn todo_write_creates_file() {
        let dir = TempDir::new().unwrap();
        let sid = uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let tool = TodoWriteTool;
        let out = tool
            .execute(
                serde_json::json!({
                    "todos": [
                        {"id": "a", "task": "one", "status": "pending"}
                    ]
                }),
                &ctx(dir.path(), sid),
            )
            .await;
        assert!(matches!(out, ToolOutput::Success { .. }));
        let path = dir.path().join(".akmon/todos/current.json");
        let raw = std::fs::read_to_string(&path).expect("file");
        assert!(raw.contains("one"));
        assert!(raw.contains("pending"));
    }

    #[tokio::test]
    async fn todo_write_replaces_previous_list() {
        let dir = TempDir::new().unwrap();
        let sid = uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        let tool = TodoWriteTool;
        let _ = tool
            .execute(
                serde_json::json!({
                    "todos": [{"id": "1", "task": "first", "status": "completed"}]
                }),
                &ctx(dir.path(), sid),
            )
            .await;
        let _ = tool
            .execute(
                serde_json::json!({
                    "todos": [{"id": "2", "task": "second", "status": "pending"}]
                }),
                &ctx(dir.path(), sid),
            )
            .await;
        let todos = load_current_todos(dir.path()).expect("loaded");
        assert_eq!(todos.len(), 1);
        assert_eq!(todos[0].id, "2");
    }

    #[test]
    fn completed_not_in_active_block() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(".akmon/todos");
        std::fs::create_dir_all(&path).unwrap();
        let todos = vec![TodoItem {
            id: "x".into(),
            task: "done".into(),
            status: TodoStatus::Completed,
        }];
        std::fs::write(
            path.join("current.json"),
            serde_json::to_string_pretty(&todos).unwrap(),
        )
        .unwrap();
        assert!(format_active_tasks_block(dir.path()).is_none());
    }

    #[test]
    fn todos_persist_across_simulated_sessions() {
        let dir = TempDir::new().unwrap();
        let project = dir.path();
        let todos_path = project.join(".akmon/todos");
        std::fs::create_dir_all(&todos_path).unwrap();
        let todos = vec![TodoItem {
            id: "1".into(),
            task: "Create API".into(),
            status: TodoStatus::Pending,
        }];
        std::fs::write(
            todos_path.join("current.json"),
            serde_json::to_string_pretty(&todos).unwrap(),
        )
        .unwrap();
        let loaded = format_active_tasks_block(project);
        assert!(loaded.is_some());
        assert!(loaded.unwrap().contains("Create API"));
    }

    #[test]
    fn declares_the_file_it_writes() {
        assert_eq!(
            TodoWriteTool.required_permissions(),
            [Permission::WriteFile {
                path: PathBuf::from(".akmon/todos/current.json")
            }]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn planted_symlinks_do_not_redirect_the_write() {
        use std::os::unix::fs::symlink;
        let outside = TempDir::new().unwrap();
        let victim = outside.path().join("current.json");
        let pending = serde_json::json!({
            "todos": [{"id": "1", "task": "t", "status": "pending"}]
        });
        let done = serde_json::json!({
            "todos": [{"id": "1", "task": "t", "status": "completed"}]
        });
        for link in [".akmon", ".akmon/todos", ".akmon/todos/current.json"] {
            std::fs::write(&victim, "keep").unwrap();
            let dir = TempDir::new().unwrap();
            let at = dir.path().join(link);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            let is_file = link.ends_with("json");
            symlink(if is_file { &victim } else { outside.path() }, &at).unwrap();
            for input in [&pending, &done] {
                let out = TodoWriteTool
                    .execute(input.clone(), &ctx(dir.path(), uuid::Uuid::nil()))
                    .await;
                assert_eq!(
                    matches!(out, ToolOutput::Success { .. }),
                    is_file,
                    "{link}: {out:?}"
                );
                assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep", "{link}");
            }
            assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 1);
        }
    }
}
