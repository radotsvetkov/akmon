//! Apply a unified diff to a single file when the model passes `file_path` + patch body (`apply_patch`).

use std::path::PathBuf;
use std::sync::OnceLock;

use akmon_core::Permission;
use async_trait::async_trait;
use serde_json::Value as JsonValue;

use crate::Tool;
use crate::context::ToolContext;
use crate::output::{ToolErrorCode, ToolOutput};
use crate::patch::apply_segments;
use crate::patch_parse::{PatchSegment, parse_hunks, parse_unified_patch};

fn apply_patch_permissions() -> &'static [Permission] {
    static CELL: OnceLock<[Permission; 1]> = OnceLock::new();
    CELL.get_or_init(|| {
        [Permission::WriteFile {
            path: PathBuf::new(),
        }]
    })
    .as_slice()
}

/// Lexical form used to compare a header path with `file_path`: forward slashes, no empty or `.`
/// components.
fn comparable_path(p: &str) -> String {
    p.replace('\\', "/")
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Parses the patch for the file `rel`; the body may be `@@` hunks alone.
///
/// When the body carries its own headers, every header path must name `file_path`: policy is
/// evaluated on `file_path`, so a header pointing elsewhere (e.g. `.git/config`) is rejected
/// instead of silently writing a file the policy never saw.
fn parse_single_file_patch(rel: &str, patch_body: &str) -> Result<PatchSegment, ToolOutput> {
    let invalid = |message: String| ToolOutput::Error {
        code: ToolErrorCode::InvalidArgs,
        message,
    };
    let rel = rel.replace('\\', "/");
    let rel = rel.trim_start_matches('/');
    if rel.is_empty() {
        return Err(invalid("\"file_path\" must not be empty".into()));
    }

    let body = patch_body.trim_start();
    if body.starts_with("@@") {
        return parse_hunks(rel, body).map_err(invalid);
    }
    let mut segments = parse_unified_patch(body).map_err(invalid)?;
    let (Some(segment), true) = (segments.pop(), segments.is_empty()) else {
        return Err(invalid(
            "apply_patch applies to one file only; use the `patch` tool for multi-file diffs"
                .into(),
        ));
    };

    let expected = comparable_path(rel);
    let other = [&segment.original, &segment.modified]
        .into_iter()
        .flatten()
        .find(|h| *h != "/dev/null" && comparable_path(h) != expected);
    if let Some(other) = other {
        return Err(invalid(format!(
            "patch header names `{other}` but file_path is `{rel}`; apply_patch only patches \
             the file named by file_path (use the `patch` tool for header-addressed diffs)"
        )));
    }
    Ok(segment)
}

/// Single-file unified diff helper: explicit path + patch text (like `git apply` for one file).
pub struct ApplyPatchTool;

impl ApplyPatchTool {
    /// Creates a new `apply_patch` tool instance.
    pub fn new() -> Self {
        Self
    }
}

impl Default for ApplyPatchTool {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Tool for ApplyPatchTool {
    fn name(&self) -> &str {
        "apply_patch"
    }

    fn description(&self) -> &str {
        "Apply a unified diff patch to one file. More explicit than `patch` when the path and hunks are separate: you pass `file_path` plus the diff body (optionally without ---/+++ headers). For changing several files at once, use `patch`."
    }

    fn required_permissions(&self) -> &[Permission] {
        apply_patch_permissions()
    }

    fn parameters_schema(&self) -> JsonValue {
        serde_json::json!({
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Relative path to the file within the project sandbox"
                },
                "patch": {
                    "type": "string",
                    "description": "Unified diff: either a full hunk block (--- a/file, +++ b/file, @@ ...) or only the @@ hunks (headers are added from file_path)"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": false,
                    "description": "Validate and generate diff payload without writing files."
                }
            },
            "required": ["file_path", "patch"]
        })
    }

    async fn execute(&self, args: JsonValue, ctx: &ToolContext) -> ToolOutput {
        let path_str = match args.get("file_path").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => s,
            _ => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: "missing or empty \"file_path\" string".into(),
                };
            }
        };

        let patch_text = match args.get("patch").and_then(|v| v.as_str()) {
            Some(s) if !s.trim().is_empty() => s,
            _ => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: "missing or empty \"patch\" string".into(),
                };
            }
        };

        let segment = match parse_single_file_patch(path_str, patch_text) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let dry_run = args
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        apply_segments(&[segment], dry_run, ctx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akmon_core::{PolicyEngine, PolicyEngineMode, Sandbox};
    use serde_json::{Value as JsonValue, json};
    use std::sync::Arc;

    fn ctx(root: &std::path::Path) -> ToolContext {
        ToolContext::new(
            Sandbox::new(root),
            Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        )
    }

    #[tokio::test]
    async fn apply_hunks_without_headers() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("f.txt"), "hello\nworld\n").expect("w");
        let tool = ApplyPatchTool::new();
        let out = tool
            .execute(
                json!({
                    "file_path": "f.txt",
                    "patch": "@@ -1,2 +1,2 @@\n-hello\n+hi\n world\n"
                }),
                &ctx(dir.path()),
            )
            .await;
        let ToolOutput::Success { content } = out else {
            panic!("expected success: {out:?}");
        };
        let v: JsonValue = serde_json::from_str(&content).expect("json");
        assert_eq!(v["mode"], "applied");
        assert_eq!(v["summary"]["files_changed"], 1);
        assert!(
            v["files"][0]["diff"]
                .as_str()
                .is_some_and(|d| d.contains("+hi"))
        );
        let disk = std::fs::read_to_string(dir.path().join("f.txt")).expect("read");
        assert_eq!(disk, "hi\nworld\n");
    }

    #[tokio::test]
    async fn rejects_multi_file_when_headers_imply_two() {
        let dir = tempfile::tempdir().expect("tmp");
        let tool = ApplyPatchTool::new();
        let p = r#"--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-x
+y
--- a/b.txt
+++ b/b.txt
@@ -1 +1 @@
-u
+v
"#;
        let out = tool
            .execute(
                json!({ "file_path": "a.txt", "patch": p }),
                &ctx(dir.path()),
            )
            .await;
        assert!(
            matches!(out, ToolOutput::Error { .. }),
            "expected error: {out:?}"
        );
    }

    #[tokio::test]
    async fn rejects_headers_that_target_a_different_file() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::create_dir_all(dir.path().join(".git")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("src")).expect("mkdir");
        let config = "[core]\n\tbare = false\n";
        std::fs::write(dir.path().join(".git/config"), config).expect("w");
        std::fs::write(dir.path().join("src/lib.rs"), "fn a() {}\n").expect("w");
        let tool = ApplyPatchTool::new();
        for patch in [
            "--- a/.git/config\n+++ b/.git/config\n@@ -1,2 +1,3 @@\n [core]\n \tbare = false\n+\tfsmonitor = \"x\"\n",
            "--- a/src/lib.rs\n+++ b/.git/config\n@@ -1,2 +1,3 @@\n [core]\n \tbare = false\n+\tfsmonitor = \"x\"\n",
        ] {
            let out = tool
                .execute(
                    json!({ "file_path": "src/lib.rs", "patch": patch }),
                    &ctx(dir.path()),
                )
                .await;
            let ToolOutput::Error { code, message } = out else {
                panic!("expected rejection: {out:?}");
            };
            assert_eq!(code, ToolErrorCode::InvalidArgs);
            assert!(message.contains(".git/config"), "{message}");
        }
        let disk = std::fs::read_to_string(dir.path().join(".git/config")).expect("read");
        assert_eq!(disk, config, ".git/config must be untouched");
    }

    #[tokio::test]
    async fn accepts_headers_naming_file_path() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::create_dir_all(dir.path().join("src")).expect("mkdir");
        std::fs::write(dir.path().join("src/lib.rs"), "hello\n").expect("w");
        let tool = ApplyPatchTool::new();
        let out = tool
            .execute(
                json!({
                    "file_path": "./src/lib.rs",
                    "patch": "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-hello\n+hi\n"
                }),
                &ctx(dir.path()),
            )
            .await;
        assert!(matches!(out, ToolOutput::Success { .. }), "{out:?}");
        let disk = std::fs::read_to_string(dir.path().join("src/lib.rs")).expect("read");
        assert_eq!(disk, "hi\n");
    }

    #[tokio::test]
    async fn dry_run_does_not_modify_file() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("f.txt"), "hello\nworld\n").expect("w");
        let tool = ApplyPatchTool::new();
        let out = tool
            .execute(
                json!({
                    "file_path": "f.txt",
                    "patch": "@@ -1,2 +1,2 @@\n-hello\n+hi\n world\n",
                    "dry_run": true
                }),
                &ctx(dir.path()),
            )
            .await;
        let ToolOutput::Success { content } = out else {
            panic!("expected success");
        };
        let v: JsonValue = serde_json::from_str(&content).expect("json");
        assert_eq!(v["type"], "file_change_set");
        assert_eq!(v["mode"], "dry_run");
        let disk = std::fs::read_to_string(dir.path().join("f.txt")).expect("read");
        assert_eq!(disk, "hello\nworld\n");
    }

    #[tokio::test]
    async fn dry_run_path_escape_still_fails() {
        let dir = tempfile::tempdir().expect("tmp");
        let inner = dir.path().join("inner");
        std::fs::create_dir_all(&inner).expect("mkdir");
        std::fs::write(dir.path().join("x.txt"), "a\n").expect("w");
        let tool = ApplyPatchTool::new();
        let out = tool
            .execute(
                json!({
                    "file_path": "../x.txt",
                    "patch": "@@ -1,1 +1,1 @@\n-a\n+b\n",
                    "dry_run": true
                }),
                &ctx(&inner),
            )
            .await;
        let ToolOutput::Error { code, .. } = out else {
            panic!("expected error");
        };
        assert_eq!(code, ToolErrorCode::PathEscape);
    }
}
