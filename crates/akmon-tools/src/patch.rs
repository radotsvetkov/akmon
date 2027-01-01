//! Apply unified diffs to existing UTF-8 files inside the sandbox.
//!
//! A patch is applied to all of its files or to none: every result is computed before the first
//! write, and a failed write puts back the files written before it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use akmon_core::{Permission, SandboxError};
use async_trait::async_trait;
use diffy::{Patch, apply};
use serde_json::Value as JsonValue;
use tokio::fs;

use crate::Tool;
use crate::atomic_write::atomic_write_in_sandbox;
use crate::context::ToolContext;
use crate::diff_render::unified_diff_text;
use crate::file_change_set::{ChangeSetMode, FileChange, FileChangeSet, diff_stats_from_unified};
use crate::output::{ToolErrorCode, ToolOutput};
use crate::patch_parse::{PatchSegment, parse_unified_patch};

fn patch_file_permissions() -> &'static [Permission] {
    static CELL: OnceLock<[Permission; 1]> = OnceLock::new();
    CELL.get_or_init(|| {
        [Permission::WriteFile {
            path: PathBuf::new(),
        }]
    })
    .as_slice()
}

/// Applies standard unified diffs to one or more existing files using [`diffy`] (temp file + rename per file).
pub struct PatchTool;

impl PatchTool {
    /// Creates a new patch tool instance.
    pub fn new() -> Self {
        Self
    }
}

/// Same as [`PatchTool::new`].
impl Default for PatchTool {
    fn default() -> Self {
        Self::new()
    }
}

/// Sandbox-relative path for success payloads (forward slashes).
fn relative_path_display(file: &Path, sandbox_root: &Path) -> Option<String> {
    let c = std::fs::canonicalize(file).ok()?;
    let root = std::fs::canonicalize(sandbox_root).ok()?;
    c.strip_prefix(&root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
}

/// True when the `---` side indicates a non-existent file (new file in git diffs).
fn is_dev_null(s: &str) -> bool {
    s == "/dev/null"
}

/// Lists unique sandbox-relative paths that this patch would write, for policy checks.
///
/// Returns [`None`] if the text holds no patch for a file, or is malformed.
pub fn patch_write_relative_paths(patch_text: &str) -> Option<Vec<PathBuf>> {
    let segments = parse_unified_patch(patch_text).ok()?;
    let paths: BTreeSet<PathBuf> = segments
        .iter()
        .map(|segment| segment.target().map(PathBuf::from))
        .collect::<Option<_>>()?;
    Some(paths.into_iter().collect())
}

/// Starts the list of files in the error for a patch that could not be undone.
const LEFT_CHANGED: &str = "\nfiles left changed: ";

/// Paths of the files that a failed `patch` or `apply_patch` call left changed, from its error.
#[must_use]
pub fn paths_left_changed(error_message: &str) -> Vec<PathBuf> {
    error_message
        .rsplit_once(LEFT_CHANGED)
        .and_then(|(_, list)| serde_json::from_str::<Vec<PathBuf>>(list).ok())
        .unwrap_or_default()
}

/// One file of a patch, with its content before and after all segments for it.
struct PlannedFile {
    resolved: PathBuf,
    display_path: String,
    original: String,
    patched: String,
}

fn error(code: ToolErrorCode, message: impl Into<String>) -> ToolOutput {
    ToolOutput::Error {
        code,
        message: message.into(),
    }
}

fn io_error(e: &std::io::Error, action: &str, path: &str) -> ToolOutput {
    if e.kind() == std::io::ErrorKind::NotFound {
        error(ToolErrorCode::NotFound, format!("path not found: {path}"))
    } else {
        error(
            ToolErrorCode::PermissionDenied,
            format!("could not {action} {path}: {e}"),
        )
    }
}

/// Resolves and reads the file that `path` names, checking that it can be patched.
async fn read_target(ctx: &ToolContext, path: &str) -> Result<(PathBuf, String), ToolOutput> {
    crate::write_file::refuse_final_component_symlink(ctx, path).await?;
    let resolved = match ctx.resolve_path(path) {
        Ok(p) => p,
        Err(SandboxError::PathEscape { .. }) => {
            return Err(error(
                ToolErrorCode::PathEscape,
                format!("path escapes sandbox: {path}"),
            ));
        }
        Err(SandboxError::Canonicalize(e)) => return Err(io_error(&e, "resolve", path)),
    };
    let meta = fs::metadata(&resolved)
        .await
        .map_err(|e| io_error(&e, "stat", path))?;
    if !meta.is_file() {
        return Err(error(
            ToolErrorCode::NotAFile,
            format!("not a regular file: {path}"),
        ));
    }
    let bytes = fs::read(&resolved)
        .await
        .map_err(|e| io_error(&e, "read", path))?;
    let content = String::from_utf8(bytes).map_err(|_| {
        error(
            ToolErrorCode::BinaryContent,
            format!("file is not valid UTF-8: {path}"),
        )
    })?;
    Ok((resolved, content))
}

/// Computes the result of every segment without writing anything.
async fn plan(
    segments: &[PatchSegment],
    ctx: &ToolContext,
) -> Result<Vec<PlannedFile>, ToolOutput> {
    let mut files: Vec<PlannedFile> = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let number = index + 1;
        let patch = Patch::from_str(&segment.hunks).map_err(|e| {
            error(
                ToolErrorCode::InvalidArgs,
                format!("invalid unified diff (segment {number}): {e}"),
            )
        })?;
        if segment.original.as_deref().is_some_and(is_dev_null) {
            return Err(error(
                ToolErrorCode::InvalidArgs,
                "creating new files via patch is not supported; only existing files can be patched",
            ));
        }
        if segment.modified.as_deref().is_some_and(is_dev_null) {
            return Err(error(
                ToolErrorCode::InvalidArgs,
                "deleting files via patch is not supported; only existing files can be patched",
            ));
        }
        let Some(path) = segment.target() else {
            return Err(error(
                ToolErrorCode::InvalidArgs,
                format!("patch segment {number} is missing a usable file path in ---/+++ headers"),
            ));
        };

        let (resolved, original) = read_target(ctx, path).await?;
        let known = files.iter().position(|f| f.resolved == resolved);
        let current = known.map_or(original.as_str(), |i| files[i].patched.as_str());
        let patched = apply(current, &patch).map_err(|e| {
            error(
                ToolErrorCode::PatchFailed,
                format!(
                    "could not apply patch to {path}: {e} — file content may have changed since the patch was generated. No file was changed."
                ),
            )
        })?;
        match known {
            Some(i) => files[i].patched = patched,
            None => files.push(PlannedFile {
                display_path: relative_path_display(&resolved, ctx.primary_root().as_path())
                    .unwrap_or_else(|| path.to_owned()),
                resolved,
                original,
                patched,
            }),
        }
    }
    Ok(files)
}

/// Writes every planned file, or puts back those already written when one write fails.
async fn write_all(files: &[PlannedFile], ctx: &ToolContext) -> Result<(), ToolOutput> {
    for (index, file) in files.iter().enumerate() {
        let Err(e) = atomic_write_in_sandbox(ctx, &file.resolved, file.patched.as_bytes()).await
        else {
            continue;
        };
        let mut left_changed = Vec::new();
        for written in files[..index].iter().rev() {
            let restored =
                atomic_write_in_sandbox(ctx, &written.resolved, written.original.as_bytes()).await;
            if restored.is_err() {
                left_changed.push(written.display_path.clone());
            }
        }
        return Err(error(
            ToolErrorCode::PermissionDenied,
            write_failure_message(&file.display_path, &e.to_string(), &left_changed),
        ));
    }
    Ok(())
}

/// Error for a failed write. [`paths_left_changed`] reads the list back.
fn write_failure_message(path: &str, cause: &str, left_changed: &[String]) -> String {
    if left_changed.is_empty() {
        return format!("write failed for {path}: {cause}. No file was changed.");
    }
    let list = serde_json::Value::from(left_changed.to_vec());
    format!(
        "write failed for {path}: {cause}. Files written before it could not be restored.{LEFT_CHANGED}{list}"
    )
}

/// Applies `segments` to their files: all of them, or none.
pub(crate) async fn apply_segments(
    segments: &[PatchSegment],
    dry_run: bool,
    ctx: &ToolContext,
) -> ToolOutput {
    let files = match plan(segments, ctx).await {
        Ok(files) => files,
        Err(output) => return output,
    };
    if !dry_run && let Err(output) = write_all(&files, ctx).await {
        return output;
    }
    let changes = files
        .iter()
        .map(|file| {
            let diff = unified_diff_text(&file.original, &file.patched, &file.display_path);
            let (lines_added, lines_removed, lines_changed) = diff_stats_from_unified(&diff);
            FileChange {
                path: file.display_path.clone(),
                diff,
                lines_added,
                lines_removed,
                lines_changed,
            }
        })
        .collect();
    let mode = if dry_run {
        ChangeSetMode::DryRun
    } else {
        ChangeSetMode::Applied
    };
    match serde_json::to_string(&FileChangeSet::from_files(mode, changes)) {
        Ok(content) => ToolOutput::Success { content },
        Err(e) => error(
            ToolErrorCode::PermissionDenied,
            format!("serialize patch result: {e}"),
        ),
    }
}

/// Registers the `patch` tool: unified diff application to existing files.
#[async_trait]
impl Tool for PatchTool {
    fn name(&self) -> &str {
        "patch"
    }

    fn description(&self) -> &str {
        "Apply a unified diff patch to one or more files. Use this for larger changes that affect multiple locations in a file. The patch must be in standard unified diff format (--- a/file, +++ b/file, @@ lines); plain `git diff` output works. All files are changed, or none. It cannot create, delete, rename or change the mode of files."
    }

    fn required_permissions(&self) -> &[Permission] {
        patch_file_permissions()
    }

    fn parameters_schema(&self) -> JsonValue {
        serde_json::json!({
            "type": "object",
            "properties": {
                "patch": {
                    "type": "string",
                    "description": "A unified diff patch in standard format. File paths in the patch are relative to the project root."
                },
                "dry_run": {
                    "type": "boolean",
                    "default": false,
                    "description": "Validate and compute full diff payload without writing files."
                }
            },
            "required": ["patch"]
        })
    }

    async fn execute(&self, args: JsonValue, ctx: &ToolContext) -> ToolOutput {
        let patch_text = match args.get("patch").and_then(|v| v.as_str()) {
            Some(s) if !s.trim().is_empty() => s,
            _ => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: "missing or empty \"patch\" string".into(),
                };
            }
        };
        let dry_run = args
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        match parse_unified_patch(patch_text) {
            Ok(segments) => apply_segments(&segments, dry_run, ctx).await,
            Err(message) => error(ToolErrorCode::InvalidArgs, message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akmon_core::{PolicyEngine, PolicyEngineMode, Sandbox};
    use serde_json::{Value as JsonValue, json};
    use std::sync::Arc;

    use crate::read_file::ReadFileTool;

    fn ctx(root: &std::path::Path) -> ToolContext {
        ToolContext::new(
            Sandbox::new(root),
            Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        )
    }

    #[tokio::test]
    async fn apply_single_hunk() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("f.txt"), "hello\nworld\n").expect("w");
        let patch = r#"--- a/f.txt
+++ b/f.txt
@@ -1,2 +1,2 @@
-hello
+hi
 world
"#;
        let tool = PatchTool::new();
        let out = tool
            .execute(json!({ "patch": patch }), &ctx(dir.path()))
            .await;
        let ToolOutput::Success { content } = out else {
            panic!("expected success: {out:?}");
        };
        let v: JsonValue = serde_json::from_str(&content).expect("json");
        assert_eq!(v["type"], "file_change_set");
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
    async fn apply_multi_hunk_one_file() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("t.txt"), "a\nb\nc\nd\n").expect("w");
        let patch = r#"--- a/t.txt
+++ b/t.txt
@@ -1,2 +1,3 @@
 a
+mid
 b
@@ -3,2 +4,2 @@
 c
-d
+e
"#;
        let tool = PatchTool::new();
        let out = tool
            .execute(json!({ "patch": patch }), &ctx(dir.path()))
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
                .is_some_and(|d| d.contains("+mid"))
        );
        let disk = std::fs::read_to_string(dir.path().join("t.txt")).expect("read");
        assert_eq!(disk, "a\nmid\nb\nc\ne\n");
    }

    #[tokio::test]
    async fn wrong_context_patch_failed() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("f.txt"), "one\ntwo\n").expect("w");
        let patch = r#"--- a/f.txt
+++ b/f.txt
@@ -1,2 +1,2 @@
-nope
+yes
 two
"#;
        let tool = PatchTool::new();
        let out = tool
            .execute(json!({ "patch": patch }), &ctx(dir.path()))
            .await;
        let ToolOutput::Error { code, message } = out else {
            panic!("expected error");
        };
        assert_eq!(code, ToolErrorCode::PatchFailed);
        assert!(
            message.contains("hunk") || message.contains("Hunk"),
            "message={message:?}"
        );
    }

    #[tokio::test]
    async fn path_outside_sandbox() {
        let dir = tempfile::tempdir().expect("tmp");
        let inner = dir.path().join("inner");
        std::fs::create_dir_all(&inner).expect("mkdir");
        std::fs::write(dir.path().join("x.txt"), "a\n").expect("w");
        let patch = r#"--- a/../x.txt
+++ b/../x.txt
@@ -1,1 +1,1 @@
-a
+b
"#;
        let tool = PatchTool::new();
        let out = tool.execute(json!({ "patch": patch }), &ctx(&inner)).await;
        let ToolOutput::Error { code, .. } = out else {
            panic!("expected error");
        };
        assert_eq!(code, ToolErrorCode::PathEscape);
    }

    #[tokio::test]
    async fn missing_file_not_found() {
        let dir = tempfile::tempdir().expect("tmp");
        let patch = r#"--- a/missing.txt
+++ b/missing.txt
@@ -0,0 +1,1 @@
+x
"#;
        let tool = PatchTool::new();
        let out = tool
            .execute(json!({ "patch": patch }), &ctx(dir.path()))
            .await;
        let ToolOutput::Error { code, .. } = out else {
            panic!("expected error");
        };
        assert_eq!(code, ToolErrorCode::NotFound);
    }

    #[tokio::test]
    async fn empty_patch_invalid_args() {
        let dir = tempfile::tempdir().expect("tmp");
        let tool = PatchTool::new();
        let out = tool.execute(json!({ "patch": "" }), &ctx(dir.path())).await;
        let ToolOutput::Error { code, .. } = out else {
            panic!("expected error");
        };
        assert_eq!(code, ToolErrorCode::InvalidArgs);
    }

    #[tokio::test]
    async fn read_file_after_patch() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("r.txt"), "alpha\n").expect("w");
        let patch = r#"--- a/r.txt
+++ b/r.txt
@@ -1,1 +1,1 @@
-alpha
+beta
"#;
        let p = PatchTool::new();
        let r = ReadFileTool::new();
        let c = ctx(dir.path());
        let out = p.execute(json!({ "patch": patch }), &c).await;
        assert!(matches!(out, ToolOutput::Success { .. }));
        let read_out = r.execute(json!({ "path": "r.txt" }), &c).await;
        assert_eq!(
            read_out,
            ToolOutput::Success {
                content: "beta\n".into(),
            }
        );
    }

    #[tokio::test]
    async fn two_file_patch() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("a.txt"), "olda\n").expect("w");
        std::fs::write(dir.path().join("b.txt"), "oldb\n").expect("w");
        let patch = r#"--- a/a.txt
+++ b/a.txt
@@ -1,1 +1,1 @@
-olda
+newa
--- a/b.txt
+++ b/b.txt
@@ -1,1 +1,1 @@
-oldb
+newb
"#;
        let tool = PatchTool::new();
        let out = tool
            .execute(json!({ "patch": patch }), &ctx(dir.path()))
            .await;
        let ToolOutput::Success { content } = out else {
            panic!("expected success");
        };
        let v: JsonValue = serde_json::from_str(&content).expect("json");
        assert_eq!(v["mode"], "applied");
        assert_eq!(v["summary"]["files_changed"], 2);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("a.txt"))
                .expect("r")
                .trim_end(),
            "newa"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("b.txt"))
                .expect("r")
                .trim_end(),
            "newb"
        );
    }

    #[tokio::test]
    async fn dry_run_does_not_modify_content_and_marks_mode() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("f.txt"), "hello\nworld\n").expect("w");
        let patch = r#"--- a/f.txt
+++ b/f.txt
@@ -1,2 +1,2 @@
-hello
+hi
 world
"#;
        let tool = PatchTool::new();
        let out = tool
            .execute(json!({ "patch": patch, "dry_run": true }), &ctx(dir.path()))
            .await;
        let ToolOutput::Success { content } = out else {
            panic!("expected success");
        };
        let v: JsonValue = serde_json::from_str(&content).expect("json");
        assert_eq!(v["type"], "file_change_set");
        assert_eq!(v["mode"], "dry_run");
        assert!(v["summary"]["lines_changed"].as_u64().unwrap_or(0) > 0);
        assert!(matches!(
            v["risk"].as_str(),
            Some("low" | "medium" | "high")
        ));
        let disk = std::fs::read_to_string(dir.path().join("f.txt")).expect("read");
        assert_eq!(disk, "hello\nworld\n");
    }

    #[tokio::test]
    async fn dry_run_invalid_hunk_still_fails() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("f.txt"), "one\ntwo\n").expect("w");
        let patch = r#"--- a/f.txt
+++ b/f.txt
@@ -1,2 +1,2 @@
-nope
+yes
 two
"#;
        let tool = PatchTool::new();
        let out = tool
            .execute(json!({ "patch": patch, "dry_run": true }), &ctx(dir.path()))
            .await;
        let ToolOutput::Error { code, .. } = out else {
            panic!("expected error");
        };
        assert_eq!(code, ToolErrorCode::PatchFailed);
    }

    #[tokio::test]
    async fn dry_run_path_escape_still_fails() {
        let dir = tempfile::tempdir().expect("tmp");
        let inner = dir.path().join("inner");
        std::fs::create_dir_all(&inner).expect("mkdir");
        std::fs::write(dir.path().join("x.txt"), "a\n").expect("w");
        let patch = r#"--- a/../x.txt
+++ b/../x.txt
@@ -1,1 +1,1 @@
-a
+b
"#;
        let tool = PatchTool::new();
        let out = tool
            .execute(json!({ "patch": patch, "dry_run": true }), &ctx(&inner))
            .await;
        let ToolOutput::Error { code, .. } = out else {
            panic!("expected error");
        };
        assert_eq!(code, ToolErrorCode::PathEscape);
    }

    /// A project with these files, and the outcome of applying `patch` to it.
    async fn patched(files: &[(&str, &str)], patch: &str) -> (tempfile::TempDir, ToolOutput) {
        let dir = tempfile::tempdir().expect("tmp");
        for (name, content) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, content).expect("w");
        }
        let out = PatchTool::new()
            .execute(json!({ "patch": patch }), &ctx(dir.path()))
            .await;
        (dir, out)
    }

    fn read(dir: &tempfile::TempDir, name: &str) -> String {
        std::fs::read_to_string(dir.path().join(name)).expect("read")
    }

    #[tokio::test]
    async fn two_file_patches_apply_with_and_without_trailing_context() {
        for (patch, a) in [
            (
                "--- a/src/a.txt\n+++ b/src/a.txt\n@@ -1,2 +1,2 @@\n-alpha\n+A\n beta\n\
                 --- a/src/b.txt\n+++ b/src/b.txt\n@@ -1,2 +1,2 @@\n-alpha\n+B\n beta\n",
                "A\nbeta\n",
            ),
            (
                "--- a/src/a.txt\n+++ b/src/a.txt\n@@ -1,1 +1,1 @@\n-alpha\n+A\n\
                 --- a/src/b.txt\n+++ b/src/b.txt\n@@ -1,1 +1,1 @@\n-alpha\n+B",
                "A\nbeta\n",
            ),
        ] {
            let files = [
                ("src/a.txt", "alpha\nbeta\n"),
                ("src/b.txt", "alpha\nbeta\n"),
            ];
            let (dir, out) = patched(&files, patch).await;
            assert!(matches!(out, ToolOutput::Success { .. }), "{out:?}");
            assert_eq!(read(&dir, "src/a.txt"), a);
            assert_eq!(read(&dir, "src/b.txt"), "B\nbeta\n");
        }
    }

    /// Runs the real `git diff`, so that the format cannot drift from what git prints.
    #[tokio::test]
    async fn plain_git_diff_output_applies_to_all_files() {
        let old = [
            ("a.sql", "-- drop\nx\ny\n"),
            ("sub/caf\u{e9} 1.txt", "one\ntwo\n"),
            ("z.txt", "no newline"),
        ];
        let new = ["x\n++ y\ny\n", "one\r\ntwo\nthree\n", "still none"];
        let (dir, _) = patched(&old, "").await;
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "core.autocrlf=false", "-c", "core.safecrlf=false"])
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(dir.path())
                .output()
                .expect("git");
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).expect("utf-8")
        };
        git(&["init", "-q"]);
        git(&["add", "."]);
        for ((name, _), content) in old.iter().zip(new) {
            std::fs::write(dir.path().join(name), content).expect("w");
        }
        let diff = git(&["diff"]);
        assert!(diff.contains("index ") && diff.contains("\\303"), "{diff}");

        let paths = patch_write_relative_paths(&diff).expect("paths");
        assert_eq!(paths, old.map(|(name, _)| PathBuf::from(name)));
        let (applied, out) = patched(&old, &diff).await;
        assert!(matches!(out, ToolOutput::Success { .. }), "{out:?}\n{diff}");
        for ((name, _), content) in old.iter().zip(new) {
            assert_eq!(read(&applied, name), content);
        }
    }

    #[tokio::test]
    async fn a_patch_that_fails_on_a_later_file_changes_nothing() {
        let (dir, out) = patched(
            &[("a.txt", "a\n"), ("b.txt", "b\n")],
            "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+A\n\
             --- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-other\n+B\n",
        )
        .await;
        let ToolOutput::Error { code, message } = out else {
            panic!("expected error");
        };
        assert_eq!(code, ToolErrorCode::PatchFailed);
        assert!(message.contains("b.txt") && message.contains("No file was changed"));
        assert_eq!(read(&dir, "a.txt"), "a\n");
    }

    #[tokio::test]
    async fn two_segments_for_one_file_build_on_each_other() {
        let (dir, out) = patched(
            &[("a.txt", "1\n2\n")],
            "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-1\n+one\n\
             --- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n one\n-2\n+two\n",
        )
        .await;
        assert!(matches!(out, ToolOutput::Success { .. }), "{out:?}");
        assert_eq!(read(&dir, "a.txt"), "one\ntwo\n");
    }

    #[tokio::test]
    async fn deleting_a_file_is_refused_and_policy_sees_its_path() {
        let patch = "--- a/a.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n";
        assert_eq!(
            patch_write_relative_paths(patch),
            Some(vec![PathBuf::from("a.txt")])
        );
        let (dir, out) = patched(&[("a.txt", "a\n")], patch).await;
        assert!(matches!(out, ToolOutput::Error { .. }));
        assert_eq!(read(&dir, "a.txt"), "a\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_write_puts_back_the_files_written_before_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tmp");
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("mkdir");
        std::fs::write(dir.path().join("a.txt"), "a\n").expect("w");
        std::fs::write(locked.join("b.txt"), "b\n").expect("w");
        let mode = |m| std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(m));
        mode(0o555).expect("chmod");
        if std::fs::write(locked.join("probe"), "").is_ok() {
            return; // Running as root: permissions do not stop the write.
        }
        let patch = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+A\n\
                     --- a/locked/b.txt\n+++ b/locked/b.txt\n@@ -1 +1 @@\n-b\n+B\n";
        let out = PatchTool::new()
            .execute(json!({ "patch": patch }), &ctx(dir.path()))
            .await;
        mode(0o755).expect("chmod");
        let ToolOutput::Error { message, .. } = out else {
            panic!("expected error");
        };
        assert!(message.contains("No file was changed"), "{message}");
        assert_eq!(read(&dir, "a.txt"), "a\n");
    }

    #[test]
    fn files_that_could_not_be_restored_are_named_and_read_back() {
        let left = ["a.txt".to_owned(), "x\n\"y\".txt".to_owned()];
        let message = write_failure_message("b.txt", "disk full", &left);
        assert!(message.contains("write failed for b.txt: disk full"));
        assert_eq!(paths_left_changed(&message), left.map(PathBuf::from));
        let clean = write_failure_message("b.txt", "disk full", &[]);
        assert!(paths_left_changed(&clean).is_empty());
    }
}
