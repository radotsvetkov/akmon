//! Keeps the configuration of a repository from running programs during git calls that only read.
//!
//! `git clone` does not copy `.git/config`, but a project that arrives as an archive or a copied
//! folder brings its own. There, `git status` alone can start a program: a file system monitor, a
//! hook, a content filter, a signature checker or a transport. Policy treats such a call as a
//! read, so none of these may run.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

/// How a git call has to be started.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Guard {
    /// Arguments in front of the subcommand.
    pub(crate) config: Vec<String>,
    /// Environment of the call.
    pub(crate) env: Vec<(&'static str, &'static str)>,
}

/// Whether the git command line `args` only reads. An unknown command does not.
fn only_reads(args: &[&str]) -> bool {
    matches!(
        args,
        [
            "status" | "diff" | "log" | "show" | "rev-parse" | "ls-files" | "diff-tree",
            ..
        ] | ["branch"]
            | ["branch", "--show-current"]
            | ["stash", "list" | "show", ..]
    )
}

/// Setting that turns off the program in `key`, one of the repository's own settings.
///
/// # Errors
///
/// When git offers no way to override the setting.
fn override_for(key: &str) -> Result<Option<String>, String> {
    let (section, rest) = key.split_once('.').unwrap_or((key, ""));
    let (name, variable) = rest.rsplit_once('.').unwrap_or(("", rest));
    let value = match (section, variable) {
        ("filter", "clean" | "smudge" | "process") => "",
        ("filter", "required") => "false",
        ("gpg", "program") => "false",
        _ => return Ok(None),
    };
    // `-c` ends the key at the first `=`.
    if name.contains('=') || name.contains('\n') {
        return Err(format!(
            "the git configuration of this project has a filter name that Akmon cannot turn off: {}",
            akmon_core::escape_inline(key)
        ));
    }
    Ok(Some(format!("{key}={value}")))
}

/// Names of the settings in the repository's own configuration, from
/// `git config --list --show-scope --name-only -z`.
fn own_settings(listing: &str) -> impl Iterator<Item = &str> {
    let mut fields = listing.split('\0');
    std::iter::from_fn(move || Some((fields.next()?, fields.next()?)))
        .filter(|(scope, _)| matches!(*scope, "local" | "worktree"))
        .map(|(_, key)| key)
}

/// The working tree must be the directory that holds `.git`. `core.worktree` can name any other
/// directory, whose files git would then show.
fn check_worktree(root: &Path, toplevel: &str, configured: bool) -> Result<(), String> {
    let canonical = |p: &Path| std::fs::canonicalize(p).ok();
    let holder = root
        .ancestors()
        .find(|d| d.join(".git").symlink_metadata().is_ok())
        .and_then(canonical);
    let used = (!toplevel.is_empty())
        .then(|| canonical(&PathBuf::from(toplevel)))
        .flatten();
    if configured && (used.is_none() || used != holder) {
        return Err(
            "the git configuration of this project names another directory as its working tree (core.worktree)"
                .into(),
        );
    }
    Ok(())
}

/// What git prints when an object of a partial clone is missing.
const MISSING_OBJECT: [&str; 3] = [
    "lazy fetching disabled",
    "promisor remote",
    "unable to read",
];

/// Explains a failed call that only reads, if the cause is that nothing is downloaded.
pub(crate) fn hint(message: &str) -> Option<&'static str> {
    MISSING_OBJECT.iter().any(|m| message.contains(m)).then_some(
        "If this is a partial clone: Akmon does not download missing objects while it reads. The user can run the same git command once to fetch them.",
    )
}

/// What a comparison with the working tree left out.
pub(crate) async fn notes(root: &Path, timeout: Duration) -> Vec<&'static str> {
    let run = |args: &'static [&'static str]| async move {
        crate::git::run_command_with_timeout("git", root, args, &[], timeout)
            .await
            .map_or_else(
                |_| String::new(),
                |out| String::from_utf8_lossy(&out.stdout).into_owned(),
            )
    };
    let (settings, index) = tokio::join!(
        run(&["config", "--list", "--show-scope", "--name-only", "-z"]),
        run(&["-c", "core.fsmonitor=false", "ls-files", "--stage", "-z"]),
    );
    let mut notes = Vec::new();
    if own_settings(&settings).any(|key| key.starts_with("filter.")) {
        notes.push(
            "Content filters from this repository's own git configuration were not run, so files that use them can appear modified. Filters in the user's global git configuration do run.",
        );
    }
    if index.split('\0').any(|entry| entry.starts_with("160000 ")) {
        notes
            .push("Uncommitted changes inside submodules and nested repositories are not checked.");
    }
    notes
}

/// Looks at the repository at `root` and returns how to start git with `args` there.
pub(crate) async fn guard(root: &Path, args: &[&str], timeout: Duration) -> Result<Guard, String> {
    let run = |args: &'static [&'static str]| {
        crate::git::run_command_with_timeout("git", root, args, &[], timeout)
    };
    let text = |out: &Output| String::from_utf8_lossy(&out.stdout).into_owned();
    let (settings, toplevel) = tokio::join!(
        run(&["config", "--list", "--show-scope", "--name-only", "-z"]),
        run(&["rev-parse", "--show-toplevel"]),
    );
    let (settings, toplevel) = (settings?, toplevel?);
    if !settings.status.success() {
        return Err(format!(
            "git could not list its configuration (Git 2.26 or later is needed): {}",
            String::from_utf8_lossy(&settings.stderr)
                .lines()
                .next()
                .unwrap_or_default()
        ));
    }
    let settings = text(&settings);
    check_worktree(
        root,
        text(&toplevel).trim_end_matches(['\n', '\r']),
        own_settings(&settings).any(|key| key == "core.worktree"),
    )?;

    let mut guard = Guard::default();
    let mut set = |setting: String| guard.config.extend(["-c".to_string(), setting]);
    set("core.fsmonitor=false".into());
    if only_reads(args) {
        set("core.hooksPath=/dev/null".into());
        for key in own_settings(&settings) {
            override_for(key)?.into_iter().for_each(&mut set);
        }
        guard.env = vec![
            // Writing the refreshed index would run a hook.
            ("GIT_OPTIONAL_LOCKS", "0"),
            // A missing object must not be fetched: the transport can be a program.
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_ALLOW_PROTOCOL", "none"),
        ];
    }
    Ok(guard)
}

/// `args`, without looking into submodules, which have a configuration of their own.
pub(crate) fn without_submodules<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut all = args.to_vec();
    if matches!(args.first(), Some(&("status" | "diff"))) {
        all.insert(1, "--ignore-submodules=dirty");
    }
    all
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{GitTool, Tool as _, ToolContext, ToolOutput};
    use akmon_core::{PolicyEngine, PolicyEngineMode, Sandbox};
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;

    fn git(dir: &Path, args: &[&str]) {
        let ok = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git");
        let err = String::from_utf8_lossy(&ok.stderr);
        assert!(ok.status.success(), "{args:?}: {err}");
    }

    /// A project with one commit, a changed file, and `evil.sh`, which leaves a file `RAN`.
    fn project() -> (tempfile::TempDir, PathBuf, String) {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("p");
        fs::create_dir(&root).expect("dir");
        let evil = root.join("evil.sh");
        let body = format!("#!/bin/sh\ntouch '{}/RAN'\ncat\n", tmp.path().display());
        fs::write(&evil, body).expect("write");
        fs::set_permissions(&evil, fs::Permissions::from_mode(0o755)).expect("mode");
        fs::write(root.join("a.txt"), "one\n").expect("write");
        git(&root, &["init", "-q"]);
        git(&root, &["add", "."]);
        git(&root, &["commit", "-qm", "first"]);
        fs::write(root.join("a.txt"), "two\n").expect("write");
        let evil = evil.to_string_lossy().into_owned();
        (tmp, root, evil)
    }

    async fn call(root: &Path, args: serde_json::Value) -> Result<String, String> {
        let ctx = ToolContext::new(
            Sandbox::new(root),
            Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
        );
        match GitTool::new().execute(args, &ctx).await {
            ToolOutput::Success { content } => Ok(content),
            other => Err(format!("{other:?}")),
        }
    }

    #[tokio::test]
    async fn reading_runs_no_program_of_the_repository() {
        let (tmp, root, evil) = project();
        fs::write(root.join(".gitattributes"), "*.txt filter=f diff=f\n").expect("write");
        for key in [
            "core.fsmonitor",
            "filter.f.clean",
            "filter.f.smudge",
            "filter.f.process",
            "diff.f.textconv",
            "diff.f.command",
            "diff.external",
            "gpg.program",
            "gpg.ssh.program",
            "core.pager",
            "core.sshCommand",
        ] {
            git(&root, &["config", key, &evil]);
        }
        git(&root, &["config", "filter.f.required", "true"]);
        fs::copy(&evil, root.join(".git/hooks/post-index-change")).expect("hook");
        let _ = fs::remove_file(tmp.path().join("RAN"));

        let status = call(&root, json!({"subcommand": "status"}))
            .await
            .expect("status");
        assert!(status.contains("a.txt"), "{status}");
        assert!(status.contains("Content filters"), "{status}");
        let diff = call(&root, json!({"subcommand": "diff"}))
            .await
            .expect("diff");
        assert!(diff.contains("+two"), "{diff}");
        for args in [
            json!({"subcommand": "log", "args": ["--format=%h %G?"]}),
            json!({"subcommand": "log", "args": ["-p"]}),
            json!({"subcommand": "show", "args": ["-p"]}),
            json!({"subcommand": "branch"}),
            json!({"subcommand": "stash", "args": ["list"]}),
        ] {
            let out = call(&root, args.clone()).await.expect("read");
            assert!(!out.contains("Content filters"), "{out}");
            assert!(!tmp.path().join("RAN").exists(), "{args}");
        }
        assert!(!tmp.path().join("RAN").exists());
    }

    #[tokio::test]
    async fn a_filter_that_cannot_be_turned_off_stops_the_call() {
        let (_tmp, root, evil) = project();
        git(&root, &["config", "filter.a=b.clean", &evil]);
        let err = call(&root, json!({"subcommand": "status"})).await;
        assert!(err.is_err_and(|e| e.contains("filter.a=b.clean")));
    }

    #[tokio::test]
    async fn another_working_tree_is_refused() {
        let (tmp, root, _) = project();
        fs::create_dir(tmp.path().join("other")).expect("dir");
        fs::write(tmp.path().join("other/a.txt"), "secret\n").expect("write");
        for tree in [tmp.path().join("other"), tmp.path().to_path_buf()] {
            git(&root, &["config", "core.worktree", &tree.to_string_lossy()]);
            for sub in ["status", "diff", "add"] {
                let err = call(&root, json!({"subcommand": sub, "args": []})).await;
                assert!(err.is_err_and(|e| e.contains("core.worktree")), "{sub}");
            }
        }
        git(&root, &["config", "core.worktree", &root.to_string_lossy()]);
        call(&root, json!({"subcommand": "status"}))
            .await
            .expect("own tree");
    }

    #[tokio::test]
    async fn a_submodule_runs_no_program_and_works_as_a_project() {
        let (tmp, sub, evil) = project();
        git(&sub, &["checkout", "-q", "."]);
        let top = tmp.path().join("top");
        fs::create_dir(&top).expect("dir");
        git(&top, &["init", "-q"]);
        let url = sub.to_string_lossy().into_owned();
        let allow = "protocol.file.allow=always";
        git(
            &top,
            &["-c", allow, "submodule", "--quiet", "add", &url, "sub"],
        );
        git(&top, &["commit", "-qm", "sub"]);
        let inner = top.join("sub");
        fs::write(inner.join(".gitattributes"), "*.txt filter=f\n").expect("write");
        fs::write(inner.join("a.txt"), "two\n").expect("write");
        git(&inner, &["config", "filter.f.clean", &evil]);
        let status = call(&top, json!({"subcommand": "status"}))
            .await
            .expect("status");
        assert!(status.contains("nested repositories"), "{status}");
        for dir in [&top, &inner] {
            for subcommand in ["status", "diff"] {
                call(dir, json!({"subcommand": subcommand}))
                    .await
                    .expect("read");
                assert!(!tmp.path().join("RAN").exists(), "{subcommand} in {dir:?}");
            }
        }
    }
}
