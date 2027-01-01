//! Guards for `git` commands run through the `shell` tool.
//!
//! Policies commonly allow prefixes such as `git log` or `git diff` as harmless reads. A few options
//! turn those commands into something else: `--output=<file>` writes any file the user can write,
//! `git grep -O<program>` starts a program, and `git diff --no-index` or `git blame --contents`
//! print files outside the repository. They are refused here, whatever the policy says.
//!
//! These are checks on known options, not a sandbox: an allowlist that admits `git` as a whole still
//! admits everything git can do, including aliases and hooks.

use std::path::Path;

use akmon_core::SandboxError;

use crate::context::ToolContext;

/// Subcommands whose purpose is to produce a file; every other one that accepts `--output` only
/// prints without it.
const FILE_PRODUCERS: &[&str] = &["archive", "format-patch"];

/// Subcommands that print the contents of files named as arguments.
const CONTENT_PRINTERS: &[&str] = &[
    "annotate",
    "blame",
    "cat-file",
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "grep",
    "log",
    "show",
    "whatchanged",
];

/// Options before the subcommand that take the next argument as their value.
const GLOBAL_VALUE_OPTIONS: &[&str] = &[
    "-C",
    "-c",
    "--attr-source",
    "--config-env",
    "--exec-path",
    "--git-dir",
    "--namespace",
    "--super-prefix",
    "--work-tree",
];

/// Splits a git command line into its subcommand and the arguments after it. `None` when `binary`
/// is not git or there is no subcommand.
fn subcommand<'a>(binary: &str, argv: &'a [String]) -> Option<(String, &'a [String])> {
    let stem = Path::new(binary).file_stem()?.to_str()?.to_lowercase();
    // `/usr/libexec/git-core/git-log` is `git log`.
    if let Some(sub) = stem.strip_prefix("git-") {
        return Some((sub.to_string(), argv));
    }
    if stem != "git" {
        return None;
    }
    let mut i = 0;
    while let Some(arg) = argv.get(i) {
        if !arg.starts_with('-') {
            return Some((arg.clone(), &argv[i + 1..]));
        }
        i += if GLOBAL_VALUE_OPTIONS.contains(&arg.as_str()) {
            2
        } else {
            1
        };
    }
    None
}

/// Why this command must not run, or `None` when it is not git or uses no refused option.
pub(crate) fn refuse(binary: &str, argv: &[String], ctx: &ToolContext) -> Option<String> {
    let (sub, args) = subcommand(binary, argv)?;
    // `--` does not end the scan: an option before it may take it as its value, after which git
    // still reads options. A file of that name can be written `./--output`.
    if !FILE_PRODUCERS.contains(&sub.as_str())
        && args
            .iter()
            .any(|a| a == "--output" || a.starts_with("--output="))
    {
        return Some("git option `--output` is not allowed: it writes a file".into());
    }
    if sub == "grep" && args.iter().any(|a| opens_pager(a)) {
        return Some("git grep `--open-files-in-pager` is not allowed: it runs a program".into());
    }
    if !CONTENT_PRINTERS.contains(&sub.as_str()) {
        return None;
    }
    if ctx.has_configured_policy() && args.iter().any(|a| is_abbreviation(a, "--no-index", 7)) {
        return Some(
            "git option `--no-index` is not allowed under a policy: it prints files without checking the read rules"
                .into(),
        );
    }
    args.iter().find_map(|arg| refuse_file(&sub, arg, ctx))
}

/// Whether `arg` is `option` or one of its unambiguous abbreviations of at least `min` characters.
fn is_abbreviation(arg: &str, option: &str, min: usize) -> bool {
    let name = arg.split_once('=').map_or(arg, |(name, _)| name);
    name.len() >= min && option.starts_with(name)
}

/// Whether a `git grep` argument is `-O`, alone, with a value, or bundled with other short flags.
fn opens_pager(arg: &str) -> bool {
    if arg.starts_with("--") {
        return is_abbreviation(arg, "--open-files-in-pager", 4);
    }
    let Some(flags) = arg.strip_prefix('-') else {
        return false;
    };
    // The rest of a bundle after one of these is its value.
    flags
        .chars()
        .take_while(|c| !matches!(c, 'e' | 'f' | 'm' | 'A' | 'B' | 'C'))
        .any(|c| c == 'O')
}

/// The file in `HEAD:.env` (a revision and a path) or in the pathspecs `:/.env` and `:(top).env`.
fn file_after_colon(arg: &str) -> Option<&str> {
    let (revision, file) = arg.split_once(':')?;
    if !revision.is_empty() {
        return Some(file);
    }
    if let Some((magic, file)) = file.strip_prefix('(').and_then(|m| m.split_once(')')) {
        return (!magic.contains("exclude")).then_some(file);
    }
    Some(file.trim_start_matches('/'))
}

/// Refuses an argument that names a file outside the workspace, or one whose reads policy denies.
fn refuse_file(sub: &str, arg: &str, ctx: &ToolContext) -> Option<String> {
    let path = if arg.starts_with('-') {
        // `git blame --contents=<file>`
        if !matches!(sub, "blame" | "annotate") {
            return None;
        }
        arg.split_once('=')?.1
    } else {
        arg
    };
    if path == "/dev/null" {
        return None;
    }
    let in_revision = file_after_colon(path);
    // `:/src` is a pathspec or a search, never an absolute path.
    let path = if path.starts_with(':') { "" } else { path };
    for path in [Some(path), in_revision].into_iter().flatten() {
        match ctx.resolve_path(path) {
            Err(SandboxError::PathEscape { .. }) => {
                return Some(format!("git {sub}: path is outside the workspace: {path}"));
            }
            _ if path.is_empty() => {}
            // Printing a directory prints what is in it: `secrets/**` covers any name below.
            Ok(resolved) if resolved.is_dir() => {
                if ctx.policy_read_rule_denies(&resolved.join("any")) {
                    return Some(format!("git {sub}: policy denies reading {path}"));
                }
            }
            // A file deleted from the work tree is still in the history, so a path that does not
            // resolve is checked as written. Anything else that is not a path is harmless here.
            resolved => {
                let denied = resolved.is_ok_and(|p| ctx.policy_denies_read(&p))
                    || ctx.policy_read_rule_denies(Path::new(path));
                if denied {
                    return Some(format!("git {sub}: policy denies reading {path}"));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn ctx(root: &Path, mode: akmon_core::PolicyEngineMode) -> ToolContext {
        ToolContext::new(
            akmon_core::Sandbox::new(root),
            Arc::new(akmon_core::PolicyEngine::new(mode)),
        )
    }

    fn refused(command: &str, ctx: &ToolContext) -> bool {
        let mut words = command.split_whitespace().map(str::to_string);
        let binary = words.next().expect("binary");
        refuse(&binary, &words.collect::<Vec<_>>(), ctx).is_some()
    }

    #[test]
    fn output_option_is_found_wherever_git_would_accept_it() {
        let dir = tempfile::tempdir().expect("tmp");
        let ctx = ctx(dir.path(), akmon_core::PolicyEngineMode::DenyAll);
        for command in [
            "git log --output=x",
            "git log --output x",
            "git diff --no-index --src-prefix -- --output=x a b",
            "git -c core.pager=cat -C . log --output=x",
            "git -c archive log --output=x",
            "git blame --output=x a",
            "git annotate --output=x a",
            "git shortlog --output=x HEAD",
            "git range-diff --output=x HEAD HEAD HEAD",
            "git rev-list --output=x HEAD",
            "git log format-patch --output=x",
            "/usr/bin/git log --output=x",
            "/usr/libexec/git-core/git-log --output=x",
            "git.exe log --output=x",
            "GIT log --output=x",
        ] {
            assert!(refused(command, &ctx), "{command}");
        }
        for command in [
            "git log -1",
            "git diff --output-indicator-new=+",
            "git archive --output=x.tar HEAD",
            "git format-patch --output=x HEAD",
            "echo --output=x",
            "git",
            "git --version",
        ] {
            assert!(!refused(command, &ctx), "{command}");
        }
    }

    #[test]
    fn grep_cannot_start_a_program() {
        let dir = tempfile::tempdir().expect("tmp");
        let ctx = ctx(dir.path(), akmon_core::PolicyEngineMode::DenyAll);
        for command in [
            "git grep -Otouch x",
            "git grep -O x",
            "git grep -nOtouch x",
            "git grep --open-files-in-pager=touch x",
            "git grep --op=touch x",
        ] {
            assert!(refused(command, &ctx), "{command}");
        }
        for command in [
            "git grep -n TODO",
            "git grep -eTODO",
            "git grep -o x",
            "git grep --or x",
        ] {
            assert!(!refused(command, &ctx), "{command}");
        }
    }

    #[test]
    fn files_outside_the_workspace_are_not_printed() {
        let outer = tempfile::tempdir().expect("tmp");
        std::fs::write(outer.path().join("secret"), "s").expect("write");
        let root = outer.path().join("repo");
        std::fs::create_dir(&root).expect("mkdir");
        std::fs::write(root.join("a"), "a").expect("write");
        let ctx = ctx(&root, akmon_core::PolicyEngineMode::DenyAll);
        let secret = outer.path().join("secret").display().to_string();
        for command in [
            format!("git diff --no-index /dev/null {secret}"),
            format!("git diff {secret} a"),
            "git diff --no-index ../secret a".to_string(),
            format!("git blame --contents={secret} a"),
            format!("git blame --contents {secret} a"),
        ] {
            assert!(refused(&command, &ctx), "{command}");
        }
        for command in [
            "git diff --no-index /dev/null a",
            "git diff main..topic -- a",
            "git log HEAD~2 a",
            "git show HEAD:a",
        ] {
            assert!(!refused(command, &ctx), "{command}");
        }
    }

    #[test]
    fn denied_files_are_not_printed_by_name() {
        let dir = tempfile::tempdir().expect("tmp");
        for name in [".env", "a"] {
            std::fs::write(dir.path().join(name), "x").expect("write");
        }
        std::fs::create_dir(dir.path().join("private")).expect("mkdir");
        let mut dev = akmon_core::built_in_policy_profile(akmon_core::PolicyProfileName::Dev);
        dev.filesystem.read.deny.push("private/**".into());
        let ctx = ctx(dir.path(), akmon_core::PolicyEngineMode::Configured(dev));
        for command in [
            "git diff --no-index /dev/null .env",
            "git diff --no-ind . src",
            "git log -p -- .env",
            "git log -p -- .env.deleted",
            "git show HEAD:.env",
            "git diff HEAD:.env HEAD:a",
            "git log -p -- :/.env",
            "git log -p -- :(top).env",
            "git log -p -- private",
        ] {
            assert!(refused(command, &ctx), "{command}");
        }
        for command in [
            "git log -p -- a",
            "git diff HEAD~1 HEAD",
            "git show HEAD:a",
            "git log --oneline .",
            "git log -p -- . :!.env",
            "git log -p -- . :(exclude).env",
            "git show :/fix",
            "git log -p -- :/src",
            "git status",
        ] {
            assert!(!refused(command, &ctx), "{command}");
        }
    }
}
