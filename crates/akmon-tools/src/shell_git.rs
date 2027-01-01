//! Guards for `git` commands run through the `shell` tool.
//!
//! Policies commonly allow prefixes such as `git log` or `git ls-remote` as harmless reads. A few
//! options turn those commands into something else: `--output=<file>` writes any file the user can
//! write, `git grep -O<program>` and `git ls-remote --upload-pack=<program>` start a program, and
//! `git diff --no-index` or `git blame --contents` print files outside the repository. They are
//! refused here, whatever the policy says. So are arguments that name a file policy denies reading.
//!
//! These are checks on known options and on names, not a sandbox. An allowlist that admits `git` as
//! a whole still admits everything git can do, including aliases and hooks. A command over the whole
//! tree (`git log -p`), a glob pathspec or an object id can still print a committed file that is
//! denied by name; the `git` tool filters those.

use std::path::{Component, Path, PathBuf};

use akmon_core::SandboxError;

use crate::context::ToolContext;

/// Subcommands whose purpose is to produce a file; every other one that accepts `--output` only
/// prints without it.
const FILE_PRODUCERS: &[&str] = &["archive", "format-patch"];

/// Subcommands that print the contents of files named as arguments. They may not be given a file
/// outside the workspace.
const CONTENT_PRINTERS: &[&str] = &[
    "annotate",
    "archive",
    "blame",
    "cat-file",
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "difftool",
    "fast-export",
    "format-patch",
    "grep",
    "interpret-trailers",
    "log",
    "merge-file",
    "range-diff",
    "reflog",
    "show",
    "stash",
    "whatchanged",
];

/// Subcommands that only use the name of a file given as an operand, never its contents.
const NAME_ONLY: &[&str] = &["check-attr", "check-ignore", "ls-files", "ls-tree", "rm"];

/// Short options whose value is a file that ends up in the output, an error message or a commit.
const FILE_FLAGS: &[(&str, char)] = &[
    ("annotate", 'S'),
    ("blame", 'S'),
    ("commit", 'F'),
    ("config", 'f'),
    ("grep", 'f'),
    ("merge", 'F'),
    ("notes", 'F'),
    ("tag", 'F'),
];

/// Long options whose value is text, never a file.
const TEXT_OPTIONS: &[&str] = &[
    "--author",
    "--committer",
    "--date",
    "--format",
    "--grep",
    "--message",
    "--pretty",
];

/// Subcommands that talk to another repository through a program named by an option.
const TRANSPORTS: &[&str] = &[
    "archive",
    "clone",
    "fetch",
    "fetch-pack",
    "ls-remote",
    "pull",
    "push",
    "send-pack",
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
    let sub = sub.as_str();
    // `--` does not end the scan: an option before it may take it as its value, after which git
    // still reads options. A file of that name can be written `./--output`.
    if !FILE_PRODUCERS.contains(&sub)
        && args
            .iter()
            .any(|a| a == "--output" || a.starts_with("--output="))
    {
        return Some("git option `--output` is not allowed: it writes a file".into());
    }
    if let Some(option) = args.iter().find(|a| starts_program(sub, a)) {
        return Some(format!(
            "git {sub} option `{option}` is not allowed: it can run a program"
        ));
    }
    if ctx.has_configured_policy() {
        let unchecked = args.iter().find(|a| {
            (CONTENT_PRINTERS.contains(&sub) && is_abbreviation(a, "--no-index", 7))
                || (sub == "grep" && is_abbreviation(a, "--untracked", 4))
        });
        if let Some(option) = unchecked {
            return Some(format!(
                "git option `{option}` is not allowed under a policy: it prints files without checking the read rules"
            ));
        }
    }
    if FILE_PRODUCERS.contains(&sub)
        && let Some(target) = output_targets(args).find(|t| is_outside(Path::new(t), ctx))
    {
        return Some(format!(
            "git {sub}: output is outside the workspace: {target}"
        ));
    }
    refuse_files(sub, args, ctx)
}

/// Whether `arg` makes `sub` start a program named on the command line.
fn starts_program(sub: &str, arg: &str) -> bool {
    match sub {
        "grep" => opens_pager(arg),
        "difftool" => {
            is_abbreviation(arg, "--extcmd", 5) || short_flags(arg, "t").any(|(c, _)| c == 'x')
        }
        _ if !TRANSPORTS.contains(&sub) => false,
        // A configuration value or a template directory with hooks names a program as well.
        "clone"
            if is_abbreviation(arg, "--config", 4)
                || is_abbreviation(arg, "--template", 4)
                || short_flags(arg, "obj").any(|(c, _)| matches!(c, 'u' | 'c')) =>
        {
            true
        }
        _ => ["--upload-pack", "--receive-pack", "--exec"]
            .iter()
            .any(|option| is_abbreviation(arg, option, 3)),
    }
}

/// The flags of a bundle such as `-nf<file>`, each with the text after it. Ends after a flag in
/// `takes_value`, because the rest is its value.
fn short_flags<'a>(
    arg: &'a str,
    takes_value: &'static str,
) -> impl Iterator<Item = (char, &'a str)> {
    let flags = match arg.strip_prefix('-') {
        Some(flags) if !flags.starts_with('-') => flags,
        _ => "",
    };
    let mut ended = false;
    flags.char_indices().map_while(move |(i, c)| {
        if ended {
            return None;
        }
        ended = takes_value.contains(c);
        Some((c, &flags[i + c.len_utf8()..]))
    })
}

/// Files and directories that `git archive` or `git format-patch` is told to write.
fn output_targets(args: &[String]) -> impl Iterator<Item = &str> {
    args.iter().enumerate().filter_map(|(i, arg)| {
        let next = args.get(i + 1).map(String::as_str);
        if is_abbreviation(arg, "--output-directory", 4) {
            return arg.split_once('=').map(|(_, value)| value).or(next);
        }
        let (_, value) = short_flags(arg, "o").find(|(c, _)| *c == 'o')?;
        if value.is_empty() { next } else { Some(value) }
    })
}

/// Whether `path`, or the closest directory above it that exists, is outside the workspace.
fn is_outside(path: &Path, ctx: &ToolContext) -> bool {
    let path = normalized(&ctx.primary_root().join(path));
    path.ancestors()
        .find_map(|dir| match ctx.resolve_path(dir) {
            Ok(_) => Some(false),
            Err(SandboxError::PathEscape { .. }) => Some(true),
            Err(_) => None,
        })
        .unwrap_or(true)
}

/// Whether `arg` is `option` or one of its unambiguous abbreviations of at least `min` characters.
fn is_abbreviation(arg: &str, option: &str, min: usize) -> bool {
    let name = arg.split_once('=').map_or(arg, |(name, _)| name);
    name.len() >= min && option.starts_with(name)
}

/// Whether a `git grep` argument is `-O`, alone, with a value, or bundled with other short flags.
fn opens_pager(arg: &str) -> bool {
    is_abbreviation(arg, "--open-files-in-pager", 4)
        || short_flags(arg, "efmABC").any(|(c, _)| c == 'O')
}

/// Whether the argument after `arg` is a file that git reads, whatever `sub` does with operands.
fn takes_file(sub: &str, arg: &str) -> bool {
    is_file_option(sub, arg) && !arg.contains('=')
        || short_flags(arg, "").any(|(c, rest)| rest.is_empty() && FILE_FLAGS.contains(&(sub, c)))
}

/// Whether `arg` is a long option of `sub` whose value is a file that git reads.
fn is_file_option(sub: &str, arg: &str) -> bool {
    is_abbreviation(arg, "--pathspec-from-file", 5)
        || (FILE_FLAGS.iter().any(|(s, _)| *s == sub) && is_abbreviation(arg, "--file", 4))
}

/// Refuses arguments that name a file outside the workspace, or one whose reads policy denies.
fn refuse_files(sub: &str, args: &[String], ctx: &ToolContext) -> Option<String> {
    let prints = CONTENT_PRINTERS.contains(&sub);
    let mut previous = "";
    for arg in args {
        let is_value = takes_file(sub, previous);
        previous = arg;
        let refused = if arg.starts_with("--") {
            // `git blame --contents=<file>`
            let Some((option, value)) = arg.split_once('=') else {
                continue;
            };
            if TEXT_OPTIONS.contains(&option) {
                continue;
            }
            refuse_file(sub, value, prints || is_file_option(sub, arg), ctx)
        } else if arg.len() > 1 && arg.starts_with('-') {
            // `git log -L1,9:<file>`, `git grep -nf<file>`
            short_flags(arg, "").find_map(|(flag, value)| {
                refuse_file(sub, value, FILE_FLAGS.contains(&(sub, flag)), ctx)
            })
        } else if is_value || !NAME_ONLY.contains(&sub) {
            refuse_file(sub, arg, prints || is_value, ctx)
        } else {
            None
        };
        if refused.is_some() {
            return refused;
        }
    }
    None
}

/// Whether `arg` is a pathspec that leaves files out, such as `:!.env`.
fn is_exclusion(arg: &str) -> bool {
    let Some(magic) = arg.strip_prefix(':') else {
        return false;
    };
    if let Some((magic, _)) = magic.strip_prefix('(').and_then(|m| m.split_once(')')) {
        return magic.split(',').any(|word| word == "exclude");
    }
    magic.trim_start_matches('/').starts_with(['!', '^'])
}

/// Whether `text` is a URL such as `https://host/path`, which names no file here.
fn is_url(text: &str) -> bool {
    text.split_once("://").is_some_and(|(scheme, _)| {
        !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_lowercase() || c == '+')
    })
}

/// Checks every file that `text` can name: itself, and what follows each colon as in `HEAD:.env`,
/// `:0:.env`, `HEAD^{/fix:x}:.env`, `1,9:.env`, `:/.env` and `:(top).env`.
fn refuse_file(sub: &str, text: &str, check_outside: bool, ctx: &ToolContext) -> Option<String> {
    if text.is_empty() || text == "/dev/null" || is_exclusion(text) || is_url(text) {
        return None;
    }
    // `:/src` is a pathspec or a search, never an absolute path.
    let whole = (!text.starts_with(':')).then_some(text);
    let after_colons = text.match_indices(':').flat_map(|(i, _)| {
        let file = &text[i + 1..];
        let file = match file.strip_prefix('(').and_then(|m| m.split_once(')')) {
            Some((_, file)) => file,
            None => file,
        };
        let from_root = file.trim_start_matches('/');
        // Absolute after the colon only in `-L<range>:<file>`.
        [Some(from_root), (from_root != file).then_some(file)]
            .into_iter()
            .flatten()
    });
    for path in whole.into_iter().chain(after_colons) {
        if path.is_empty() {
            continue;
        }
        let escapes = matches!(ctx.resolve_path(path), Err(SandboxError::PathEscape { .. }));
        if check_outside && escapes && (whole == Some(path) || !path.starts_with('/')) {
            return Some(format!("git {sub}: path is outside the workspace: {path}"));
        }
        if ctx.has_configured_policy() && is_denied(sub, path, ctx) {
            return Some(format!("git {sub}: policy denies reading {path}"));
        }
    }
    None
}

/// Whether policy denies reading `path`, as it exists now or as it is written.
fn is_denied(sub: &str, path: &str, ctx: &ToolContext) -> bool {
    // Printing a directory prints what is in it: `secrets/**` covers any name below.
    let denied_by_rule =
        |p: &Path| ctx.policy_read_rule_denies(p) || ctx.policy_read_rule_denies(&p.join("any"));
    if let Ok(resolved) = ctx.resolve_path(path) {
        let denied = if resolved.is_file() && CONTENT_PRINTERS.contains(&sub) {
            ctx.policy_denies_read(&resolved)
        } else {
            denied_by_rule(&resolved)
        };
        if denied {
            return true;
        }
    }
    // A file deleted from the work tree is still in the history, so the text is checked as well.
    // An argument that is not a path matches no rule.
    let written = normalized(Path::new(path));
    if written.as_os_str().is_empty() {
        return false;
    }
    denied_by_rule(&written)
        || below_workspace(&written, ctx).is_some_and(|inside| denied_by_rule(&inside))
}

/// `path` relative to the workspace when it is written relative to the top of a repository that
/// contains the workspace, as in `HEAD:workspace/.env`.
fn below_workspace(path: &Path, ctx: &ToolContext) -> Option<PathBuf> {
    let root = ctx.primary_root();
    let top = root.ancestors().find(|dir| dir.join(".git").exists())?;
    let prefix = root.strip_prefix(top).ok()?;
    if prefix.as_os_str().is_empty() {
        return None;
    }
    path.strip_prefix(prefix).ok().map(Path::to_path_buf)
}

/// Removes `.` and `dir/..` from a path without looking at the file system, as git does.
fn normalized(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(out.components().next_back(), Some(Component::Normal(_))) =>
            {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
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
    fn reading_commands_cannot_start_a_program() {
        let dir = tempfile::tempdir().expect("tmp");
        let ctx = ctx(dir.path(), akmon_core::PolicyEngineMode::DenyAll);
        for command in [
            "git grep -Otouch x",
            "git grep -O x",
            "git grep -nOtouch x",
            "git grep --open-files-in-pager=touch x",
            "git grep --op=touch x",
            "git ls-remote --upload-pack=./p .",
            "git ls-remote --upload-pack ./p .",
            "git ls-remote --u=./p .",
            "git ls-remote --exec=./p .",
            "git fetch --upload-pack=./p .",
            "git pull --upl ./p .",
            "git push --receive-pack=./p .",
            "git push --e=./p . HEAD:x",
            "git archive --remote=. --exec=./p HEAD",
            "git clone --upload-pack=./p . c",
            "git clone -u ./p . c",
            "git clone -nu./p . c",
            "git clone -c core.sshCommand=./p ssh://h/r c",
            "git clone --config=core.sshCommand=./p ssh://h/r c",
            "git clone --template=t . c",
            "git difftool -y -x ./p",
            "git difftool -yx./p",
            "git difftool --extcmd=./p",
        ] {
            assert!(refused(command, &ctx), "{command}");
        }
        for command in [
            "git grep -n TODO",
            "git grep -eTODO",
            "git grep -o x",
            "git grep --or x",
            "git ls-remote --exit-code --heads origin",
            "git fetch -u origin main",
            "git push -u origin main",
            "git push --recurse-submodules=check origin",
            "git pull --rebase origin",
            "git clone -b cu --depth=1 https://h/r c",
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
            format!("git blame -S{secret} a"),
            format!("git grep -nf{secret}"),
            format!("git grep -f {secret}"),
            format!("git config -f {secret} -l"),
            format!("git config --file={secret} -l"),
            format!("git commit -F {secret}"),
            format!("git add --pathspec-from-file={secret}"),
            format!("git interpret-trailers {secret}"),
            format!("git archive --add-file={secret} HEAD"),
            format!("git archive --output={secret}.new HEAD"),
            format!("git archive -o {secret}.new HEAD"),
            "git format-patch -o../new/dir HEAD".to_string(),
            "git format-patch --output-directory ../new HEAD".to_string(),
        ] {
            assert!(refused(&command, &ctx), "{command}");
        }
        for command in [
            "git diff --no-index /dev/null a",
            "git diff main..topic -- a",
            "git log HEAD~2 a",
            "git show HEAD:a",
            "git format-patch -o patches/new HEAD",
            "git archive -o new.tar HEAD",
            "git clone ../secret copy",
            "git worktree add ../secret",
            "git config core.editor ../secret",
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
            "git diff :0:.env :0:a",
            "git diff :a :0:.env",
            "git show :0:.env",
            "git show HEAD^{/fix:*}:.env",
            "git log -L1,1:.env",
            "git log -L 1,1:.env",
            "git log -L:main:.env",
            "git log -L /a:b/,+1:.env",
            "git show HEAD:./gone/../.env",
            "git log -p -- gone/../private/k",
            "git reflog -p -- .env",
            "git stash list -p -- .env",
            "git stash push -- .env",
            "git format-patch --stdout --root HEAD -- .env",
            "git archive HEAD .env",
            "git archive --add-file=.env HEAD",
            "git fast-export HEAD -- .env",
            "git range-diff a b -- .env",
            "git merge-file -p a a .env",
            "git interpret-trailers .env",
            "git config -f .env -l",
            "git config -f.env -l",
            "git config --blob=HEAD:.env -l",
            "git blame --ignore-revs-file=.env a",
            "git blame -S.env a",
            "git grep -f.env",
            "git grep --untracked SECRET",
            "git grep --unt SECRET",
            "git grep --no-ind SECRET",
            "git add -p .env",
            "git add --pathspec-from-file=.env",
            "git rm --pathspec-from-file=.env",
            "git rm --pathspec-from-file .env",
            "git checkout -p .env",
            "git commit --dry-run -v .env",
            "git tag -F .env t",
            "git log -p -- :(attr:exclude).env",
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
            "git log -p -- . :/!.env",
            "git log --grep=.env",
            "git log --format=%h:%s --since=12:00",
            "git log -10 --oneline",
            "git log -L1,1:a",
            "git reflog -5",
            "git stash list",
            "git rm --cached .env",
            "git check-ignore .env",
            "git ls-files -- .env",
            "git ls-remote https://host/private/k",
            "git push origin HEAD:main",
        ] {
            assert!(!refused(command, &ctx), "{command}");
        }
    }

    #[test]
    fn denied_files_are_found_when_the_workspace_is_below_the_repository_top() {
        let top = tempfile::tempdir().expect("tmp");
        let root = top.path().join("app");
        std::fs::create_dir_all(top.path().join(".git")).expect("mkdir");
        std::fs::create_dir_all(&root).expect("mkdir");
        let mut dev = akmon_core::built_in_policy_profile(akmon_core::PolicyProfileName::Dev);
        dev.filesystem.read.deny.push("private/**".into());
        let ctx = ctx(&root, akmon_core::PolicyEngineMode::Configured(dev));
        assert!(refused("git show HEAD:app/private/k", &ctx));
        assert!(refused("git show HEAD:./private/k", &ctx));
        assert!(!refused("git show HEAD:app/src/k", &ctx));
    }
}
