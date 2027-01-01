//! Applies configured read and write rules to the files a git command reaches.
//!
//! The session's policy check sees a git call as "read the repository" or "write the repository".
//! That is too coarse when rules deny individual files: a diff prints the contents of every changed
//! file, and `restore` or `stash pop` overwrites them. Under a configured policy the affected files
//! are listed first and each one is checked; denied files are excluded from contents, and a command
//! that would overwrite one is refused.

use std::path::{Path, PathBuf};

use crate::context::ToolContext;
use crate::git::{MAX_LOG_LINES, git_error, run_git_args, run_git_text};
use crate::git_args::{GitArgs, Role};
use crate::output::{ToolErrorCode, ToolOutput};

/// Denied files beyond this count make the command fail instead of overflowing the argument list.
const MAX_EXCLUDED: usize = 1000;
/// Denied names quoted in a refusal message.
const MAX_NAMED: usize = 5;

/// Flags for every command that prints file contents: never run a configured diff or textconv
/// program.
pub(crate) const SAFE_DIFF: [&str; 2] = ["--no-ext-diff", "--no-textconv"];

/// Converts string slices and owned strings into one argument vector.
pub(crate) fn argv(head: &[&str], tail: &[String]) -> Vec<String> {
    head.iter()
        .map(ToString::to_string)
        .chain(tail.iter().cloned())
        .collect()
}

/// `--` followed by literal pathspecs for `paths`; just `--` when there are none.
pub(crate) fn pathspecs(paths: &[String]) -> Vec<String> {
    std::iter::once("--".to_string())
        .chain(paths.iter().map(|p| format!(":(literal){p}")))
        .collect()
}

/// Repository-relative names printed by a `-z` listing.
async fn list_names(root: &Path, args: &[String]) -> Result<Vec<String>, ToolOutput> {
    let out = run_git_args(root, args)
        .await
        .map_err(|e| git_error(ToolErrorCode::SubprocessFailed, e))?;
    if !out.status.success() {
        return Err(git_error(
            ToolErrorCode::SubprocessFailed,
            format!(
                "git could not list affected files: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    out.stdout
        .split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| {
            // A lossy name could neither be checked nor excluded, so fail instead.
            std::str::from_utf8(n).map(str::to_string).map_err(|_| {
                git_error(
                    ToolErrorCode::PermissionDenied,
                    "a changed file has a non-UTF-8 name, which policy cannot evaluate".into(),
                )
            })
        })
        .collect()
}

async fn toplevel(root: &Path) -> Result<PathBuf, ToolOutput> {
    let text = run_git_text(
        root,
        &argv(&["rev-parse", "--show-toplevel"], &[]),
        "rev-parse",
    )
    .await?;
    Ok(PathBuf::from(text.trim_end_matches(['\n', '\r'])))
}

/// Pathspecs that keep denied files out of git's output.
pub(crate) struct Excludes {
    specs: Vec<String>,
}

impl Excludes {
    /// Number of files withheld.
    pub(crate) fn count(&self) -> usize {
        self.specs.len()
    }

    /// `--`, the requested paths, and the exclusions.
    pub(crate) fn pathspecs(&self, paths: &[String]) -> Vec<String> {
        let mut out = pathspecs(paths);
        out.extend(self.specs.iter().cloned());
        out
    }

    async fn for_names(
        ctx: &ToolContext,
        root: &Path,
        mut names: Vec<String>,
    ) -> Result<Self, ToolOutput> {
        let top = toplevel(root).await?;
        names.sort_unstable();
        names.dedup();
        names.retain(|n| ctx.policy_denies_read(&top.join(n)));
        if names.len() > MAX_EXCLUDED {
            return Err(git_error(
                ToolErrorCode::PermissionDenied,
                format!(
                    "policy denies reading {} of the affected files; narrow the command to allowed paths",
                    names.len()
                ),
            ));
        }
        Ok(Self {
            specs: names
                .into_iter()
                .map(|n| format!(":(top,exclude,literal){n}"))
                .collect(),
        })
    }
}

/// Exclusions for `git diff <sides>` limited to `paths`.
pub(crate) async fn diff_excludes(
    ctx: &ToolContext,
    root: &Path,
    sides: &[String],
    paths: &[String],
) -> Result<Excludes, ToolOutput> {
    if !ctx.has_configured_policy() {
        return Ok(Excludes { specs: Vec::new() });
    }
    let names = diff_names(root, sides, paths).await?;
    Excludes::for_names(ctx, root, names).await
}

async fn diff_names(
    root: &Path,
    sides: &[String],
    paths: &[String],
) -> Result<Vec<String>, ToolOutput> {
    let mut args = argv(&["diff", "--name-only", "-z", "--no-renames"], sides);
    args.extend(pathspecs(paths));
    list_names(root, &args).await
}

/// Exclusions covering every file touched by `commits`, against each of their parents.
pub(crate) async fn commit_excludes(
    ctx: &ToolContext,
    root: &Path,
    commits: &[String],
) -> Result<Excludes, ToolOutput> {
    if !ctx.has_configured_policy() {
        return Ok(Excludes { specs: Vec::new() });
    }
    let mut names = Vec::new();
    for commit in commits {
        let args = argv(
            &[
                "diff-tree",
                "-r",
                "-m",
                "--root",
                "--no-commit-id",
                "--name-only",
                "-z",
                "--no-renames",
            ],
            std::slice::from_ref(commit),
        );
        names.extend(list_names(root, &args).await?);
    }
    Excludes::for_names(ctx, root, names).await
}

/// `git log` with file contents under a configured policy.
///
/// Excluding files from a normal history walk would also drop commits and let `-n` reach older ones
/// whose files were never checked. So the commits are selected first, and exactly those are shown.
/// Returns the log text, the number of withheld files, and whether more commits were available.
pub(crate) async fn filtered_log(
    ctx: &ToolContext,
    root: &Path,
    args: &GitArgs,
) -> Result<(String, usize, bool), ToolOutput> {
    if args.has_role(Role::Graph) {
        return Err(git_error(
            ToolErrorCode::InvalidArgs,
            "git log --graph cannot be combined with file contents under the active policy".into(),
        ));
    }
    let mut select = argv(&["log", "--format=%H", "--no-patch"], &[]);
    select.extend(args.args_with(&[Role::Select, Role::Count, Role::Pickaxe]));
    if !args.has_role(Role::Count) {
        select.push(format!("--max-count={}", MAX_LOG_LINES + 1));
    }
    select.extend(pathspecs(&args.operands));
    let listed = run_git_text(root, &select, "log").await?;
    let mut commits: Vec<String> = listed.lines().map(str::to_string).collect();
    if commits
        .iter()
        .any(|c| c.is_empty() || !c.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(git_error(
            ToolErrorCode::SubprocessFailed,
            "git log: unexpected commit listing".into(),
        ));
    }
    let more = commits.len() > MAX_LOG_LINES;
    commits.truncate(MAX_LOG_LINES);
    if commits.is_empty() {
        return Ok((String::new(), 0, false));
    }

    let excludes = commit_excludes(ctx, root, &commits).await?;
    let mut show = argv(&["log", "--no-walk=unsorted"], &[]);
    show.extend(SAFE_DIFF.map(String::from));
    show.extend(args.args_with(&[Role::Pickaxe, Role::Format, Role::Patch]));
    show.extend(commits);
    show.extend(excludes.pathspecs(&args.operands));
    let text = run_git_text(root, &show, "log").await?;
    // The commits were chosen by content, so a count would disclose a match in a denied file.
    let (withheld, more) = if args.has(&["-S", "-G"]) {
        (0, false)
    } else {
        (excludes.count(), more)
    };
    Ok((text, withheld, more))
}

/// Work tree change a command is about to make.
pub(crate) enum Overwrite<'a> {
    /// `git restore`, optionally from a revision.
    Restore {
        source: Option<&'a str>,
        paths: &'a [String],
    },
    /// `git stash push`.
    StashPush {
        untracked: bool,
        paths: &'a [String],
    },
    /// `git stash pop` / `apply`.
    StashApply { stash: &'a str },
}

/// Refuses a command that would overwrite or remove a file whose writes policy denies.
pub(crate) async fn refuse_denied_writes(
    ctx: &ToolContext,
    root: &Path,
    change: Overwrite<'_>,
) -> Result<(), ToolOutput> {
    if !ctx.has_configured_policy() {
        return Ok(());
    }
    let names = match change {
        Overwrite::Restore { source, paths } => {
            let source: Vec<String> = source.map(str::to_string).into_iter().collect();
            diff_names(root, &source, paths).await?
        }
        Overwrite::StashPush { untracked, paths } => {
            let mut names = diff_names(root, &["HEAD".to_string()], paths).await?;
            if untracked {
                let mut args = argv(
                    &[
                        "ls-files",
                        "--others",
                        "--exclude-standard",
                        "--full-name",
                        "-z",
                    ],
                    &[],
                );
                args.extend(pathspecs(paths));
                names.extend(list_names(root, &args).await?);
            }
            names
        }
        Overwrite::StashApply { stash } => {
            let sides = [format!("{stash}^1"), stash.to_string()];
            let mut names = diff_names(root, &sides, &[]).await?;
            // The third parent holds untracked files and usually does not exist.
            let untracked = format!("{stash}^3");
            let probe = argv(
                &["rev-parse", "--verify", "--quiet"],
                std::slice::from_ref(&untracked),
            );
            let has_untracked = run_git_args(root, &probe)
                .await
                .map_err(|e| git_error(ToolErrorCode::SubprocessFailed, e))?
                .status
                .success();
            if has_untracked {
                let args = argv(
                    &["ls-tree", "-r", "--full-tree", "--name-only", "-z"],
                    &[untracked],
                );
                names.extend(list_names(root, &args).await?);
            }
            names
        }
    };
    let top = toplevel(root).await?;
    let mut denied: Vec<String> = names
        .into_iter()
        .filter(|n| ctx.policy_denies_write(&top.join(n)))
        .collect();
    if denied.is_empty() {
        return Ok(());
    }
    let total = denied.len();
    denied.truncate(MAX_NAMED);
    Err(git_error(
        ToolErrorCode::PermissionDenied,
        format!(
            "policy denies writing {total} file(s) this git command would change: {}",
            denied.join(", ")
        ),
    ))
}
