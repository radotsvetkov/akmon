# Git integration

The bundled agent can read git history and make commits, under your approval or a policy.

## What git-aware workflows unlock

- better change understanding (`diff`, `log`, `status`),
- safer review loops (small commits per step),
- easier rollback when automation goes wrong.

## Operation classes

| Class | Examples | Typical approval posture |
| --- | --- | --- |
| Read-only | `status`, `diff`, `log`, `show` | often auto-approved in `--yes` mode |
| Mutating | `add`, `commit`, `stash`, `restore`, branch operations | explicit confirmation or stricter policy |

## The `git` tool and git in the shell

Prefer the `git` tool. Under a configured policy it leaves out the contents of files that policy denies reading, in `diff`, `log`, `show` and `stash show`, and reports the number as `files_withheld_by_policy`. `restore` and the stash actions that change files are refused when they would change a write-denied file. The tool accepts a fixed list of flags and refuses the rest.

Git commands run through the `shell` tool get these checks:

- Always refused: `--output` (except for `archive` and `format-patch`, which may write inside the workspace); `--upload-pack`, `--receive-pack` and `--exec` on commands that talk to a remote; `git clone` with `-u`, `-c`, `--config` or `--template`; `git difftool -x` and `--extcmd`; `git grep -O`.
- Refused under a configured policy: a command that names a file policy denies reading, including `git add` and `git commit` of it, and `git grep --untracked`. `git rm`, `git check-ignore` and `git ls-files` still work.

These are checks on names and known options, not a sandbox. A whole-tree command such as `git log -p`, a glob or an object id can still print a committed file that is denied by name. A rule that allows all of `git` allows everything git can do. Git can start other programs through `-c` settings, aliases, hooks and `rebase --exec`, and those are not refused. Allow narrow prefixes such as `git log`, or use the `git` tool.

### Programs in the git configuration

A repository can name programs in its own git configuration (`.git/config`). `git clone` does not copy that file, but a project that you got as an archive or a copied folder brings its own. Since 3.1.3, calls of the `git` tool that only read (`status`, `diff`, `log`, `show`, `stash list`, and `branch` without arguments) do not run them:

- File system monitors, hooks, signature programs and content filters from the repository's own configuration are off. A file that uses such a filter, for example after `git lfs install --local`, can appear modified. The result says so in `notes`. Filters in your global git configuration still run.
- Uncommitted changes inside submodules and nested repositories are not checked, and the result says so in `notes`. New commits in a submodule are shown, also with `ignore = all`.
- Missing objects of a partial clone are not downloaded. Run the same git command yourself once to fetch them.

`add`, `commit`, `restore` and the other changing commands run filters and hooks as usual, after your approval or a policy rule. So does `--auto-commit`.

If `core.worktree` names a directory other than the project, every call of the tool is refused. The tool needs Git 2.26 or later.

## Auto-commit strategy

```bash
akmon --auto-commit --task "Fix clippy warnings file by file and verify after each change"
```

When used correctly, this creates small auditable commits that are easier to review and revert.

## Prompt patterns that work well

```text
Summarize git diff HEAD~1 in terms of behavior changes and test risk.
```

```text
Draft a Conventional Commit message for currently staged changes.
```

```text
Compare this branch to main and list missing tests.
```

## Recommended safety flow

1. ask for analysis (`status`, `diff`),
2. apply focused edits,
3. run verification commands,
4. commit only after green checks.

## Common mistakes and troubleshooting

- **Mistake:** one huge commit for many unrelated edits.
  - **Fix:** split by concern and verify each.
- **Mistake:** running destructive git commands without review.
  - **Fix:** keep interactive approval on for mutating commands.
- **Mistake:** trusting commit message generation without diff review.
  - **Fix:** always inspect final staged diff before commit.
