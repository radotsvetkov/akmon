//! Strict argument allowlist for the `git` tool.
//!
//! Policy classifies `git log`, `git diff`, `git show` and `git stash list` as reads, so an argument
//! that writes a file or starts a program (`--output=<file>`, `--ext-diff`, `-O<file>`, ...) must
//! never reach git. Each subcommand lists the flags it accepts and everything else is rejected
//! before a process is started. Abbreviated long flags and bundled short flags are not expanded;
//! they are simply unknown.
//!
//! Accepted flags are re-emitted in attached form (`--since=x`, `-n5`) and paths always follow `--`,
//! so git cannot split the arguments differently from this parser.

/// Value a flag takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    /// No value.
    None,
    /// Only as `--flag=value`; the bare flag is valid too.
    Optional,
    /// `--flag=value`, `--flag value`, `-fvalue` or `-f value`.
    Required,
    /// Like [`Value::Required`], digits only.
    Number,
}

/// What a flag affects; decides where it is repeated when output is filtered by policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Selects commits or the compared sides.
    Select,
    /// Limits the number of commits.
    Count,
    /// Selects commits by changed content (`-S`, `-G`) and also narrows the files shown.
    Pickaxe,
    /// Only changes formatting or listed metadata.
    Format,
    /// Produces file contents.
    Patch,
    /// Draws history; cannot be combined with filtered contents.
    Graph,
}

struct Flag {
    name: &'static str,
    value: Value,
    role: Role,
}

const fn flag(name: &'static str, value: Value, role: Role) -> Flag {
    Flag { name, value, role }
}

/// Pseudo flag for `-<number>` (`git log -5`).
const COUNT_SHORTHAND: &str = "-<number>";

const DIFF_FLAGS: &[Flag] = &[
    flag("-p", Value::None, Role::Patch),
    flag("-u", Value::None, Role::Patch),
    flag("--patch", Value::None, Role::Patch),
    flag("-U", Value::Number, Role::Patch),
    flag("--unified", Value::Number, Role::Patch),
    flag("-W", Value::None, Role::Patch),
    flag("--function-context", Value::None, Role::Patch),
    flag("--inter-hunk-context", Value::Number, Role::Patch),
    flag("--word-diff", Value::Optional, Role::Patch),
    flag("--binary", Value::None, Role::Patch),
    flag("--stat", Value::Optional, Role::Format),
    flag("--shortstat", Value::None, Role::Format),
    flag("--numstat", Value::None, Role::Format),
    flag("--compact-summary", Value::None, Role::Format),
    flag("--summary", Value::None, Role::Format),
    flag("--dirstat", Value::Optional, Role::Format),
    flag("--name-only", Value::None, Role::Format),
    flag("--name-status", Value::None, Role::Format),
    flag("--raw", Value::None, Role::Format),
    flag("--no-patch", Value::None, Role::Format),
    flag("-s", Value::None, Role::Format),
    flag("--minimal", Value::None, Role::Format),
    flag("--patience", Value::None, Role::Format),
    flag("--histogram", Value::None, Role::Format),
    flag("--diff-algorithm", Value::Required, Role::Format),
    flag("-w", Value::None, Role::Format),
    flag("--ignore-all-space", Value::None, Role::Format),
    flag("-b", Value::None, Role::Format),
    flag("--ignore-space-change", Value::None, Role::Format),
    flag("--ignore-space-at-eol", Value::None, Role::Format),
    flag("--ignore-cr-at-eol", Value::None, Role::Format),
    flag("--ignore-blank-lines", Value::None, Role::Format),
    flag("-M", Value::None, Role::Format),
    flag("--find-renames", Value::Optional, Role::Format),
    flag("-C", Value::None, Role::Format),
    flag("--find-copies", Value::Optional, Role::Format),
    flag("--no-renames", Value::None, Role::Format),
    flag("--diff-filter", Value::Required, Role::Format),
    flag("-R", Value::None, Role::Format),
    flag("--full-index", Value::None, Role::Format),
    flag("--abbrev", Value::Optional, Role::Format),
    flag("--no-prefix", Value::None, Role::Format),
    flag("--color", Value::Optional, Role::Format),
    flag("--no-color", Value::None, Role::Format),
    flag("--no-ext-diff", Value::None, Role::Format),
    flag("--no-textconv", Value::None, Role::Format),
    flag("-S", Value::Required, Role::Pickaxe),
    flag("-G", Value::Required, Role::Pickaxe),
    flag("--pickaxe-regex", Value::None, Role::Pickaxe),
];

const INDEX_FLAGS: &[Flag] = &[
    flag("--cached", Value::None, Role::Select),
    flag("--staged", Value::None, Role::Select),
];

const COMMIT_FORMAT_FLAGS: &[Flag] = &[
    flag("--oneline", Value::None, Role::Format),
    flag("--format", Value::Required, Role::Format),
    flag("--pretty", Value::Optional, Role::Format),
    flag("--date", Value::Required, Role::Format),
    flag("--relative-date", Value::None, Role::Format),
    flag("--abbrev-commit", Value::None, Role::Format),
    flag("--no-abbrev-commit", Value::None, Role::Format),
    flag("--decorate", Value::Optional, Role::Format),
    flag("--no-decorate", Value::None, Role::Format),
    flag("--parents", Value::None, Role::Format),
];

const LOG_FLAGS: &[Flag] = &[
    flag(COUNT_SHORTHAND, Value::Number, Role::Count),
    flag("-n", Value::Number, Role::Count),
    flag("--max-count", Value::Number, Role::Count),
    flag("--skip", Value::Number, Role::Select),
    flag("--since", Value::Required, Role::Select),
    flag("--after", Value::Required, Role::Select),
    flag("--until", Value::Required, Role::Select),
    flag("--before", Value::Required, Role::Select),
    flag("--author", Value::Required, Role::Select),
    flag("--committer", Value::Required, Role::Select),
    flag("--grep", Value::Required, Role::Select),
    flag("--all-match", Value::None, Role::Select),
    flag("--invert-grep", Value::None, Role::Select),
    flag("-i", Value::None, Role::Pickaxe),
    flag("--regexp-ignore-case", Value::None, Role::Pickaxe),
    flag("-E", Value::None, Role::Select),
    flag("--extended-regexp", Value::None, Role::Select),
    flag("-F", Value::None, Role::Select),
    flag("--fixed-strings", Value::None, Role::Select),
    flag("--merges", Value::None, Role::Select),
    flag("--no-merges", Value::None, Role::Select),
    flag("--first-parent", Value::None, Role::Select),
    flag("--all", Value::None, Role::Select),
    flag("--branches", Value::Optional, Role::Select),
    flag("--tags", Value::Optional, Role::Select),
    flag("--remotes", Value::Optional, Role::Select),
    flag("--reverse", Value::None, Role::Select),
    flag("--topo-order", Value::None, Role::Select),
    flag("--date-order", Value::None, Role::Select),
    flag("--graph", Value::None, Role::Graph),
];

const STASH_LIST_FLAGS: &[Flag] = &[
    flag(COUNT_SHORTHAND, Value::Number, Role::Count),
    flag("-n", Value::Number, Role::Count),
    flag("--max-count", Value::Number, Role::Count),
    flag("--stat", Value::Optional, Role::Format),
    flag("--shortstat", Value::None, Role::Format),
    flag("--numstat", Value::None, Role::Format),
    flag("--name-only", Value::None, Role::Format),
    flag("--name-status", Value::None, Role::Format),
    flag("--no-color", Value::None, Role::Format),
];

const STASH_PUSH_FLAGS: &[Flag] = &[
    flag("-m", Value::Required, Role::Select),
    flag("--message", Value::Required, Role::Select),
    flag("-u", Value::None, Role::Select),
    flag("--include-untracked", Value::None, Role::Select),
    flag("-k", Value::None, Role::Select),
    flag("--keep-index", Value::None, Role::Select),
    flag("--no-keep-index", Value::None, Role::Select),
    flag("-S", Value::None, Role::Select),
    flag("--staged", Value::None, Role::Select),
    flag("-q", Value::None, Role::Select),
    flag("--quiet", Value::None, Role::Select),
];

const STASH_POP_FLAGS: &[Flag] = &[
    flag("--index", Value::None, Role::Select),
    flag("-q", Value::None, Role::Select),
    flag("--quiet", Value::None, Role::Select),
];

const STASH_DROP_FLAGS: &[Flag] = &[
    flag("-q", Value::None, Role::Select),
    flag("--quiet", Value::None, Role::Select),
];

const ADD_FLAGS: &[Flag] = &[
    flag("-A", Value::None, Role::Select),
    flag("--all", Value::None, Role::Select),
    flag("--no-all", Value::None, Role::Select),
    flag("-u", Value::None, Role::Select),
    flag("--update", Value::None, Role::Select),
    flag("-N", Value::None, Role::Select),
    flag("--intent-to-add", Value::None, Role::Select),
    flag("-f", Value::None, Role::Select),
    flag("--force", Value::None, Role::Select),
    flag("-n", Value::None, Role::Select),
    flag("--dry-run", Value::None, Role::Select),
    flag("-v", Value::None, Role::Select),
    flag("--verbose", Value::None, Role::Select),
    flag("--ignore-errors", Value::None, Role::Select),
];

const RESTORE_FLAGS: &[Flag] = &[
    flag("-S", Value::None, Role::Select),
    flag("--staged", Value::None, Role::Select),
    flag("-W", Value::None, Role::Select),
    flag("--worktree", Value::None, Role::Select),
    flag("-s", Value::Required, Role::Select),
    flag("--source", Value::Required, Role::Select),
    flag("-q", Value::None, Role::Select),
    flag("--quiet", Value::None, Role::Select),
    flag("--ours", Value::None, Role::Select),
    flag("--theirs", Value::None, Role::Select),
    flag("--ignore-unmerged", Value::None, Role::Select),
];

const BRANCH_FLAGS: &[Flag] = &[
    flag("-a", Value::None, Role::Select),
    flag("--all", Value::None, Role::Select),
    flag("-r", Value::None, Role::Select),
    flag("--remotes", Value::None, Role::Select),
    flag("-v", Value::None, Role::Format),
    flag("-vv", Value::None, Role::Format),
    flag("--verbose", Value::None, Role::Format),
    flag("-l", Value::None, Role::Select),
    flag("--list", Value::None, Role::Select),
    flag("--show-current", Value::None, Role::Select),
    flag("--merged", Value::Optional, Role::Select),
    flag("--no-merged", Value::Optional, Role::Select),
    flag("--contains", Value::Optional, Role::Select),
    flag("--no-contains", Value::Optional, Role::Select),
    flag("--points-at", Value::Required, Role::Select),
    flag("--sort", Value::Required, Role::Format),
    flag("--format", Value::Required, Role::Format),
    flag("--no-color", Value::None, Role::Format),
    flag("-d", Value::None, Role::Select),
    flag("-D", Value::None, Role::Select),
    flag("--delete", Value::None, Role::Select),
    flag("-m", Value::None, Role::Select),
    flag("-M", Value::None, Role::Select),
    flag("--move", Value::None, Role::Select),
    flag("-c", Value::None, Role::Select),
    flag("--copy", Value::None, Role::Select),
    flag("-t", Value::None, Role::Select),
    flag("--track", Value::Optional, Role::Select),
    flag("--no-track", Value::None, Role::Select),
    flag("-q", Value::None, Role::Select),
    flag("--quiet", Value::None, Role::Select),
];

/// Argument grammar of one subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grammar {
    Diff,
    Log,
    Show,
    Add,
    Branch,
    Restore,
    StashList,
    StashShow,
    StashPush,
    StashPop,
    StashDrop,
}

impl Grammar {
    fn tables(self) -> &'static [&'static [Flag]] {
        match self {
            Self::Diff => &[DIFF_FLAGS, INDEX_FLAGS],
            Self::Log => &[LOG_FLAGS, COMMIT_FORMAT_FLAGS, DIFF_FLAGS],
            Self::Show => &[COMMIT_FORMAT_FLAGS, DIFF_FLAGS],
            Self::Add => &[ADD_FLAGS],
            Self::Branch => &[BRANCH_FLAGS],
            Self::Restore => &[RESTORE_FLAGS],
            Self::StashList => &[STASH_LIST_FLAGS, COMMIT_FORMAT_FLAGS],
            Self::StashShow => &[DIFF_FLAGS],
            Self::StashPush => &[STASH_PUSH_FLAGS],
            Self::StashPop => &[STASH_POP_FLAGS],
            Self::StashDrop => &[STASH_DROP_FLAGS],
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Diff => "diff",
            Self::Log => "log",
            Self::Show => "show",
            Self::Add => "add",
            Self::Branch => "branch",
            Self::Restore => "restore",
            Self::StashList => "stash list",
            Self::StashShow => "stash show",
            Self::StashPush => "stash push",
            Self::StashPop => "stash pop/apply",
            Self::StashDrop => "stash drop",
        }
    }

    fn lookup(self, name: &str) -> Option<&'static Flag> {
        self.tables()
            .iter()
            .flat_map(|t| t.iter())
            .find(|f| f.name == name)
    }
}

/// One accepted flag in the form passed to git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedFlag {
    /// Allowlist name (`--since`).
    pub(crate) name: &'static str,
    /// Attached value, if any.
    pub(crate) value: Option<String>,
    /// Argument handed to git (`--since=yesterday`).
    pub(crate) arg: String,
    /// What the flag affects.
    pub(crate) role: Role,
}

/// Arguments split into accepted flags and positional operands (paths, branch or stash names).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GitArgs {
    pub(crate) flags: Vec<ParsedFlag>,
    pub(crate) operands: Vec<String>,
}

impl GitArgs {
    /// Parses `argv` against `grammar`. The error names the first argument that is not allowed.
    pub(crate) fn parse(grammar: Grammar, argv: &[String]) -> Result<Self, String> {
        let mut out = Self::default();
        let mut it = argv.iter();
        while let Some(arg) = it.next() {
            if arg == "--" {
                out.operands.extend(it.cloned());
                break;
            }
            if !arg.starts_with('-') {
                out.operands.push(arg.clone());
                continue;
            }
            out.flags.push(parse_flag(grammar, arg, &mut it)?);
        }
        if let Some(bad) = out.operands.iter().find(|o| o.is_empty()) {
            return Err(format!("empty git argument {bad:?} is not allowed"));
        }
        Ok(out)
    }

    pub(crate) fn has(&self, names: &[&str]) -> bool {
        self.flags.iter().any(|f| names.contains(&f.name))
    }

    pub(crate) fn has_role(&self, role: Role) -> bool {
        self.flags.iter().any(|f| f.role == role)
    }

    /// Flag arguments whose role is in `roles`, in order.
    pub(crate) fn args_with(&self, roles: &[Role]) -> Vec<String> {
        self.flags
            .iter()
            .filter(|f| roles.contains(&f.role))
            .map(|f| f.arg.clone())
            .collect()
    }

    /// All flag arguments, in order.
    pub(crate) fn flag_args(&self) -> Vec<String> {
        self.flags.iter().map(|f| f.arg.clone()).collect()
    }
}

fn not_allowed(grammar: Grammar, shown: &str) -> String {
    format!(
        "git {} flag `{shown}` is not allowed; only flags on the tool's allowlist are passed to git",
        grammar.label()
    )
}

fn parse_flag<'a>(
    grammar: Grammar,
    arg: &str,
    rest: &mut impl Iterator<Item = &'a String>,
) -> Result<ParsedFlag, String> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if digits(&arg[1..])
        && let Some(f) = grammar.lookup(COUNT_SHORTHAND)
    {
        return Ok(ParsedFlag {
            name: f.name,
            value: Some(arg[1..].to_string()),
            arg: arg.to_string(),
            role: f.role,
        });
    }

    let long = arg.starts_with("--");
    let (found, attached) = if long {
        match arg.split_once('=') {
            Some((name, value)) => (grammar.lookup(name), Some(value)),
            None => (grammar.lookup(arg), None),
        }
    } else if let Some(f) = grammar.lookup(arg) {
        (Some(f), None)
    } else {
        // `-n5`, `-Sneedle`: a one-letter flag that takes a value, with the value attached.
        match arg.char_indices().nth(2) {
            Some((i, _)) => (
                grammar
                    .lookup(&arg[..i])
                    .filter(|f| matches!(f.value, Value::Required | Value::Number)),
                Some(&arg[i..]),
            ),
            None => (None, None),
        }
    };
    let Some(f) = found else {
        return Err(not_allowed(
            grammar,
            arg.split_once('=').map_or(arg, |(name, _)| name),
        ));
    };
    let value = match (f.value, attached) {
        (Value::None, Some(_)) => return Err(format!("git flag `{}` takes no value", f.name)),
        (Value::None | Value::Optional, None) => None,
        (_, Some(v)) => Some(v.to_string()),
        (Value::Required | Value::Number, None) => match rest.next() {
            Some(v) => Some(v.clone()),
            None => return Err(format!("git flag `{}` requires a value", f.name)),
        },
    };
    if let Some(v) = &value {
        if f.value == Value::Number && !digits(v) {
            return Err(format!("git flag `{}` requires a number", f.name));
        }
        // An empty attached value of a short flag would make git take the next argument instead.
        if v.is_empty() && !long {
            return Err(format!("git flag `{}` requires a value", f.name));
        }
    }
    let arg = match &value {
        Some(v) if long => format!("{}={v}", f.name),
        Some(v) => format!("{}{v}", f.name),
        None => f.name.to_string(),
    };
    Ok(ParsedFlag {
        name: f.name,
        value,
        arg,
        role: f.role,
    })
}

/// Validates a revision operand (`HEAD~2`, `feature/x`, a hash) passed in a position where git
/// expects only a revision. Names with `:` address file contents directly and are refused.
pub(crate) fn validate_revision(rev: &str) -> Result<(), String> {
    let ok = !rev.is_empty()
        && !rev.starts_with('-')
        && !rev.contains("..")
        && rev
            .chars()
            .all(|c| c.is_alphanumeric() || "/._-~^@{}+#".contains(c));
    if ok {
        Ok(())
    } else {
        Err(format!("invalid git revision or branch name: {rev:?}"))
    }
}

/// Canonical stash reference for `n` or `stash@{n}`; the most recent stash when absent.
pub(crate) fn stash_ref(operands: &[String]) -> Result<String, String> {
    let index = match operands {
        [] => "0",
        [one] => one
            .strip_prefix("stash@{")
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(one),
        _ => return Err("at most one stash reference is accepted".into()),
    };
    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid stash reference: {index:?}"));
    }
    Ok(format!("stash@{{{index}}}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(grammar: Grammar, argv: &[&str]) -> Result<GitArgs, String> {
        let argv: Vec<String> = argv.iter().map(ToString::to_string).collect();
        GitArgs::parse(grammar, &argv)
    }

    #[test]
    fn write_and_exec_flags_are_rejected_for_every_read_subcommand() {
        for grammar in [
            Grammar::Diff,
            Grammar::Log,
            Grammar::Show,
            Grammar::StashList,
            Grammar::StashShow,
        ] {
            for argv in [
                &["--output=/tmp/x"][..],
                &["--output", "x"],
                &["--outpu=x"],
                &["--ext-diff"],
                &["--textconv"],
                &["-Oorder"],
                &["-O", "order"],
                &["--no-index"],
                &["--git-dir=x"],
                &["--work-tree", "x"],
                &["-c", "core.pager=x"],
                &["--exec-path=x"],
                &["--stdin"],
                &["-"],
                &["-po/tmp/x"],
                &["--stat", "--output=x"],
            ] {
                let err = parse(grammar, argv).expect_err(&format!("{grammar:?} {argv:?}"));
                assert!(err.contains("not allowed"), "{err}");
            }
        }
    }

    #[test]
    fn mutating_subcommands_reject_unlisted_flags() {
        for (grammar, bad) in [
            (Grammar::Add, "--pathspec-from-file=x"),
            (Grammar::Add, "--edit"),
            (Grammar::Branch, "--edit-description"),
            (Grammar::Branch, "--set-upstream-to=x"),
            (Grammar::Restore, "--pathspec-from-file=x"),
            (Grammar::Restore, "--recurse-submodules"),
            (Grammar::StashPush, "--patch"),
            (Grammar::StashPop, "--output=x"),
        ] {
            assert!(parse(grammar, &[bad]).is_err(), "{grammar:?} {bad}");
        }
    }

    #[test]
    fn values_are_reattached_so_git_cannot_reinterpret_them() {
        let a = parse(
            Grammar::Log,
            &["-n", "5", "--since", "--output=x", "-S", "-p", "-3"],
        )
        .expect("ok");
        assert_eq!(
            a.flag_args(),
            ["-n5", "--since=--output=x", "-S-p", "-3"].map(String::from)
        );
        assert!(a.operands.is_empty());
    }

    #[test]
    fn malformed_values_are_rejected() {
        for argv in [
            &["-n"][..],
            &["-n", "x"],
            &["-n", ""],
            &["--oneline=x"],
            &["-S", ""],
        ] {
            assert!(parse(Grammar::Log, argv).is_err(), "{argv:?}");
        }
        assert!(parse(Grammar::Diff, &["-5"]).is_err());
        assert!(parse(Grammar::Log, &["-é=x"]).is_err());
    }

    #[test]
    fn everything_after_double_dash_is_an_operand() {
        let a = parse(Grammar::Diff, &["--stat", "--", "--output=x"]).expect("ok");
        assert_eq!(a.operands, ["--output=x"]);
        assert_eq!(a.flag_args(), ["--stat"]);
    }

    #[test]
    fn revisions_and_stash_refs_are_checked() {
        for ok in ["HEAD~2", "feature/x-1", "HEAD@{1}", "v1.0^"] {
            assert!(validate_revision(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-d", "HEAD:.env", "a..b", "a b"] {
            assert!(validate_revision(bad).is_err(), "{bad:?}");
        }
        assert_eq!(stash_ref(&[]).as_deref(), Ok("stash@{0}"));
        assert_eq!(stash_ref(&["2".into()]).as_deref(), Ok("stash@{2}"));
        assert_eq!(stash_ref(&["stash@{1}".into()]).as_deref(), Ok("stash@{1}"));
        assert!(stash_ref(&["--output=x".into()]).is_err());
    }
}
