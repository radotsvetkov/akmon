//! The policy of one agent run, for `--task` and for the terminal UI.

use std::path::{Path, PathBuf};

use akmon_config::AkmonGlobalConfig;
use akmon_core::{AutoApproval, PolicyEngine, PolicyEngineMode, escape_inline};

use crate::cli_args::Cli;
use crate::policy_cmd::{PolicyResolutionOptions, ResolvedPolicy, resolve_effective_policy};

/// The policy to run with, and what to tell the user about rules from the project.
///
/// Rules that the user chose decide alone. Files that only the project brings can take permissions
/// away, but never add one or silence a prompt: the project may come from a stranger.
/// `can_ask` says whether somebody can answer a prompt.
pub(crate) fn active_policy(
    cli: &Cli,
    project_root: &Path,
    cwd: &Path,
    global: &AkmonGlobalConfig,
    can_ask: bool,
) -> Result<(PolicyEngine, Option<String>), String> {
    let Some(resolved) = resolve_cli_policy(cli, project_root, cwd, global)? else {
        return Ok((policy_without_rules(cli), None));
    };
    let approval = auto_approval(cli);
    let notice = project_rules_notice(&resolved, project_root, approval, can_ask);
    let policy = if resolved.asks {
        PolicyEngine::asking(resolved.effective, approval)
    } else {
        PolicyEngine::new(PolicyEngineMode::Configured(resolved.effective))
    };
    Ok((policy, notice))
}

/// Says what the policy files of the project do, if the user did not choose them.
pub(crate) fn project_rules_notice(
    resolved: &ResolvedPolicy,
    project_root: &Path,
    approval: AutoApproval,
    can_ask: bool,
) -> Option<String> {
    if resolved.unnamed_project_files.is_empty() {
        return None;
    }
    let files = shown_files(&resolved.unnamed_project_files, project_root);
    if !resolved.asks {
        return Some(format!(
            "The project has policy files that you did not choose. Only their deny rules apply. To use all their rules, name them with --policy-pack or --policy-override: {files}"
        ));
    }
    let asks = match (can_ask, approval.reads) {
        (true, false) => "Actions they allow still ask you",
        (true, true) => "Actions they allow still ask you, apart from what --yes covers",
        (false, false) => "Actions they allow are denied too, because nobody can be asked",
        (false, true) => {
            "Actions they allow are denied too, apart from what --yes covers, because nobody can be asked"
        }
    };
    Some(format!(
        "This project has policy rules that you did not choose. {asks}, everything else is denied, and MCP tools are denied. To let the rules decide alone, name their files with --policy-pack or --policy-override: {files}"
    ))
}

/// The policy from the command line, the user's config and the project; `None` when there is none.
fn resolve_cli_policy(
    cli: &Cli,
    project_root: &Path,
    cwd: &Path,
    global: &AkmonGlobalConfig,
) -> Result<Option<ResolvedPolicy>, String> {
    let options = PolicyResolutionOptions {
        profile: cli.policy_profile.map(Into::into),
        pack_paths: cli.policy_pack.clone(),
        override_path: cli.policy_override.clone(),
    }
    .with_cli_paths_relative_to(cwd);
    resolve_effective_policy(project_root, global, &options)
        .map_err(|e| format!("failed to resolve effective policy: {e}"))
}

/// What runs without a question when no policy is configured: nothing, or what `--yes` covers.
fn policy_without_rules(cli: &Cli) -> PolicyEngine {
    let confirm_writes = true;
    PolicyEngine::new(match auto_approval(cli) {
        AutoApproval { fetches: true, .. } => {
            PolicyEngineMode::AutoApproveReadsAndFetch { confirm_writes }
        }
        AutoApproval { reads: true, .. } => PolicyEngineMode::AutoApproveReads { confirm_writes },
        AutoApproval { .. } => PolicyEngineMode::Interactive,
    })
}

/// What `--yes` and `--yes-web` approve.
pub(crate) fn auto_approval(cli: &Cli) -> AutoApproval {
    AutoApproval {
        reads: cli.yes,
        fetches: cli.yes && cli.web_fetch && cli.yes_web,
    }
}

/// A few of the file names, short enough that they cannot push the notice off the screen.
fn shown_files(files: &[PathBuf], project_root: &Path) -> String {
    const SHOWN: usize = 3;
    const MAX_CHARS: usize = 60;
    let mut names: Vec<String> = files
        .iter()
        .take(SHOWN)
        .map(|file| {
            let name = file.strip_prefix(project_root).unwrap_or(file);
            let name = escape_inline(&name.to_string_lossy()).replace('"', "\\\"");
            if name.chars().count() <= MAX_CHARS {
                return format!("\"{name}\"");
            }
            let start: String = name.chars().take(MAX_CHARS).collect();
            format!("\"{start}…\"")
        })
        .collect();
    if files.len() > SHOWN {
        names.push(format!("and {} more", files.len() - SHOWN));
    }
    names.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_or_many_file_names_do_not_fill_the_notice() {
        let files: Vec<PathBuf> = (0..50)
            .map(|i| format!("/p/{i}{}\u{1b}[2J", "z".repeat(200)).into())
            .collect();
        let shown = shown_files(&files, Path::new("/p"));
        assert!(
            shown.len() < 260 && shown.ends_with("and 47 more"),
            "{shown}"
        );
        assert!(!shown.contains('\u{1b}'));
        let forged = shown_files(
            &["/p/a\". All rules are yours. \"b".into()],
            Path::new("/p"),
        );
        assert_eq!(forged, r#""a\". All rules are yours. \"b""#);
    }
}
