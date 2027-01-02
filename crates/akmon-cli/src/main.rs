//! Akmon CLI entry point: parses the command line and dispatches to one module per command.

mod active_policy;
mod agent_setup;
mod approval_prompt;
mod audit_cmd;
mod bundle_attest;
mod bundle_cmd;
mod bundle_keygen;
mod bundle_prove;
mod bundle_timestamp;
mod chat_cmd;
mod cli_args;
mod cli_project;
mod config_cmd;
mod diff_cmd;
mod display;
mod doctor_cmd;
mod evidence_cmd;
mod headless;
mod input_files;
mod inspect_cmd;
mod inspect_format;
mod inspect_report;
mod journal_errors;
mod otel_cmd;
mod policy_cmd;
mod project_root;
mod redact_cmd;
mod replay_cmd;
mod run_report;
mod seal_cmd;
mod session_transcript;
mod timestamp_proof;
mod tsa_client;
mod verify_cmd;

use std::process::ExitCode;

use crate::agent_setup::{exit_early_config_error, llm_connect_from_cli, load_user_global_config};
use crate::chat_cmd::run_chat;
use crate::cli_args::{Cli, Commands, OutputFormat};
use crate::inspect_cmd::run_inspect;
use crate::replay_cmd::run_replay;
use crate::verify_cmd::run_verify;
// Not used here: the command modules reach these through the crate root.
use crate::display::{format_iso_utc, truncate_hash};
use crate::project_root::find_git_project_root;

/// Whether the "no git repository found" sandbox notice is relevant for `command` (F-15).
///
/// Only paths that run the agent in a project sandbox (`chat`, the bare command, `init`) print it.
fn sandbox_warning_applies(command: Option<&Commands>) -> bool {
    matches!(command, None | Some(Commands::Chat | Commands::Init))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::from_process_args();

    // Trust-path commands never touch the project sandbox: dispatch them before resolving the
    // working directory, so offline verification prints no git/sandbox noise (F-15).
    match &cli.command {
        Some(Commands::Seal(seal_args)) => return seal_cmd::run_seal(seal_args),
        Some(Commands::Bundle(bundle_args)) => return bundle_cmd::run_bundle(bundle_args),
        Some(Commands::Otel(otel_args)) => return otel_cmd::run_otel(otel_args),
        Some(Commands::Verify {
            session_id,
            journal,
            format,
            verbose,
        }) => {
            return run_verify(*session_id, journal.clone(), *format, *verbose);
        }
        Some(Commands::Inspect {
            session_id,
            journal,
            format,
            verbose,
            resolve,
            binary,
        }) => {
            return run_inspect(
                *session_id,
                journal.clone(),
                *format,
                *verbose,
                *resolve,
                *binary,
            );
        }
        Some(Commands::Redact(args)) => {
            return redact_cmd::run_redact(
                args.session_id,
                args.output.clone(),
                args.object.clone(),
                args.reason.clone(),
                args.journal.clone(),
                args.format,
            );
        }
        Some(Commands::Diff(args)) => {
            return diff_cmd::run_diff(args.clone());
        }
        Some(Commands::Replay(args)) => {
            return run_replay(args.clone()).await;
        }
        Some(Commands::Audit(a)) => {
            return audit_cmd::run_audit(a.clone(), cli.output == OutputFormat::Json);
        }
        Some(Commands::Evidence(e)) => {
            return evidence_cmd::run_evidence(e.clone(), cli.output == OutputFormat::Json);
        }
        Some(Commands::Config(c)) => {
            return config_cmd::run_config(c.clone(), &cli).await;
        }
        Some(Commands::Doctor(d)) => {
            let global = load_user_global_config();
            let connect = llm_connect_from_cli(&cli, &global, cli.model.clone());
            return doctor_cmd::run_doctor(d.clone(), cli.output == OutputFormat::Json, &connect)
                .await;
        }
        _ => {}
    }

    let cwd = match std::env::current_dir() {
        Ok(p) => p,
        Err(e) => {
            exit_early_config_error(&cli, format!("cannot read current directory: {e}"), 2);
        }
    };

    let (project_root, has_git_root) = cli_project::resolve_sandbox_root(&cwd);
    if !has_git_root && sandbox_warning_applies(cli.command.as_ref()) {
        eprintln!("akmon: no git repository found.");
        eprintln!(
            "Using cwd as sandbox: {}",
            dunce::canonicalize(&project_root)
                .unwrap_or_else(|_| project_root.clone())
                .display()
        );
        eprintln!("Run git init to enable git features.");
    }

    match &cli.command {
        Some(Commands::Init) => {
            return cli_project::run_init(&cli, &project_root).await;
        }
        Some(Commands::New(args)) => {
            return cli_project::run_new(&cli, args, &cwd).await;
        }
        Some(Commands::Policy(p)) => {
            let global = load_user_global_config();
            return policy_cmd::run_policy(
                p.clone(),
                cli.output == OutputFormat::Json,
                &project_root,
                &cwd,
                &global,
                &policy_cmd::PolicyResolutionOptions {
                    profile: cli.policy_profile.map(Into::into),
                    pack_paths: cli.policy_pack.clone(),
                    override_path: cli.policy_override.clone(),
                },
                active_policy::auto_approval(&cli),
            );
        }
        // Dispatched above; listed so this match stays exhaustive.
        Some(
            Commands::Seal(_)
            | Commands::Bundle(_)
            | Commands::Otel(_)
            | Commands::Verify { .. }
            | Commands::Inspect { .. }
            | Commands::Redact(_)
            | Commands::Diff(_)
            | Commands::Replay(_)
            | Commands::Audit(_)
            | Commands::Evidence(_)
            | Commands::Config(_)
            | Commands::Doctor(_),
        ) => {}
        Some(Commands::Chat) | None => {}
    }

    match &cli.task {
        Some(task) => headless::run_headless(&cli, task, &project_root, has_git_root, &cwd).await,
        None => run_chat(&cli, &project_root, &cwd, has_git_root).await,
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[test]
    fn sandbox_notice_only_for_agent_paths() {
        assert!(sandbox_warning_applies(None));
        assert!(sandbox_warning_applies(Some(&Commands::Chat)));
        assert!(sandbox_warning_applies(Some(&Commands::Init)));
        let cli = Cli::try_parse_from(["akmon", "policy", "show-effective"]).expect("parse");
        assert!(!sandbox_warning_applies(cli.command.as_ref()));
        let cli = Cli::try_parse_from(["akmon", "verify", "550e8400-e29b-41d4-a716-446655440000"])
            .expect("parse");
        assert!(!sandbox_warning_applies(cli.command.as_ref()));
    }
}
