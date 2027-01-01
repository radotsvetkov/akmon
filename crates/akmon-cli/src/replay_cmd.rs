//! `akmon replay`: deterministic playback of a recorded session, human and JSON output.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use akmon_journal::{EventKind, ObjectStore, SessionGraph};
use akmon_query::{default_journal_dir, open_journal_read_only};

use akmon_bundle::{plain_or_quoted, sanitize_line};

use crate::bundle_cmd::shown;
use crate::cli_args::{ReplayArgs, ReplayFormat};
use crate::journal_errors;

fn resolve_replay_persist_journal_dir(
    persist: bool,
    persist_to: Option<PathBuf>,
    source_journal_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    if !persist {
        return Ok(None);
    }
    let persist_to =
        persist_to.ok_or("--persist requires --persist-to <path> (enforced at parse time)")?;
    // The source journal stays open for the whole replay and redb allows one handle per file,
    // so persisting into it would fail with an opaque lock error. Reject it as a usage error.
    if akmon_journal::same_journal_dir(&persist_to, source_journal_dir) {
        return Err(format!(
            "--persist-to {} is the source journal; persist the replay into a different directory",
            persist_to.display()
        ));
    }
    Ok(Some(persist_to))
}

const REPLAY_HUMAN_DIVERGENCE_CAP: usize = 10;

async fn run_replay_result(
    args: ReplayArgs,
    source_journal_dir: PathBuf,
    persist_journal_dir: Option<PathBuf>,
) -> Result<akmon_replay::ReplayReportV1, akmon_replay::ReplayInfraError> {
    // Journal directories are resolved by the caller so formatting/exit handling
    // can report infra failures before invoking engine wiring.
    let source = akmon_replay::load_source_session_from_journal(
        source_journal_dir.as_path(),
        args.session_id,
    )
    .map_err(|err| {
        akmon_replay::ReplayInfraError::from_replay_error(&err, Some(args.session_id.to_string()))
    })?;
    let config = akmon_replay::ReplayEngineConfig {
        mode: args.mode.into(),
        persist: args.persist,
        persist_journal_dir,
    };
    let engine = akmon_replay::ReplayEngine::new(source, config).map_err(|err| {
        akmon_replay::ReplayInfraError::from_replay_error(&err, Some(args.session_id.to_string()))
    })?;
    engine.run_to_report().await.map_err(|err| {
        akmon_replay::ReplayInfraError::from_replay_error(&err, Some(args.session_id.to_string()))
    })
}

fn render_replay_human_report(
    report: &akmon_replay::ReplayReportV1,
    persisted_journal_dir: Option<&Path>,
) -> String {
    let mut lines = vec![
        format!("replay: source session {}", report.source_session_id),
        format!("  mode: {}", report.mode),
        format!("  events compared: {}", report.events_compared),
        format!("  source events: {}", report.source_event_count),
        format!("  replay events: {}", report.replay_event_count),
        format!(
            "  primitive divergences: {}",
            report.primitive_divergence_count
        ),
        format!("  engine divergences: {}", report.engine_divergence_count),
        format!("  passed: {}", if report.passed { "yes" } else { "no" }),
    ];
    if let (Some(replay_session_id), Some(path)) =
        (report.replay_session_id.as_deref(), persisted_journal_dir)
    {
        lines.push(format!(
            "  persisted as: {replay_session_id} in {}",
            path.display()
        ));
    }
    if !report.passed {
        lines.push("  divergences:".to_owned());
        let shown = report.divergences.len().min(REPLAY_HUMAN_DIVERGENCE_CAP);
        for (idx, divergence) in report.divergences.iter().take(shown).enumerate() {
            let event = divergence
                .event_seq
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            lines.push(format!(
                "    [{}] event {event}: {:?}",
                idx + 1,
                divergence.kind
            ));
            lines.push(format!(
                "          expected: {}",
                plain_or_quoted(&divergence.expected, 1000)
            ));
            lines.push(format!(
                "          actual:   {}",
                plain_or_quoted(&divergence.actual, 1000)
            ));
        }
        if report.divergences.len() > REPLAY_HUMAN_DIVERGENCE_CAP {
            let remaining = report.divergences.len() - REPLAY_HUMAN_DIVERGENCE_CAP;
            lines.push(format!(
                "    ... (and {remaining} more; use --format json for full list)"
            ));
        }
    }
    lines.join("\n")
}

/// A journal held open by another process is `journal_locked` (with an operator hint), never
/// `journal_not_found` or a generic infrastructure error.
fn classify_replay_journal_lock(
    mut error: akmon_replay::ReplayInfraError,
) -> akmon_replay::ReplayInfraError {
    if journal_errors::is_journal_locked(&error.error) {
        error.category = journal_errors::JOURNAL_LOCKED.to_owned();
        error.error = journal_errors::with_journal_lock_hint(error.error);
    }
    error
}

fn render_replay_human_error(error: &akmon_replay::ReplayInfraError) -> String {
    match error.category.as_str() {
        "empty_source" => "akmon replay: source session has no events to replay".to_owned(),
        "no_matching_calls" => {
            "akmon replay: source session has no matching provider/tool calls to replay".to_owned()
        }
        "missing_tool_for_replay" => format!(
            "akmon replay: source session uses tool {} which cannot be replayed",
            shown(error.missing_tool_id.as_deref().unwrap_or("unknown"))
        ),
        "missing_provider_for_replay" => format!(
            "akmon replay: source session uses provider {} which cannot be replayed",
            shown(error.missing_provider_id.as_deref().unwrap_or("unknown"))
        ),
        "missing_source_object" => format!(
            "akmon replay: source session references missing object '{}'",
            error.missing_object_hash.as_deref().unwrap_or("<unknown>")
        ),
        "unsupported_provider_multiplicity" => {
            "akmon replay: multi-provider source sessions are not supported".to_owned()
        }
        _ => format!("akmon replay: {}", sanitize_line(&error.error)),
    }
}

fn print_replay_json_report(report: &akmon_replay::ReplayReportV1) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(report).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{}", akmon_bundle::escape_json_text(&json));
    Ok(())
}

fn print_replay_json_error(error: &akmon_replay::ReplayInfraError) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(error).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{}", akmon_bundle::escape_json_text(&json));
    Ok(())
}

/// Returns `true` if the session's `SessionStart` config object marks it as an OTEL import (F2).
///
/// Loads the session read-only, resolves the `SessionStart` event's `config_hash`, fetches those
/// bytes from the object store, and checks for `akmon_otel_config == true`. Any failure to resolve
/// (missing session, missing object, non-JSON config) returns `false` so the normal replay path —
/// with its own richer error reporting — still runs; this guard only ever *adds* a refusal, never
/// suppresses a legitimate error.
fn session_is_otel_import(journal_dir: &Path, session_id: uuid::Uuid) -> bool {
    let Ok(handle) = open_journal_read_only(journal_dir, session_id) else {
        return false;
    };
    let config_hash = {
        let graph = handle
            .graph
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(history) = graph.history() else {
            return false;
        };
        history.iter().find_map(|(_, event)| match &event.kind {
            EventKind::SessionStart { config_hash, .. } => Some(config_hash.clone()),
            _ => None,
        })
    };
    let Some(config_hash) = config_hash else {
        return false;
    };
    let Ok(Some(bytes)) = handle.store.get(&config_hash) else {
        return false;
    };
    matches!(
        serde_json::from_slice::<serde_json::Value>(bytes.as_ref())
            .ok()
            .as_ref()
            .and_then(|v| v.get("akmon_otel_config"))
            .and_then(serde_json::Value::as_bool),
        Some(true)
    )
}

pub(crate) async fn run_replay(args: ReplayArgs) -> ExitCode {
    let format = args.format;
    let source_journal_dir = match args.journal.clone() {
        Some(path) => path,
        None => match default_journal_dir() {
            Ok(path) => path,
            Err(err) => {
                let infra = akmon_replay::ReplayInfraError {
                    akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
                    error: format!("cannot resolve default journal directory: {err}"),
                    category: "journal_not_found".to_owned(),
                    source_session_id: Some(args.session_id.to_string()),
                    missing_provider_id: None,
                    missing_tool_id: None,
                    missing_object_hash: None,
                };
                return match format {
                    ReplayFormat::Json => match print_replay_json_error(&infra) {
                        Ok(()) => ExitCode::from(3),
                        Err(render_err) => {
                            eprintln!("akmon replay: failed to render JSON output: {render_err}");
                            ExitCode::from(3)
                        }
                    },
                    ReplayFormat::Human => {
                        eprintln!("{}", render_replay_human_error(&infra));
                        ExitCode::from(3)
                    }
                };
            }
        },
    };
    let persist_journal_dir = match resolve_replay_persist_journal_dir(
        args.persist,
        args.persist_to.clone(),
        source_journal_dir.as_path(),
    ) {
        Ok(dir) => dir,
        Err(msg) => {
            let infra = akmon_replay::ReplayInfraError {
                akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
                error: msg,
                category: "usage".to_owned(),
                source_session_id: Some(args.session_id.to_string()),
                missing_provider_id: None,
                missing_tool_id: None,
                missing_object_hash: None,
            };
            return match format {
                ReplayFormat::Json => match print_replay_json_error(&infra) {
                    Ok(()) => ExitCode::from(2),
                    Err(render_err) => {
                        eprintln!("akmon replay: failed to render JSON output: {render_err}");
                        ExitCode::from(2)
                    }
                },
                ReplayFormat::Human => {
                    eprintln!("{}", render_replay_human_error(&infra));
                    ExitCode::from(2)
                }
            };
        }
    };
    // Checked before the engine, which reports an unreadable journal as a malformed event.
    if let Err(err) = open_journal_read_only(source_journal_dir.as_path(), args.session_id) {
        let cause = err.to_string();
        let category = if journal_errors::is_session_missing(&cause) {
            "session_not_found"
        } else {
            journal_errors::journal_open_category(&cause).unwrap_or("journal_access")
        };
        let infra = akmon_replay::ReplayInfraError {
            akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
            error: journal_errors::describe_open_failure(
                &source_journal_dir,
                args.session_id,
                &cause,
            ),
            category: category.to_owned(),
            source_session_id: Some(args.session_id.to_string()),
            missing_provider_id: None,
            missing_tool_id: None,
            missing_object_hash: None,
        };
        match format {
            ReplayFormat::Json => {
                if let Err(render_err) = print_replay_json_error(&infra) {
                    eprintln!("akmon replay: failed to render JSON output: {render_err}");
                }
            }
            ReplayFormat::Human => eprintln!("{}", render_replay_human_error(&infra)),
        }
        return ExitCode::from(3);
    }
    // F2: imported OTEL sessions are evidence records, not replayable executions. Refuse before
    // entering the replay engine (which would otherwise error or silently mislead). Exit 2 (usage).
    if session_is_otel_import(source_journal_dir.as_path(), args.session_id) {
        let infra = akmon_replay::ReplayInfraError {
            akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
            error: "imported OTEL sessions are evidence records, not replayable executions; replay is unsupported for OTEL-imported sessions".to_owned(),
            category: "otel_import_not_replayable".to_owned(),
            source_session_id: Some(args.session_id.to_string()),
            missing_provider_id: None,
            missing_tool_id: None,
            missing_object_hash: None,
        };
        return match format {
            ReplayFormat::Json => match print_replay_json_error(&infra) {
                Ok(()) => ExitCode::from(2),
                Err(render_err) => {
                    eprintln!("akmon replay: failed to render JSON output: {render_err}");
                    ExitCode::from(2)
                }
            },
            ReplayFormat::Human => {
                eprintln!("akmon replay: {}", sanitize_line(&infra.error));
                ExitCode::from(2)
            }
        };
    }

    let result = run_replay_result(args, source_journal_dir, persist_journal_dir.clone())
        .await
        .map_err(classify_replay_journal_lock);
    match result {
        Ok(report) => match format {
            ReplayFormat::Json => match print_replay_json_report(&report) {
                Ok(()) => {
                    if report.passed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(err) => {
                    eprintln!("akmon replay: failed to render JSON output: {err}");
                    ExitCode::from(3)
                }
            },
            ReplayFormat::Human => {
                println!(
                    "{}",
                    render_replay_human_report(&report, persist_journal_dir.as_deref())
                );
                if report.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
        },
        Err(err) => match format {
            ReplayFormat::Json => match print_replay_json_error(&err) {
                Ok(()) => ExitCode::from(3),
                Err(render_err) => {
                    eprintln!("akmon replay: failed to render JSON output: {render_err}");
                    ExitCode::from(3)
                }
            },
            ReplayFormat::Human => {
                eprintln!("{}", render_replay_human_error(&err));
                ExitCode::from(3)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_replay_persist_dir_resolution_prefers_explicit_target() {
        let source = Path::new("/tmp/source-journal");
        let resolved = resolve_replay_persist_journal_dir(
            true,
            Some(PathBuf::from("/tmp/replay-journal")),
            source,
        )
        .expect("persist dir");
        assert_eq!(resolved, Some(PathBuf::from("/tmp/replay-journal")));
        let not_persisted = resolve_replay_persist_journal_dir(
            false,
            Some(PathBuf::from("/tmp/replay-journal")),
            source,
        )
        .expect("no persist");
        assert_eq!(not_persisted, None);
    }

    fn sample_replay_divergence(
        seq: Option<u64>,
        expected: &str,
        actual: &str,
    ) -> akmon_replay::ReplayDivergence {
        akmon_replay::ReplayDivergence {
            event_seq: seq,
            kind: akmon_replay::ReplayDivergenceKind::AssistantContentMismatch,
            expected: expected.to_owned(),
            actual: actual.to_owned(),
        }
    }

    fn sample_replay_report(
        passed: bool,
        replay_session_id: Option<&str>,
        divergences: Vec<akmon_replay::ReplayDivergence>,
    ) -> akmon_replay::ReplayReportV1 {
        akmon_replay::ReplayReportV1 {
            akmon_version: "0.0.0-test".to_owned(),
            agef_version: akmon_journal::AGEF_SPEC_VERSION.to_owned(),
            source_session_id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            source_head: "deadbeef".to_owned(),
            replay_session_id: replay_session_id.map(str::to_owned),
            mode: "default".to_owned(),
            events_compared: 14,
            source_event_count: 14,
            replay_event_count: 14,
            primitive_divergence_count: 0,
            engine_divergence_count: divergences.len() as u64,
            divergences,
            passed,
        }
    }

    #[test]
    fn t_format_human_passing_report() {
        let report = sample_replay_report(true, None, Vec::new());
        let out = render_replay_human_report(&report, None);
        assert!(out.contains("mode: default"));
        assert!(out.contains("events compared: 14"));
        assert!(out.contains("passed: yes"));
        assert!(!out.contains("\n  divergences:"));
    }

    #[test]
    fn t_format_human_failing_report_with_divergences() {
        let report = sample_replay_report(
            false,
            None,
            vec![
                sample_replay_divergence(Some(5), "exp-1", "act-1"),
                sample_replay_divergence(Some(7), "exp-2", "act-2"),
                sample_replay_divergence(Some(9), "exp-3", "act-3"),
            ],
        );
        let out = render_replay_human_report(&report, None);
        assert!(out.contains("passed: no"));
        assert!(out.contains("divergences:"));
        assert!(out.contains("[1] event 5:"));
        assert!(out.contains("[3] event 9:"));
        assert!(out.contains("expected: exp-1"));
        assert!(out.contains("actual:   act-3"));
    }

    #[test]
    fn t_format_human_truncates_divergences_at_cap() {
        let divergences = (0..15)
            .map(|i| sample_replay_divergence(Some(i), "e", "a"))
            .collect();
        let report = sample_replay_report(false, None, divergences);
        let out = render_replay_human_report(&report, None);
        assert!(out.contains("[10] event 9:"));
        assert!(!out.contains("[11] event 10:"));
        assert!(out.contains("(and 5 more; use --format json for full list)"));
    }

    #[test]
    fn t_format_human_persisted_session_id() {
        let report = sample_replay_report(
            true,
            Some("7c9a3f8b-1111-2222-3333-444455556666"),
            Vec::new(),
        );
        let out = render_replay_human_report(&report, Some(Path::new("/tmp/journal")));
        assert!(out.contains("persisted as: 7c9a3f8b-1111-2222-3333-444455556666 in /tmp/journal"));
    }

    #[test]
    fn t_format_human_no_persisted_session_id() {
        let report = sample_replay_report(true, None, Vec::new());
        let out = render_replay_human_report(&report, Some(Path::new("/tmp/journal")));
        assert!(!out.contains("persisted as:"));
    }

    #[test]
    fn t_format_json_success_serializes_report() {
        let report = sample_replay_report(true, None, Vec::new());
        let json = serde_json::to_string_pretty(&report).expect("serialize report");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse json");
        assert_eq!(
            parsed["source_session_id"],
            serde_json::Value::String("550e8400-e29b-41d4-a716-446655440000".to_owned())
        );
        assert_eq!(
            parsed["mode"],
            serde_json::Value::String("default".to_owned())
        );
        assert_eq!(parsed["passed"], serde_json::Value::Bool(true));
    }

    #[test]
    fn t_format_json_error_serializes_infra_error() {
        let error = akmon_replay::ReplayInfraError {
            akmon_version: "0.0.0-test".to_owned(),
            error: "boom".to_owned(),
            category: "session_run_failed".to_owned(),
            source_session_id: Some("550e8400-e29b-41d4-a716-446655440000".to_owned()),
            missing_provider_id: None,
            missing_tool_id: None,
            missing_object_hash: None,
        };
        let json = serde_json::to_string_pretty(&error).expect("serialize infra error");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse json");
        assert_eq!(
            parsed["category"],
            serde_json::Value::String("session_run_failed".to_owned())
        );
        assert_eq!(
            parsed["error"],
            serde_json::Value::String("boom".to_owned())
        );
    }

    #[test]
    fn t_format_human_error_for_each_category() {
        let categories = [
            "journal_not_found",
            "empty_source",
            "no_matching_calls",
            "missing_tool_for_replay",
            "missing_provider_for_replay",
            "missing_source_object",
            "unsupported_provider_multiplicity",
            "session_run_failed",
        ];
        for category in categories {
            let error = akmon_replay::ReplayInfraError {
                akmon_version: "0.0.0-test".to_owned(),
                error: "details".to_owned(),
                category: category.to_owned(),
                source_session_id: Some("550e8400-e29b-41d4-a716-446655440000".to_owned()),
                missing_provider_id: Some("provider-x".to_owned()),
                missing_tool_id: Some("tool-y".to_owned()),
                missing_object_hash: Some("hash-z".to_owned()),
            };
            let rendered = render_replay_human_error(&error);
            assert!(!rendered.trim().is_empty(), "category={category}");
            assert!(rendered.starts_with("akmon replay:"), "category={category}");
        }
    }
}
