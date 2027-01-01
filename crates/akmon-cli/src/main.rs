//! Akmon CLI — project discovery, optional `AKMON.md`, and headless `--task` runs.

mod audit_cmd;
mod bundle_attest;
mod bundle_cmd;
mod bundle_keygen;
mod bundle_prove;
mod cli_project;
mod config_cmd;
mod diff_cmd;
mod doctor_cmd;
mod evidence_cmd;
mod journal_errors;
mod otel_cmd;
mod policy_cmd;
mod redact_cmd;
mod seal_cmd;
mod session_index;
mod session_transcript;

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use akmon_bundle::{SentinelMarker, is_sentinel, try_parse_sentinel};
use akmon_config::AkmonGlobalConfig;
use akmon_core::{
    AgentConfig, AgentError, AgentEvent, AuditEvent, EvidenceArtifact, EvidenceAudit,
    EvidencePolicy, EvidenceToolCall, EvidenceTools, EvidenceVerification, InteractivePolicyReply,
    McpServerConfig, PolicyEngine, PolicyEngineMode, PolicyVerdict, REPLAY_HASH_ALGORITHM,
    ReplayMetadata, RunReliabilityMetrics, Sandbox, verify_audit_jsonl, write_audit_jsonl,
    write_evidence_json,
};
use akmon_journal::{EventKind, ObjectStore, SessionGraph};
use akmon_models::{
    LlmConnectConfig, LlmProvider, Message, MessageRole, ProviderError, ProviderResolutionTrace,
};
use akmon_query::{
    AgentSession, SessionRunExit, ToolCallSummary, default_journal_dir, open_journal_read_only,
    open_or_resume_default_journal_handle, write_handoff_file,
};
use akmon_tools::{
    ApplyPatchTool, AskFollowupTool, EditTool, GitTool, ListDirectoryTool, MemoryWriteTool,
    PatchTool, ReadFileTool, SearchTool, ShellTool, TodoWriteTool, WebFetchTool, WriteFileTool,
    discover_mcp_tools,
};
use akmon_tui::TuiLaunchConfig;
use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;
use tokio::sync::mpsc;

/// Returns true if `path` is an existing `.git` directory or gitdir file (worktrees).
fn git_working_tree_marker_present(git_path: &Path) -> bool {
    match std::fs::symlink_metadata(git_path) {
        Ok(m) => m.is_dir() || m.is_file(),
        Err(_) => false,
    }
}

/// At most this many directories are checked when walking upward for `.git` (current dir first).
const GIT_ROOT_MAX_DIR_CHECKS: usize = 5;

/// Walks upward from `root` for at most [`GIT_ROOT_MAX_DIR_CHECKS`] directories.
///
/// If the environment variable `AKMON_DEBUG_GIT` is set (any value), prints each directory checked
/// and whether a `.git` marker was found to stderr (for troubleshooting discovery).
fn walk_up_for_git_limited(mut root: PathBuf, max_dir_checks: usize) -> Option<PathBuf> {
    let debug_git = std::env::var_os("AKMON_DEBUG_GIT").is_some();
    for _ in 0..max_dir_checks {
        let git_path = root.join(".git");
        let found = git_working_tree_marker_present(&git_path);
        if debug_git {
            eprintln!(
                "akmon: debug git: dir={} git_marker_present={} .git_path={}",
                root.display(),
                found,
                git_path.display()
            );
        }
        if found {
            return Some(root);
        }
        root = root.parent()?.to_path_buf();
    }
    None
}

fn push_git_walk_start(candidates: &mut Vec<PathBuf>, p: PathBuf) {
    if !candidates.iter().any(|c| c == &p) {
        candidates.push(p);
    }
}

/// Walks upward from `start` looking for a `.git` file or directory, at most
/// [`GIT_ROOT_MAX_DIR_CHECKS`] levels per candidate start path. Returns the directory that
/// contains `.git`, or [`None`] if none is found within that depth.
///
/// Tries several starting paths (`dunce::canonicalize`, [`Path::canonicalize`], and the logical
/// absolute path from [`std::env::current_dir`]) so a repo is found when only one representation
/// resolves correctly.
pub(crate) fn find_git_project_root(start: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(c) = dunce::canonicalize(start) {
        push_git_walk_start(&mut candidates, c);
    }

    if let Ok(c) = start.canonicalize() {
        push_git_walk_start(&mut candidates, c);
    }

    let logical = if start.is_absolute() {
        start.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(start),
            Err(_) => start.to_path_buf(),
        }
    };
    push_git_walk_start(&mut candidates, logical);

    for root in candidates {
        if let Some(found) = walk_up_for_git_limited(root, GIT_ROOT_MAX_DIR_CHECKS) {
            return Some(found);
        }
    }
    None
}

/// Reads `AKMON.md` from `project_root` when the file exists.
///
/// Warns when the file is large: it is reinjected on every model call, so oversized files can
/// dominate input cost despite prompt caching.
const AKMON_MD_MAX_CHARS: usize = 2000;

fn load_akmon_md(project_root: &Path) -> std::io::Result<Option<String>> {
    let path = project_root.join("AKMON.md");
    if path.is_file() {
        let content = std::fs::read_to_string(path)?;
        if content.len() > AKMON_MD_MAX_CHARS {
            tracing::warn!(
                akmon_md_chars = content.len(),
                akmon_md_tokens_estimate = content.len() / 4,
                "AKMON.md is large; files over {} chars (~500+ tokens) add more cost than they save — consider trimming",
                AKMON_MD_MAX_CHARS
            );
        }
        Ok(Some(content))
    } else {
        Ok(None)
    }
}

/// How human-readable versus machine-readable the process should be on stdout.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    /// Stream assistant text and tool progress to the terminal (default).
    #[default]
    Text,
    /// Suppress streaming output; emit a single JSON object on stdout when the run finishes.
    Json,
}

/// Output format for `akmon verify`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum VerifyFormat {
    /// Human-readable summary and optional detail output.
    #[default]
    Human,
    /// Machine-readable JSON output for CI automation.
    Json,
}

/// Output format for `akmon inspect`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum InspectFormat {
    /// Human-readable summary and optional detail output.
    #[default]
    Human,
    /// Machine-readable JSON output for automation.
    Json,
}

/// Output format for `akmon replay` status messages.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum ReplayFormat {
    /// Human-readable status messages.
    #[default]
    Human,
    /// Machine-readable JSON status messages.
    Json,
}

/// Replay comparison mode for `akmon replay`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum ReplayModeArg {
    /// Semantic comparison mode.
    #[default]
    Default,
    /// Strict comparison mode.
    Strict,
}

impl From<ReplayModeArg> for akmon_replay::ReplayMode {
    fn from(value: ReplayModeArg) -> Self {
        match value {
            ReplayModeArg::Default => Self::Default,
            ReplayModeArg::Strict => Self::Strict,
        }
    }
}

/// Display mode for resolved binary object content in `akmon inspect`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum BinaryMode {
    /// Show binary metadata only (`<binary, N bytes, hash: ...>`).
    #[default]
    Meta,
    /// Show a truncated hexadecimal preview.
    Hex,
    /// Show a truncated base64 preview.
    Base64,
}

/// Stable JSON shape for `akmon verify --format json`.
#[derive(Debug, Serialize, serde::Deserialize)]
struct VerifyReportV1 {
    /// CLI crate version that produced this report.
    akmon_version: String,
    /// AGEF specification version implemented by the journal substrate.
    agef_version: String,
    /// Hyphenated session UUID.
    session_id: String,
    /// Resolved journal directory used for verification.
    journal_path: String,
    /// Number of events walked.
    events_checked: u32,
    /// Number of object references checked.
    objects_checked: u32,
    /// True when verification found no violations.
    passed: bool,
    /// Stable list of verification checks attempted.
    checks_performed: Vec<akmon_journal::VerifyCheck>,
    /// Flattened violations with stable categories.
    violations: Vec<VerifyViolation>,
}

/// One machine-readable verification violation.
#[derive(Debug, Serialize, serde::Deserialize)]
struct VerifyViolation {
    /// Stable category identifier.
    category: String,
    /// Event hash in hex when applicable.
    event_hash: Option<String>,
    /// Object hash in hex when applicable.
    object_hash: Option<String>,
    /// Human-readable explanation.
    message: String,
}

/// JSON shape emitted when verification cannot run (journal/session/infrastructure errors).
#[derive(Debug, Serialize, serde::Deserialize)]
struct VerifyError {
    /// CLI crate version that produced this error.
    akmon_version: String,
    /// Stable infrastructure error category.
    category: String,
    /// Human-readable error description.
    error: String,
}

/// Stable JSON shape for `akmon inspect --format json`.
#[derive(Debug, Serialize, serde::Deserialize)]
struct InspectReportV1 {
    /// CLI crate version that produced this report.
    akmon_version: String,
    /// AGEF specification version implemented by the journal substrate.
    agef_version: String,
    /// Hyphenated session UUID.
    session_id: String,
    /// Resolved journal directory used for inspection.
    journal_path: String,
    /// Session events in sequence order.
    events: Vec<InspectEvent>,
}

/// One inspected event in machine-readable format.
#[derive(Debug, Serialize, serde::Deserialize)]
struct InspectEvent {
    /// Monotonic per-session sequence.
    sequence: u64,
    /// Event content hash (hex).
    event_hash: String,
    /// Parent event hashes (hex).
    parent_hashes: Vec<String>,
    /// Event timestamp (ISO 8601 UTC).
    emitted_at: String,
    /// Kind-specific payload.
    kind: InspectEventKind,
}

/// Kind-specific event payload for `InspectEvent`.
#[derive(Debug, Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum InspectEventKind {
    /// Session start payload.
    SessionStart {
        cwd_hash: String,
        config_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_redacted_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_redacted_at: Option<String>,
    },
    /// User turn payload.
    UserTurn {
        prompt_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_redacted_at: Option<String>,
    },
    /// Provider call payload.
    ProviderCall {
        provider_id: String,
        attempts: Vec<InspectAttempt>,
        stream_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_redacted_at: Option<String>,
    },
    /// Tool call payload.
    ToolCall {
        tool_id: String,
        input_hash: String,
        output_hash: String,
        side_effects_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_redacted_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_redacted_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_redacted_at: Option<String>,
    },
    /// Retrieval call payload.
    RetrievalCall {
        index_id: String,
        query_hash: String,
        results_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_redacted_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_redacted_at: Option<String>,
    },
    /// Permission gate payload.
    PermissionGate {
        policy_id: String,
        decision: String,
        context_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_redacted_at: Option<String>,
    },
    /// Assistant turn payload.
    AssistantTurn {
        message_hash: String,
        tool_calls_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_redacted_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_redacted_at: Option<String>,
    },
    /// Session end payload.
    SessionEnd {
        summary_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_redaction_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_original_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_redacted_at: Option<String>,
    },
}

/// Provider attempt details for JSON inspect output.
#[derive(Debug, Serialize, serde::Deserialize)]
struct InspectAttempt {
    /// 1-indexed attempt number.
    attempt_number: u32,
    /// Attempt status.
    status: String,
    /// Attempt start timestamp (ISO 8601 UTC).
    started_at: String,
    /// Attempt end timestamp (ISO 8601 UTC).
    ended_at: String,
    /// Request payload hash.
    request_hash: String,
    /// Response payload hash when present.
    response_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_redacted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_redaction_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_original_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_original_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_redacted_at: Option<String>,
    /// Stream transcript hash when present.
    stream_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_redacted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_redaction_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_original_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_original_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_redacted_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_redacted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_redaction_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_original_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_original_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_redacted_at: Option<String>,
    /// Human-readable error message when present.
    error_message: Option<String>,
}

/// JSON shape emitted when inspect cannot read the session/journal.
#[derive(Debug, Serialize, serde::Deserialize)]
struct InspectError {
    /// CLI crate version that produced this error.
    akmon_version: String,
    /// Stable infrastructure error category.
    category: String,
    /// Human-readable error description.
    error: String,
}

fn verify_report_v1(
    session_id: uuid::Uuid,
    journal_path: &Path,
    report: &akmon_journal::VerificationReport,
) -> VerifyReportV1 {
    let mut violations = Vec::new();

    violations.extend(report.missing_objects.iter().map(|missing| {
        VerifyViolation {
            category: "missing_object".to_owned(),
            event_hash: missing
                .referenced_by_event
                .as_ref()
                .map(akmon_journal::Hash::to_hex),
            object_hash: Some(missing.object_hash.to_hex()),
            message: match missing.referenced_by_event.as_ref() {
                Some(event_hash) => {
                    format!(
                        "Object referenced by event {} not in store",
                        event_hash.to_hex()
                    )
                }
                None => "Object referenced but not in store".to_owned(),
            },
        }
    }));

    violations.extend(
        report
            .object_hash_mismatches
            .iter()
            .map(|hash| VerifyViolation {
                category: "object_hash_mismatch".to_owned(),
                event_hash: None,
                object_hash: Some(hash.to_hex()),
                message: "Object bytes do not match hash".to_owned(),
            }),
    );

    violations.extend(report.hash_mismatches.iter().map(|hash| VerifyViolation {
        category: "event_hash_mismatch".to_owned(),
        event_hash: Some(hash.to_hex()),
        object_hash: None,
        message: "Event hash does not match recomputed value".to_owned(),
    }));

    violations.extend(report.broken_parent_links.iter().map(
        |(event_hash, expected_parent_hash)| VerifyViolation {
            category: "parent_chain".to_owned(),
            event_hash: Some(event_hash.to_hex()),
            object_hash: None,
            message: format!(
                "Event parent does not match prior event hash (expected parent {})",
                expected_parent_hash.to_hex()
            ),
        },
    ));

    violations.extend(
        report
            .sequence_violations
            .iter()
            .map(|seq| VerifyViolation {
                category: "sequence".to_owned(),
                event_hash: None,
                object_hash: None,
                message: format!("Event sequence number incorrect: {seq}"),
            }),
    );

    if let Some((stored, computed)) = report.head_mismatch.as_ref() {
        violations.push(VerifyViolation {
            category: "head_mismatch".to_owned(),
            event_hash: None,
            object_hash: None,
            message: format!(
                "Stored head does not match terminal event hash (stored {}, terminal {})",
                stored.to_hex(),
                computed.to_hex()
            ),
        });
    }

    match report.session_end_count {
        0 => violations.push(VerifyViolation {
            category: "session_end_missing".to_owned(),
            event_hash: None,
            object_hash: None,
            message: "SessionEnd event is missing".to_owned(),
        }),
        n if n > 1 => violations.push(VerifyViolation {
            category: "session_end_duplicate".to_owned(),
            event_hash: None,
            object_hash: None,
            message: format!("SessionEnd appears multiple times (count={n})"),
        }),
        1 if !report.session_end_is_terminal => violations.push(VerifyViolation {
            category: "session_end_not_terminal".to_owned(),
            event_hash: None,
            object_hash: None,
            message: "SessionEnd is not the terminal event".to_owned(),
        }),
        _ => {}
    }

    let journal_path =
        dunce::canonicalize(journal_path).unwrap_or_else(|_| journal_path.to_path_buf());
    VerifyReportV1 {
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        agef_version: akmon_journal::AGEF_SPEC_VERSION.to_owned(),
        session_id: session_id.to_string(),
        journal_path: journal_path.display().to_string(),
        events_checked: u32::try_from(report.events_checked).unwrap_or(u32::MAX),
        objects_checked: u32::try_from(report.objects_checked).unwrap_or(u32::MAX),
        passed: report.is_clean(),
        checks_performed: report.checks_performed.clone(),
        violations,
    }
}

fn verify_check_name(check: akmon_journal::VerifyCheck) -> &'static str {
    match check {
        akmon_journal::VerifyCheck::ParentChain => "parent chain",
        akmon_journal::VerifyCheck::Sequence => "sequence",
        akmon_journal::VerifyCheck::EventHashRecompute => "event hash recompute",
        akmon_journal::VerifyCheck::ObjectPresence => "object presence",
        akmon_journal::VerifyCheck::ObjectByteRehash => "object byte re-hash",
        akmon_journal::VerifyCheck::HeadConsistency => "head consistency",
        akmon_journal::VerifyCheck::SessionEndInvariants => "SessionEnd invariants",
    }
}

fn inspect_attempt_status_name(status: &akmon_journal::AttemptStatus) -> String {
    match status {
        akmon_journal::AttemptStatus::Success => "success".to_owned(),
        akmon_journal::AttemptStatus::RateLimited => "rate_limited".to_owned(),
        akmon_journal::AttemptStatus::NetworkError => "network_error".to_owned(),
        akmon_journal::AttemptStatus::ServerError => "server_error".to_owned(),
        akmon_journal::AttemptStatus::ClientError => "client_error".to_owned(),
        akmon_journal::AttemptStatus::Cancelled => "cancelled".to_owned(),
        akmon_journal::AttemptStatus::Other(other) => format!("other:{other}"),
    }
}

enum ContentClass {
    Text(String),
    Binary(usize),
    Empty,
}

enum ResolvedContentClass {
    Text(String, usize),
    Binary(usize),
    Empty,
    Sentinel(SentinelMarker, usize),
}

#[derive(Clone, Default)]
struct ResolvedContent {
    text: Option<String>,
    size: Option<u64>,
    redacted: Option<bool>,
    redaction_reason: Option<String>,
    original_hash: Option<String>,
    original_size: Option<u64>,
    redacted_at: Option<String>,
}

fn resolve_object<S: ObjectStore>(store: &S, hash: &akmon_journal::Hash) -> Option<Vec<u8>> {
    store
        .get(hash)
        .ok()
        .and_then(|bytes| bytes.map(|b| b.to_vec()))
}

fn classify_content(bytes: &[u8]) -> ContentClass {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.is_empty() => ContentClass::Text(text.to_owned()),
        Ok(_) => ContentClass::Empty,
        Err(_) => ContentClass::Binary(bytes.len()),
    }
}

fn classify_resolved(bytes: &[u8]) -> ResolvedContentClass {
    if is_sentinel(bytes)
        && let Ok(Some(marker)) = try_parse_sentinel(bytes)
    {
        return ResolvedContentClass::Sentinel(marker, bytes.len());
    }
    match classify_content(bytes) {
        ContentClass::Text(text) => ResolvedContentClass::Text(text, bytes.len()),
        ContentClass::Binary(size) => ResolvedContentClass::Binary(size),
        ContentClass::Empty => ResolvedContentClass::Empty,
    }
}

fn resolved_content<S: ObjectStore>(
    store: &S,
    hash: &akmon_journal::Hash,
    resolve: bool,
) -> ResolvedContent {
    if !resolve {
        return ResolvedContent::default();
    }
    let Some(bytes) = resolve_object(store, hash) else {
        return ResolvedContent::default();
    };
    match classify_resolved(&bytes) {
        ResolvedContentClass::Text(text, size) => ResolvedContent {
            text: Some(text),
            size: Some(u64::try_from(size).unwrap_or(u64::MAX)),
            ..ResolvedContent::default()
        },
        ResolvedContentClass::Binary(size) => ResolvedContent {
            text: None,
            size: Some(u64::try_from(size).unwrap_or(u64::MAX)),
            ..ResolvedContent::default()
        },
        ResolvedContentClass::Empty => ResolvedContent {
            text: None,
            size: Some(0),
            ..ResolvedContent::default()
        },
        ResolvedContentClass::Sentinel(marker, size) => ResolvedContent {
            text: None,
            size: Some(u64::try_from(size).unwrap_or(u64::MAX)),
            redacted: Some(true),
            redaction_reason: Some(marker.reason),
            original_hash: Some(marker.original_hash),
            original_size: Some(marker.original_size),
            redacted_at: Some(marker.redacted_at),
        },
    }
}

fn inspect_event_kind<S: ObjectStore>(
    kind: &akmon_journal::EventKind,
    store: &S,
    resolve: bool,
) -> InspectEventKind {
    match kind {
        akmon_journal::EventKind::SessionStart {
            cwd_hash,
            config_hash,
        } => {
            let cwd = resolved_content(store, cwd_hash, resolve);
            let config = resolved_content(store, config_hash, resolve);
            InspectEventKind::SessionStart {
                cwd_hash: cwd_hash.to_hex(),
                config_hash: config_hash.to_hex(),
                cwd_text: cwd.text,
                cwd_size: cwd.size,
                cwd_redacted: cwd.redacted,
                cwd_redaction_reason: cwd.redaction_reason,
                cwd_original_hash: cwd.original_hash,
                cwd_original_size: cwd.original_size,
                cwd_redacted_at: cwd.redacted_at,
                config_text: config.text,
                config_size: config.size,
                config_redacted: config.redacted,
                config_redaction_reason: config.redaction_reason,
                config_original_hash: config.original_hash,
                config_original_size: config.original_size,
                config_redacted_at: config.redacted_at,
            }
        }
        akmon_journal::EventKind::UserTurn { prompt_hash } => {
            let prompt = resolved_content(store, prompt_hash, resolve);
            InspectEventKind::UserTurn {
                prompt_hash: prompt_hash.to_hex(),
                prompt_text: prompt.text,
                prompt_size: prompt.size,
                prompt_redacted: prompt.redacted,
                prompt_redaction_reason: prompt.redaction_reason,
                prompt_original_hash: prompt.original_hash,
                prompt_original_size: prompt.original_size,
                prompt_redacted_at: prompt.redacted_at,
            }
        }
        akmon_journal::EventKind::ProviderCall {
            provider_id,
            attempts,
            stream_hash,
        } => {
            let stream_resolved = stream_hash
                .as_ref()
                .map(|h| resolved_content(store, h, resolve))
                .unwrap_or_default();
            InspectEventKind::ProviderCall {
                provider_id: provider_id.clone(),
                attempts: attempts
                    .iter()
                    .map(|attempt| {
                        let request = resolved_content(store, &attempt.request_hash, resolve);
                        let response = attempt
                            .response_hash
                            .as_ref()
                            .map(|h| resolved_content(store, h, resolve))
                            .unwrap_or_default();
                        let stream = attempt
                            .stream_hash
                            .as_ref()
                            .map(|h| resolved_content(store, h, resolve))
                            .unwrap_or_default();
                        InspectAttempt {
                            attempt_number: attempt.attempt_number,
                            status: inspect_attempt_status_name(&attempt.status),
                            started_at: format_iso_utc(
                                attempt.started_at.unix_timestamp(),
                                attempt.started_at.nanosecond(),
                            ),
                            ended_at: format_iso_utc(
                                attempt.ended_at.unix_timestamp(),
                                attempt.ended_at.nanosecond(),
                            ),
                            request_hash: attempt.request_hash.to_hex(),
                            request_text: request.text,
                            request_size: request.size,
                            request_redacted: request.redacted,
                            request_redaction_reason: request.redaction_reason,
                            request_original_hash: request.original_hash,
                            request_original_size: request.original_size,
                            request_redacted_at: request.redacted_at,
                            response_hash: attempt
                                .response_hash
                                .as_ref()
                                .map(akmon_journal::Hash::to_hex),
                            response_text: response.text,
                            response_size: response.size,
                            response_redacted: response.redacted,
                            response_redaction_reason: response.redaction_reason,
                            response_original_hash: response.original_hash,
                            response_original_size: response.original_size,
                            response_redacted_at: response.redacted_at,
                            stream_hash: attempt
                                .stream_hash
                                .as_ref()
                                .map(akmon_journal::Hash::to_hex),
                            stream_text: stream.text,
                            stream_size: stream.size,
                            stream_redacted: stream.redacted,
                            stream_redaction_reason: stream.redaction_reason,
                            stream_original_hash: stream.original_hash,
                            stream_original_size: stream.original_size,
                            stream_redacted_at: stream.redacted_at,
                            error_message: attempt.error_message.clone(),
                        }
                    })
                    .collect(),
                stream_hash: stream_hash.as_ref().map(akmon_journal::Hash::to_hex),
                stream_text: stream_resolved.text,
                stream_size: stream_resolved.size,
                stream_redacted: stream_resolved.redacted,
                stream_redaction_reason: stream_resolved.redaction_reason,
                stream_original_hash: stream_resolved.original_hash,
                stream_original_size: stream_resolved.original_size,
                stream_redacted_at: stream_resolved.redacted_at,
            }
        }
        akmon_journal::EventKind::ToolCall {
            tool_id,
            input_hash,
            output_hash,
            side_effects_hash,
        } => {
            let input = resolved_content(store, input_hash, resolve);
            let output = resolved_content(store, output_hash, resolve);
            let side_effects = side_effects_hash
                .as_ref()
                .map(|h| resolved_content(store, h, resolve))
                .unwrap_or_default();
            InspectEventKind::ToolCall {
                tool_id: tool_id.clone(),
                input_hash: input_hash.to_hex(),
                output_hash: output_hash.to_hex(),
                side_effects_hash: side_effects_hash.as_ref().map(akmon_journal::Hash::to_hex),
                input_text: input.text,
                input_size: input.size,
                input_redacted: input.redacted,
                input_redaction_reason: input.redaction_reason,
                input_original_hash: input.original_hash,
                input_original_size: input.original_size,
                input_redacted_at: input.redacted_at,
                output_text: output.text,
                output_size: output.size,
                output_redacted: output.redacted,
                output_redaction_reason: output.redaction_reason,
                output_original_hash: output.original_hash,
                output_original_size: output.original_size,
                output_redacted_at: output.redacted_at,
                side_effects_text: side_effects.text,
                side_effects_size: side_effects.size,
                side_effects_redacted: side_effects.redacted,
                side_effects_redaction_reason: side_effects.redaction_reason,
                side_effects_original_hash: side_effects.original_hash,
                side_effects_original_size: side_effects.original_size,
                side_effects_redacted_at: side_effects.redacted_at,
            }
        }
        akmon_journal::EventKind::RetrievalCall {
            index_id,
            query_hash,
            results_hash,
        } => {
            let query = resolved_content(store, query_hash, resolve);
            let results = resolved_content(store, results_hash, resolve);
            InspectEventKind::RetrievalCall {
                index_id: index_id.clone(),
                query_hash: query_hash.to_hex(),
                results_hash: results_hash.to_hex(),
                query_text: query.text,
                query_size: query.size,
                query_redacted: query.redacted,
                query_redaction_reason: query.redaction_reason,
                query_original_hash: query.original_hash,
                query_original_size: query.original_size,
                query_redacted_at: query.redacted_at,
                results_text: results.text,
                results_size: results.size,
                results_redacted: results.redacted,
                results_redaction_reason: results.redaction_reason,
                results_original_hash: results.original_hash,
                results_original_size: results.original_size,
                results_redacted_at: results.redacted_at,
            }
        }
        akmon_journal::EventKind::PermissionGate {
            policy_id,
            decision,
            context_hash,
        } => {
            let context = resolved_content(store, context_hash, resolve);
            InspectEventKind::PermissionGate {
                policy_id: policy_id.clone(),
                decision: decision.clone(),
                context_hash: context_hash.to_hex(),
                context_text: context.text,
                context_size: context.size,
                context_redacted: context.redacted,
                context_redaction_reason: context.redaction_reason,
                context_original_hash: context.original_hash,
                context_original_size: context.original_size,
                context_redacted_at: context.redacted_at,
            }
        }
        akmon_journal::EventKind::AssistantTurn {
            message_hash,
            tool_calls_hash,
        } => {
            let message = resolved_content(store, message_hash, resolve);
            let tool_calls = tool_calls_hash
                .as_ref()
                .map(|h| resolved_content(store, h, resolve))
                .unwrap_or_default();
            InspectEventKind::AssistantTurn {
                message_hash: message_hash.to_hex(),
                tool_calls_hash: tool_calls_hash.as_ref().map(akmon_journal::Hash::to_hex),
                message_text: message.text,
                message_size: message.size,
                message_redacted: message.redacted,
                message_redaction_reason: message.redaction_reason,
                message_original_hash: message.original_hash,
                message_original_size: message.original_size,
                message_redacted_at: message.redacted_at,
                tool_calls_text: tool_calls.text,
                tool_calls_size: tool_calls.size,
                tool_calls_redacted: tool_calls.redacted,
                tool_calls_redaction_reason: tool_calls.redaction_reason,
                tool_calls_original_hash: tool_calls.original_hash,
                tool_calls_original_size: tool_calls.original_size,
                tool_calls_redacted_at: tool_calls.redacted_at,
            }
        }
        akmon_journal::EventKind::SessionEnd { summary_hash } => {
            let summary = summary_hash
                .as_ref()
                .map(|h| resolved_content(store, h, resolve))
                .unwrap_or_default();
            InspectEventKind::SessionEnd {
                summary_hash: summary_hash.as_ref().map(akmon_journal::Hash::to_hex),
                summary_text: summary.text,
                summary_size: summary.size,
                summary_redacted: summary.redacted,
                summary_redaction_reason: summary.redaction_reason,
                summary_original_hash: summary.original_hash,
                summary_original_size: summary.original_size,
                summary_redacted_at: summary.redacted_at,
            }
        }
    }
}

fn inspect_report_v1<S: ObjectStore>(
    session_id: uuid::Uuid,
    journal_path: &Path,
    store: &S,
    resolve: bool,
    history: &[(akmon_journal::Hash, akmon_journal::Event)],
) -> InspectReportV1 {
    let journal_path =
        dunce::canonicalize(journal_path).unwrap_or_else(|_| journal_path.to_path_buf());
    let events = history
        .iter()
        .map(|(hash, event)| InspectEvent {
            sequence: event.sequence,
            event_hash: hash.to_hex(),
            parent_hashes: event
                .parents
                .iter()
                .map(akmon_journal::Hash::to_hex)
                .collect(),
            emitted_at: format_iso_utc(
                event.emitted_at.unix_timestamp(),
                event.emitted_at.nanosecond(),
            ),
            kind: inspect_event_kind(&event.kind, store, resolve),
        })
        .collect();
    InspectReportV1 {
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        agef_version: akmon_journal::AGEF_SPEC_VERSION.to_owned(),
        session_id: session_id.to_string(),
        journal_path: journal_path.display().to_string(),
        events,
    }
}

fn print_inspect_json_report(report: &InspectReportV1) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(report).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{json}");
    Ok(())
}

fn print_inspect_json_error(category: &'static str, error: String) -> std::io::Result<()> {
    let body = InspectError {
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        category: category.to_owned(),
        error,
    };
    let json =
        serde_json::to_string_pretty(&body).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{json}");
    Ok(())
}

fn inspect_error_category(error: &str) -> &'static str {
    let lower = error.to_ascii_lowercase();
    if lower.contains("session not found") {
        "session_not_found"
    } else if let Some(category) = journal_errors::journal_open_category(error) {
        category
    } else if lower.contains("history") {
        "history_read_error"
    } else {
        "inspect_infrastructure_error"
    }
}

fn print_verify_json_report(report: &VerifyReportV1) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(report).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{json}");
    Ok(())
}

fn print_verify_json_error(category: &'static str, error: String) -> std::io::Result<()> {
    let body = VerifyError {
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        category: category.to_owned(),
        error,
    };
    let json =
        serde_json::to_string_pretty(&body).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{json}");
    Ok(())
}

fn verify_error_category(error: &str) -> &'static str {
    let lower = error.to_ascii_lowercase();
    if lower.contains("session not found") {
        "session_not_found"
    } else if let Some(category) = journal_errors::journal_open_category(error) {
        category
    } else if lower.contains("hash algorithm mismatch") {
        "hash_algorithm_mismatch"
    } else {
        "verify_infrastructure_error"
    }
}

/// Aggregated token counters for `--output json` (Anthropic cache fields are zero when unused).
#[derive(Debug, Serialize)]
struct RunUsageSummary {
    /// Sum of provider `input_tokens` across completions in this run.
    total_input_tokens: u32,
    /// Sum of `cache_read_input_tokens` (prompt-cache hits) when the backend reports them.
    total_cache_read_tokens: u32,
    /// Sum of `output_tokens` across completions in this run.
    total_output_tokens: u32,
}

/// Why a headless run stopped (JSON `--output json`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)] // Interrupted reserved for future signal handling
enum ExitReason {
    Completed,
    MaxTurns,
    BudgetLimit,
    Error,
    Interrupted,
}

/// Resolved run summary for `--output json` (stable field names for automation).
#[derive(Debug, Serialize)]
struct RunReport {
    /// Session identifier ([`AgentConfig::session_id`] as hyphenated `Uuid`).
    session_id: String,
    /// Journal session of the planning run (`--architect` only; equals `session_id` when the
    /// planner failed and no implementation session was started).
    #[serde(skip_serializing_if = "Option::is_none")]
    planner_session_id: Option<String>,
    /// `"success"` or `"error"`.
    status: &'static str,
    /// Machine-readable stop reason (headless integrations).
    exit_reason: ExitReason,
    /// Full assistant reply text accumulated from stream deltas.
    result: String,
    /// Tool completions in chronological order.
    tool_calls: Vec<ToolCallSummary>,
    /// Present only when `status` is `"error"`; JSON `null` on success.
    error: Option<String>,
    /// Path passed to [`write_audit_jsonl`] for this run (default or `--audit-log`).
    audit_log_path: String,
    /// Token totals for this run (Ollama typically leaves cache fields at zero).
    usage: RunUsageSummary,
    /// Estimated cumulative USD (heuristic; zero when unknown or local).
    cost_usd: f64,
    /// Prompt-cache read tokens (duplicate of `usage` for CI consumers).
    cache_read_tokens: u64,
    /// Sandbox-relative paths touched by successful writes/edits this run.
    files_written: Vec<String>,
    /// Deterministic replay metadata for forensic reproducibility.
    replay_metadata: ReplayMetadata,
    /// Reliability/SLO counters for this run.
    reliability_metrics: RunReliabilityMetrics,
    /// Confirmations denied because the run had no interactive approver (omitted when empty).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unattended_denials: Vec<UnattendedDenial>,
    /// Provider routing trace for the effective CLI model/config (explainability only).
    #[serde(skip_serializing_if = "Option::is_none")]
    provider_resolution: Option<ProviderResolutionTrace>,
}

/// Report figures of one or more sessions that make up a single headless run.
#[derive(Debug, Default)]
struct RunTotals {
    tool_calls: Vec<ToolCallSummary>,
    input_tokens: u32,
    cache_read_tokens: u32,
    output_tokens: u32,
    cost_usd: f64,
    files_written: Vec<String>,
    metrics: RunReliabilityMetrics,
}

impl RunTotals {
    /// Reads the figures of one finished session.
    fn of<S, G>(session: &AgentSession<S, G>) -> Self
    where
        S: ObjectStore + Send + Sync + 'static,
        G: SessionGraph + Send + 'static,
    {
        Self {
            tool_calls: session.tool_call_summaries().to_vec(),
            input_tokens: session.total_input_tokens(),
            cache_read_tokens: session.total_cache_read_tokens(),
            output_tokens: session.total_output_tokens(),
            cost_usd: session.total_cost_usd(),
            files_written: session
                .modified_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            metrics: session.reliability_metrics(),
        }
    }

    /// Adds the figures of a session that ran after this one.
    fn then(mut self, later: Self) -> Self {
        self.tool_calls.extend(later.tool_calls);
        self.input_tokens = self.input_tokens.saturating_add(later.input_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(later.cache_read_tokens);
        self.output_tokens = self.output_tokens.saturating_add(later.output_tokens);
        self.cost_usd += later.cost_usd;
        for path in later.files_written {
            if !self.files_written.contains(&path) {
                self.files_written.push(path);
            }
        }
        self.metrics = combine_metrics(&self.metrics, &later.metrics);
        self
    }
}

/// Sums two sessions' reliability counters.
///
/// A combined p95 cannot be derived from two p95 values, so it is kept only when one of the
/// sessions contributes no latency samples and is absent otherwise.
fn combine_metrics(a: &RunReliabilityMetrics, b: &RunReliabilityMetrics) -> RunReliabilityMetrics {
    let tool_calls_total = a.tool_calls_total.saturating_add(b.tool_calls_total);
    let tool_latency_ms_total = a
        .tool_latency_ms_total
        .saturating_add(b.tool_latency_ms_total);
    RunReliabilityMetrics {
        tool_calls_total,
        tool_calls_success: a.tool_calls_success.saturating_add(b.tool_calls_success),
        tool_calls_failure: a.tool_calls_failure.saturating_add(b.tool_calls_failure),
        tool_latency_ms_total,
        tool_latency_ms_avg: tool_latency_ms_total
            .checked_div(tool_calls_total)
            .unwrap_or(0),
        tool_latency_ms_p95: match (a.tool_latency_ms_p95, b.tool_latency_ms_p95) {
            (Some(_), Some(_)) => None,
            (one, other) => one.or(other),
        },
        policy_denials_total: a
            .policy_denials_total
            .saturating_add(b.policy_denials_total),
        retries_total: a.retries_total.saturating_add(b.retries_total),
        timeouts_total: a.timeouts_total.saturating_add(b.timeouts_total),
    }
}

/// Builds the `--output json` report for a run that ended in `session`.
fn build_run_report<S, G>(
    cli: &Cli,
    session: &AgentSession<S, G>,
    outcome: &Result<(), AgentError>,
    result: String,
    totals: RunTotals,
    audit_log_path: &Path,
    unattended_denials: Vec<UnattendedDenial>,
) -> RunReport
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    let (status, exit_reason, error) = match outcome {
        Ok(()) => ("success", exit_reason_ok(session), None),
        Err(e) => ("error", exit_reason_err(e), Some(e.to_string())),
    };
    RunReport {
        session_id: session.session_id().to_string(),
        planner_session_id: None,
        status,
        exit_reason,
        result,
        tool_calls: totals.tool_calls,
        error,
        audit_log_path: audit_log_path.to_string_lossy().into_owned(),
        usage: RunUsageSummary {
            total_input_tokens: totals.input_tokens,
            total_cache_read_tokens: totals.cache_read_tokens,
            total_output_tokens: totals.output_tokens,
        },
        cost_usd: totals.cost_usd,
        cache_read_tokens: u64::from(totals.cache_read_tokens),
        files_written: totals.files_written,
        replay_metadata: replay_metadata_for_report(session),
        reliability_metrics: totals.metrics,
        unattended_denials,
        provider_resolution: Some(provider_resolution_for_cli(cli)),
    }
}

/// Prints the run report as the single JSON document on stdout.
fn print_run_report(report: &RunReport) {
    match serde_json::to_string(report) {
        Ok(line) => println!("{line}"),
        Err(e) => {
            print_json_early_error_and_exit(format!("failed to serialize run report: {e}"));
        }
    }
}

fn replay_metadata_for_report<S, G>(session: &AgentSession<S, G>) -> ReplayMetadata
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    if let Some(m) = session.replay_metadata() {
        return m.clone();
    }
    let provider = session.provider_arc();
    ReplayMetadata {
        hash_algorithm: REPLAY_HASH_ALGORITHM.to_string(),
        provider_name: provider.name().to_string(),
        model_id: provider.completion_model_id().to_string(),
        session_id: session.session_id().to_string(),
        policy_hash: "0".repeat(64),
        config_hash: "0".repeat(64),
        tool_registry_hash: "0".repeat(64),
        prompt_assembly_hash: None,
    }
}

/// Single JSON object on stdout for `--output json` when exiting before any agent session exists.
fn print_json_early_error_and_exit(error: String) -> ! {
    let error_report = json!({
        "session_id": "",
        "status": "error",
        "result": "",
        "tool_calls": [],
        "error": error,
        "exit_reason": "error",
        "cost_usd": 0.0,
        "files_written": [],
        "cache_read_tokens": 0,
        "reliability_metrics": RunReliabilityMetrics::default(),
    });
    println!("{error_report}");
    std::process::exit(2);
}

/// Configuration / setup failure: stderr in text mode, JSON on stdout when `--output json`.
fn exit_early_config_error(cli: &Cli, error: String, text_exit_code: i32) -> ! {
    let error = journal_errors::with_journal_lock_hint(error);
    if cli.output == OutputFormat::Json {
        print_json_early_error_and_exit(error);
    }
    eprintln!("akmon: {error}");
    std::process::exit(text_exit_code);
}

/// [`resolve_resume_session_id`] failure (text mode prints two lines).
fn exit_resume_session_error(cli: &Cli, e: String) -> ! {
    if cli.output == OutputFormat::Json {
        print_json_early_error_and_exit(format!("{e}\nStart a new session: akmon"));
    }
    eprintln!("akmon: {e}");
    eprintln!("Start a new session: akmon");
    std::process::exit(1);
}

/// Help heading that groups the reference agent's flags away from the trust-path commands.
const AGENT_OPTIONS: &str = "Agent options";

/// Command-line interface for the Akmon binary.
#[derive(Parser, Debug)]
#[command(
    name = "akmon",
    version,
    about = "Seal AI agent sessions into signed, tamper-evident evidence anyone can verify offline",
    long_about = "Seal AI agent sessions into signed, tamper-evident evidence anyone can verify \
offline.\n\n\
Akmon turns an agent session (any OpenTelemetry GenAI trace, or a session recorded by the \
reference agent) into a hash-linked AGEF bundle signed with Ed25519, which a third party verifies \
offline with the standalone `agef-verify` binary, `akmon bundle verify`, or stock `openssl`.\n\n\
Quickstart:\n\
  akmon bundle keygen --out signer.pk8 --public-out signer.pub\n\
  akmon seal trace.json --key signer.pk8 --output audit.akmon\n\
  agef-verify audit.akmon --verify-key signer.pub --require-signature   # the auditor, offline\n\n\
Send signer.pub to the auditor over a separate trusted channel. `akmon seal` also accepts an \
existing session id, adds an operator attestation with --operator-key, and writes stock-OpenSSL \
proof artifacts with --proof-dir. The step-by-step commands live under `akmon otel` and \
`akmon bundle`.\n\n\
The bundled coding agent (`akmon chat`, `akmon --task ...`) is the full-capture reference \
producer; its flags are listed under \"Agent options\"."
)]
pub(crate) struct Cli {
    /// Optional subcommand (`chat` is equivalent to omitting `--task`).
    #[command(subcommand)]
    command: Option<Commands>,
    /// Task string for a headless agent run. When omitted, Akmon opens the interactive TUI.
    #[arg(help_heading = AGENT_OPTIONS, short = 't', long = "task", global = true)]
    task: Option<String>,
    /// Model name: Ollama tag (e.g. llama3.2), or a Claude id if `ANTHROPIC_API_KEY` / `--anthropic-key` is set.
    #[arg(help_heading = AGENT_OPTIONS, long = "model", default_value = "llama3.2", global = true)]
    model: String,
    /// Anthropic API key; defaults to the `ANTHROPIC_API_KEY` environment variable when unset.
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "anthropic-key",
        env = "ANTHROPIC_API_KEY",
        hide_env_values = true,
        global = true,
        help = "Anthropic API key (falls back to ANTHROPIC_API_KEY env var)"
    )]
    anthropic_key: Option<String>,
    /// OpenRouter API key (`OPENROUTER_API_KEY`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "openrouter-key",
        env = "OPENROUTER_API_KEY",
        hide_env_values = true,
        global = true
    )]
    openrouter_key: Option<String>,
    /// OpenAI API key (`OPENAI_API_KEY`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "openai-key",
        env = "OPENAI_API_KEY",
        hide_env_values = true,
        global = true
    )]
    openai_key: Option<String>,
    /// Groq API key (`GROQ_API_KEY`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "groq-key",
        env = "GROQ_API_KEY",
        hide_env_values = true,
        global = true
    )]
    groq_key: Option<String>,
    /// Azure OpenAI deployment URL (…/deployments/NAME/chat/completions).
    #[arg(help_heading = AGENT_OPTIONS, long = "azure-endpoint", env = "AZURE_OPENAI_ENDPOINT", global = true)]
    azure_endpoint: Option<String>,
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "azure-key",
        env = "AZURE_OPENAI_API_KEY",
        hide_env_values = true,
        global = true
    )]
    azure_key: Option<String>,
    /// Azure `api-version` query parameter (default `2024-02-01`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "azure-api-version",
        default_value = "2024-02-01",
        global = true
    )]
    azure_api_version: String,
    /// Use Amazon Bedrock (reads `AWS_*` credentials from the environment).
    #[arg(help_heading = AGENT_OPTIONS, long = "bedrock", global = true)]
    bedrock: bool,
    /// AWS region for Bedrock.
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "aws-region",
        env = "AWS_DEFAULT_REGION",
        default_value = "us-east-1",
        global = true
    )]
    aws_region: String,
    /// Custom OpenAI-compatible API base (no `/chat/completions` suffix).
    #[arg(help_heading = AGENT_OPTIONS, long = "openai-compatible-url", global = true)]
    openai_compatible_url: Option<String>,
    #[arg(help_heading = AGENT_OPTIONS, long = "openai-compatible-key", hide_env_values = true, global = true)]
    openai_compatible_key: Option<String>,
    /// Base URL for the Ollama HTTP API (ignored when using Anthropic).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "ollama-url",
        default_value = "http://localhost:11434",
        global = true
    )]
    ollama_url: String,
    /// Auto-approve read-only tools only; writes and `shell` still require confirmation.
    #[arg(help_heading = AGENT_OPTIONS, short = 'y', long = "yes", global = true)]
    yes: bool,
    /// `text`: stream tokens to the terminal; `json`: print one session summary object at the end.
    ///
    /// Must come before the subcommand (`akmon --output json policy …`): it cannot be global
    /// because `redact` and `bundle export` define their own `--output <PATH>`.
    #[arg(
        long = "output",
        value_name = "FORMAT",
        default_value = "text",
        value_enum
    )]
    output: OutputFormat,
    /// JSON Lines audit file path (default: `<project>/.akmon/audit/<session_id>.jsonl`).
    #[arg(help_heading = AGENT_OPTIONS, long = "audit-log", value_name = "PATH", global = true)]
    audit_log: Option<PathBuf>,
    /// Evidence artifact output path (default: `<project>/.akmon/evidence/<session_id>.json`).
    #[arg(help_heading = AGENT_OPTIONS, long = "evidence-path", value_name = "PATH", global = true)]
    evidence_path: Option<PathBuf>,
    /// Select built-in policy profile (`dev`, `staging`, `prod`).
    #[arg(help_heading = AGENT_OPTIONS, long = "policy-profile", value_enum, global = true)]
    policy_profile: Option<policy_cmd::PolicyProfileArg>,
    /// Add a policy pack file (repeatable).
    #[arg(help_heading = AGENT_OPTIONS, long = "policy-pack", value_name = "PATH", action = clap::ArgAction::Append, global = true)]
    policy_pack: Vec<PathBuf>,
    /// Highest-precedence policy override file.
    #[arg(help_heading = AGENT_OPTIONS, long = "policy-override", value_name = "PATH", global = true)]
    policy_override: Option<PathBuf>,
    /// Glob pattern allowed for the `shell` tool (argv-style commands only). Repeat for multiple patterns.
    #[arg(help_heading = AGENT_OPTIONS, long = "shell-allow", value_name = "PATTERN", global = true)]
    shell_allow: Vec<String>,
    /// Enable the `web_fetch` tool. Disabled by default. When enabled, the agent can fetch public URLs. Internal and private network addresses are always blocked.
    #[arg(help_heading = AGENT_OPTIONS, long = "web-fetch", global = true)]
    web_fetch: bool,
    /// Auto-approve `web_fetch` requests to public URLs (use with `--web-fetch` and `--yes`). SSRF protection still applies. `WriteFile` and `shell` still require confirmation.
    #[arg(help_heading = AGENT_OPTIONS, long = "yes-web", global = true)]
    yes_web: bool,
    /// Connect to an MCP server at this URL and register all tools it lists (repeatable for multiple servers).
    #[arg(help_heading = AGENT_OPTIONS, long = "mcp-server", value_name = "URL", global = true)]
    mcp_server: Vec<String>,
    /// After each successful `edit` or `write_file`, run `git add` and `git commit` with an auto-generated message (requires a git repo).
    #[arg(help_heading = AGENT_OPTIONS, long = "auto-commit", global = true)]
    auto_commit: bool,
    /// Analyze the codebase and produce a written plan. The agent uses read-only tools only; the plan is saved under `.akmon/plans/`. Run again without `--plan` to implement.
    #[arg(help_heading = AGENT_OPTIONS, long = "plan", global = true)]
    plan: bool,
    /// Use architect mode: plan with `--planner-model` (or config), then implement with `--model`.
    #[arg(help_heading = AGENT_OPTIONS, long = "architect", global = true)]
    architect: bool,
    /// Model id for the planning phase when using `--architect`. Overrides `[architect] planner_model` in `~/.akmon/config.toml`; default `llama3.2`.
    #[arg(help_heading = AGENT_OPTIONS, long = "planner-model", value_name = "MODEL", global = true)]
    planner_model: Option<String>,
    /// Resume the last session for this project directory (uses `~/.akmon/last_session.json`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        short = 'c',
        long = "continue",
        global = true,
        conflicts_with = "resume_session"
    )]
    continue_last: bool,
    /// Resume a specific session id (full UUID or unique `*.json` prefix under `~/.akmon/sessions/`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        short = 's',
        long = "session",
        global = true,
        conflicts_with = "continue_last"
    )]
    resume_session: Option<String>,
    /// Display name for this session (status line / JSON tooling).
    #[arg(help_heading = AGENT_OPTIONS, short = 'n', long = "name", global = true)]
    session_name: Option<String>,
    /// Stop after estimated spend reaches this USD amount (headless only; ignored for Ollama).
    #[arg(help_heading = AGENT_OPTIONS, long = "max-budget-usd", global = true, value_name = "USD")]
    max_budget_usd: Option<f64>,
    /// Extra directories merged into the sandbox (in addition to the project root). Repeatable.
    #[arg(help_heading = AGENT_OPTIONS, long = "add-dir", global = true, value_name = "DIR", action = clap::ArgAction::Append)]
    add_dirs: Vec<PathBuf>,
    /// Model to try on repeated HTTP 429/529 before giving up (headless only).
    #[arg(help_heading = AGENT_OPTIONS, long = "fallback-model", global = true, value_name = "MODEL")]
    fallback_model: Option<String>,
}

/// Top-level `akmon` subcommands.
#[derive(Subcommand, Debug, Clone)]
enum Commands {
    /// Seal a session or OTEL trace into a signed bundle a stranger can verify offline.
    #[command(
        long_about = "Seal a session or OTEL trace into a signed bundle a stranger can verify offline.\n\n\
INPUT is an OTLP/JSON OpenTelemetry GenAI trace file (imported into the journal; the capture level \
- structural, partial, or full - is recorded honestly in the signed session) or an existing \
journal session id (UUID). In one step `seal` imports or selects the session, exports the bundle, \
checks its integrity, signs the session head with Ed25519 (AGEF-SIG-v1), optionally adds an \
operator attestation (AGEF-OPERATOR-v1), re-verifies the result with the derived public key(s) \
using the same policy as `akmon bundle verify --require-signature`, and optionally writes the \
`prove-openssl` artifacts.\n\n\
Outputs (written atomically; nothing is left behind on failure):\n\
  <OUTPUT>                the signed bundle (default ./<session-id>.akmon)\n\
  <OUTPUT>.pub            signer public key, 64 hex chars (same format as keygen --public-out)\n\
  <OUTPUT>.operator.pub   operator public key, when --operator-key is given\n\
  <PROOF_DIR>/...         the prove-openssl artifacts, when --proof-dir is given\n\n\
A trace import is the one step that persists: the imported session stays in the journal even if \
a later step fails (the output and proof directories are checked before importing, so the common \
failures happen first; a retry after a late failure imports the trace again).\n\n\
Example:\n\
  akmon bundle keygen --out signer.pk8 --public-out signer.pub\n\
  akmon seal trace.json --key signer.pk8 --output audit.akmon\n\
  agef-verify audit.akmon --verify-key signer.pub --require-signature   # the auditor\n\
  agef-verify audit.akmon --verify-key signer.pub --require-signature --format markdown > report.md\n\n\
Send the public key to the auditor over a separate trusted channel. An existing output (bundle, \
.pub files, or --proof-dir artifacts) is never overwritten without --force; a --force reseal \
without --operator-key removes a stale <OUTPUT>.operator.pub. AGEF signatures do not cover a trusted time; see the handbook for \
an RFC 3161 timestamp recipe over the --proof-dir statement.\n\n\
Exit codes:\n\
  0 - sealed and self-verified\n\
  1 - integrity or verification failure\n\
  2 - usage error or bad input (unknown input, unparseable trace, invalid key, output exists)\n\
  3 - I/O or environment error"
    )]
    Seal(seal_cmd::SealArgs),
    /// Seal, sign, attest, and verify AGEF evidence bundles.
    #[command(
        long_about = "Seal, sign, attest, and verify AGEF evidence bundles.\n\n\
Bundles are portable artifacts containing a complete session graph plus all referenced objects. \
Operations: export, import, verify, sign, prove-openssl, keygen, attest. \
The bundle format is AGEF-compliant (see github.com/radotsvetkov/agef)."
    )]
    Bundle(bundle_cmd::BundleArgs),
    /// OpenTelemetry operations: import OTLP/JSON GenAI traces into AGEF sessions.
    #[command(
        long_about = "OpenTelemetry operations: import OTLP/JSON GenAI traces into AGEF \
sessions.\n\n\
`akmon otel import` ingests a single OTLP/JSON OpenTelemetry GenAI trace (semconv >= v1.37.0 \
structured form) into a fresh AGEF session in the local journal. The producer-agnostic result \
composes with `akmon bundle export` / `sign` / `verify` and the standalone `agef-verify` tool, so \
a non-Akmon OTel trace can become a signed, independently-verifiable AGEF bundle."
    )]
    Otel(otel_cmd::OtelArgs),
    /// Verify a session's integrity (chain, hashes, object closure).
    #[command(
        long_about = "Verify the on-disk journal for the given session ID. Checks parent chain, \
sequence, event hashes, and object integrity per AGEF Section 13.\n\n\
Example:\n\
  akmon verify 550e8400-e29b-41d4-a716-446655440000\n\n\
Exit codes:\n\
  0 — verification passed\n\
  1 — verification failed (see output for violations)\n\
  2 — usage error\n\
  3 — I/O or environment error"
    )]
    Verify {
        /// Session UUID assigned at AgentSession construction.
        session_id: uuid::Uuid,
        /// Path to the journal directory. Defaults to per-user journal location ($XDG_STATE_HOME/akmon/journal).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Output format: human (default) or json.
        #[arg(long, default_value = "human")]
        format: VerifyFormat,
        /// Print per-violation detail.
        #[arg(long)]
        verbose: bool,
    },
    /// Inspect a session's events and contents.
    #[command(
        long_about = "Inspect a session's events and contents from the on-disk\n\
journal. Shows the event timeline (SessionStart, UserTurn,\n\
ProviderCall, ToolCall, PermissionGate, AssistantTurn,\n\
SessionEnd) with kind-specific fields.\n\n\
Default human output is summary-style. Use --verbose for full\n\
detail (all hashes, attempt records, metadata). Use --resolve\n\
to display referenced object content (prompt text, message\n\
text, tool input/output) instead of just hashes.\n\n\
Examples:\n\
  akmon inspect 550e8400-e29b-41d4-a716-446655440000\n\
  akmon inspect 550e8400-... --verbose\n\
  akmon inspect 550e8400-... --resolve --binary hex\n\
  akmon inspect 550e8400-... --format json\n\n\
Exit codes:\n\
  0 — session displayed\n\
  1 — (reserved; not currently emitted by inspect)\n\
  2 — usage error (e.g., --binary without --resolve)\n\
  3 — I/O or environment error (journal/session not found)"
    )]
    Inspect {
        /// Session UUID assigned at AgentSession construction.
        session_id: uuid::Uuid,
        /// Path to the journal directory. Defaults to per-user journal location ($XDG_STATE_HOME/akmon/journal).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Output format: human (default) or json.
        #[arg(long, default_value = "human")]
        format: InspectFormat,
        /// Print full event detail (all hashes, attempt records, metadata).
        #[arg(long)]
        verbose: bool,
        /// Resolve referenced object hashes and display content.
        #[arg(long)]
        resolve: bool,
        /// Display mode for non-UTF-8 resolved content. Requires --resolve for `hex`/`base64`.
        #[arg(long, default_value = "meta")]
        binary: BinaryMode,
    },
    /// Produce a sanitized derivative bundle with specified objects redacted.
    #[command(
        long_about = "Produce a sanitized derivative bundle with specified objects redacted.\n\n\
Reads a session from the on-disk journal and writes a new .akmon bundle in which \
the named objects are replaced by Akmon sentinel markers. The source journal is \
not modified. The derivative bundle is a valid AGEF bundle that can be inspected, \
verified, and imported like any other bundle.\n\n\
Redaction is one-way: the sentinel objects do not contain the original content. \
Original content remains in the source journal (treat as sensitive). If the source \
journal is destroyed, the redacted content is unrecoverable.\n\n\
All three of --output, --object, and --reason are required. --object can be \
specified multiple times to redact multiple objects in one invocation.\n\n\
Examples:\n\
  akmon redact 550e8400-... --output sanitized.akmon \\\n\
    --object 8b2a3f7c... --reason \"PII removal\"\n\
  akmon redact 550e8400-... --output out.akmon \\\n\
    --object hash1 --object hash2 --reason \"GDPR request\"\n\
  akmon redact 550e8400-... --output out.akmon \\\n\
    --object hash1 --reason \"Trade secret\" --format json\n\n\
Exit codes:\n\
  0 — Derivative bundle written successfully\n\
  1 — (reserved; not currently emitted by redact)\n\
  2 — Usage error (e.g., output path exists, --object hash does not exist in source session)\n\
  3 — I/O or environment error (journal/session not found, write failure)"
    )]
    Redact(redact_cmd::RedactArgs),
    /// Compare two recorded sessions (structural and field-level differences).
    Diff(diff_cmd::DiffArgs),
    /// Replay a recorded session with deterministic playback substitutions.
    Replay(ReplayArgs),
    /// Deprecated: verify a legacy audit JSONL chain (use `akmon bundle verify`).
    #[command(hide = true)]
    Audit(audit_cmd::AuditArgs),
    /// Deprecated: verify a legacy evidence artifact (use `akmon bundle verify`).
    #[command(hide = true)]
    Evidence(evidence_cmd::EvidenceArgs),
    /// Interactive full-screen terminal UI (same as `akmon` without `--task`).
    Chat,
    /// Analyze the current project and generate `AKMON.md` using the configured model.
    Init,
    /// Create a new project directory with starter files and `AKMON.md`.
    New(cli_project::NewCmd),
    /// Manage `~/.akmon/config.toml` (models, keys, MCP).
    Config(config_cmd::ConfigArgs),
    /// Provider operability diagnostics and remediation hints.
    Doctor(doctor_cmd::DoctorArgs),
    /// Policy profile/pack management and effective view.
    Policy(policy_cmd::PolicyArgs),
}

/// Arguments for `akmon replay`.
#[derive(Args, Debug, Clone)]
struct ReplayArgs {
    /// Source session id (UUID).
    session_id: uuid::Uuid,
    /// Source journal directory.
    ///
    /// Defaults to per-user journal location (`$XDG_STATE_HOME/akmon/journal`).
    #[arg(long)]
    journal: Option<PathBuf>,
    /// Replay comparison mode.
    #[arg(long, value_enum, default_value_t = ReplayModeArg::Default)]
    mode: ReplayModeArg,
    /// Persist replay session to journal (default: report-only).
    #[arg(long, requires = "persist_to")]
    persist: bool,
    /// Target journal directory for persisted replay session.
    #[arg(long, requires = "persist")]
    persist_to: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = ReplayFormat::Human)]
    format: ReplayFormat,
}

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
            lines.push(format!("          expected: {}", divergence.expected));
            lines.push(format!("          actual:   {}", divergence.actual));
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
    let sid = error
        .source_session_id
        .as_deref()
        .unwrap_or("unknown source session");
    match error.category.as_str() {
        "journal_not_found" => format!("akmon replay: source journal not found for session {sid}"),
        "empty_source" => "akmon replay: source session has no events to replay".to_owned(),
        "no_matching_calls" => {
            "akmon replay: source session has no matching provider/tool calls to replay".to_owned()
        }
        "missing_tool_for_replay" => format!(
            "akmon replay: source session uses tool '{}' which cannot be replayed",
            error.missing_tool_id.as_deref().unwrap_or("<unknown>")
        ),
        "missing_provider_for_replay" => format!(
            "akmon replay: source session uses provider '{}' which cannot be replayed",
            error.missing_provider_id.as_deref().unwrap_or("<unknown>")
        ),
        "missing_source_object" => format!(
            "akmon replay: source session references missing object '{}'",
            error.missing_object_hash.as_deref().unwrap_or("<unknown>")
        ),
        "unsupported_provider_multiplicity" => {
            "akmon replay: multi-provider source sessions are not supported in v2.0.0".to_owned()
        }
        _ => format!("akmon replay: {}", error.error),
    }
}

fn print_replay_json_report(report: &akmon_replay::ReplayReportV1) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(report).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{json}");
    Ok(())
}

fn print_replay_json_error(error: &akmon_replay::ReplayInfraError) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(error).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{json}");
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

async fn run_replay(args: ReplayArgs) -> ExitCode {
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
                eprintln!("akmon replay: {}", infra.error);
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

// NOTE: Per-EventKind rewrite logic lives here in akmon-cli
// for v2.0.0 since redact is the sole consumer. If Item
// 4.4.1 (redact on existing bundles) ships, or if Phase 6
// diff requires similar event transformations, extract to
// akmon-bundle as public API.
fn run_verify(
    session_id: uuid::Uuid,
    journal: Option<PathBuf>,
    format: VerifyFormat,
    verbose: bool,
) -> ExitCode {
    let journal_dir = match journal {
        Some(path) => path,
        None => match default_journal_dir() {
            Ok(path) => path,
            Err(err) => {
                if matches!(format, VerifyFormat::Json) {
                    let _ = print_verify_json_error(
                        "verify_infrastructure_error",
                        format!("cannot resolve default journal directory: {err}"),
                    );
                } else {
                    eprintln!("akmon: verify: cannot resolve default journal directory: {err}");
                }
                return ExitCode::from(3);
            }
        },
    };

    let handle = match open_journal_read_only(journal_dir.as_path(), session_id) {
        Ok(h) => h,
        Err(err) => {
            let msg = format!(
                "cannot open journal {} for session {}: {err}",
                journal_dir.display(),
                session_id
            );
            if matches!(format, VerifyFormat::Json) {
                let _ = print_verify_json_error(verify_error_category(&msg), msg);
            } else {
                eprintln!("akmon: verify: {msg}");
            }
            return ExitCode::from(3);
        }
    };

    let graph = handle
        .graph
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let report = match graph.verify() {
        Ok(r) => r,
        Err(err) => {
            let msg = format!("verification failed with journal error: {err}");
            if matches!(format, VerifyFormat::Json) {
                let _ = print_verify_json_error(verify_error_category(&msg), msg);
            } else {
                eprintln!("akmon: verify: {msg}");
            }
            return ExitCode::from(3);
        }
    };

    match format {
        VerifyFormat::Json => {
            let body = verify_report_v1(session_id, journal_dir.as_path(), &report);
            if let Err(err) = print_verify_json_report(&body) {
                eprintln!("akmon: verify: failed to render JSON output: {err}");
                return ExitCode::from(3);
            }
        }
        VerifyFormat::Human => {
            if report.is_clean() {
                eprintln!("verified: session {session_id}");
                eprintln!("  events checked: {}", report.events_checked);
                eprintln!("  objects checked: {}", report.objects_checked);
                eprintln!("  SessionEnd: present and terminal");
                if verbose {
                    eprintln!();
                    eprintln!("  checks performed:");
                    for check in &report.checks_performed {
                        match check {
                            akmon_journal::VerifyCheck::ObjectPresence
                            | akmon_journal::VerifyCheck::ObjectByteRehash => {
                                eprintln!(
                                    "    - {}: ok ({})",
                                    verify_check_name(*check),
                                    report.objects_checked
                                );
                            }
                            _ => eprintln!("    - {}: ok", verify_check_name(*check)),
                        }
                    }
                }
            } else {
                eprintln!("verification failed: session {session_id}");
                eprintln!("  events checked: {}", report.events_checked);
                eprintln!("  objects checked: {}", report.objects_checked);
                eprintln!();
                eprintln!("  violations:");
                if !verbose {
                    eprintln!("    - missing objects: {}", report.missing_objects.len());
                    eprintln!(
                        "    - object hash mismatches: {}",
                        report.object_hash_mismatches.len()
                    );
                    eprintln!(
                        "    - event hash mismatches: {}",
                        report.hash_mismatches.len()
                    );
                    eprintln!(
                        "    - parent chain breaks: {}",
                        report.broken_parent_links.len()
                    );
                    eprintln!(
                        "    - sequence violations: {}",
                        report.sequence_violations.len()
                    );
                    eprintln!("    - head mismatch: {}", report.head_mismatch.is_some());
                } else {
                    eprintln!(
                        "    missing objects ({}): {}",
                        report.missing_objects.len(),
                        if report.missing_objects.is_empty() {
                            "none"
                        } else {
                            ""
                        }
                    );
                    for missing in &report.missing_objects {
                        match missing.referenced_by_event.as_ref() {
                            Some(event_hash) => {
                                eprintln!(
                                    "      - {} (referenced by event {})",
                                    missing.object_hash.to_hex(),
                                    event_hash.to_hex()
                                );
                            }
                            None => eprintln!("      - {}", missing.object_hash.to_hex()),
                        }
                    }
                    eprintln!();

                    eprintln!(
                        "    object hash mismatches ({}): {}",
                        report.object_hash_mismatches.len(),
                        if report.object_hash_mismatches.is_empty() {
                            "none"
                        } else {
                            ""
                        }
                    );
                    for hash in &report.object_hash_mismatches {
                        eprintln!("      - {}", hash.to_hex());
                    }
                    eprintln!();

                    eprintln!(
                        "    event hash mismatches ({}): {}",
                        report.hash_mismatches.len(),
                        if report.hash_mismatches.is_empty() {
                            "none"
                        } else {
                            ""
                        }
                    );
                    for hash in &report.hash_mismatches {
                        eprintln!("      - {}", hash.to_hex());
                    }
                    eprintln!();

                    eprintln!(
                        "    parent chain breaks ({}): {}",
                        report.broken_parent_links.len(),
                        if report.broken_parent_links.is_empty() {
                            "none"
                        } else {
                            ""
                        }
                    );
                    for (event_hash, expected_parent) in &report.broken_parent_links {
                        eprintln!(
                            "      - event {} expected parent {}",
                            event_hash.to_hex(),
                            expected_parent.to_hex()
                        );
                    }
                    eprintln!();

                    eprintln!(
                        "    sequence violations ({}): {}",
                        report.sequence_violations.len(),
                        if report.sequence_violations.is_empty() {
                            "none"
                        } else {
                            ""
                        }
                    );
                    for seq in &report.sequence_violations {
                        eprintln!("      - sequence={seq}");
                    }
                    eprintln!();

                    if let Some((stored, computed)) = report.head_mismatch.as_ref() {
                        eprintln!(
                            "    head mismatch: true (stored {} terminal {})",
                            stored.to_hex(),
                            computed.to_hex()
                        );
                    } else {
                        eprintln!("    head mismatch: false");
                    }
                }
                let session_end_summary = match report.session_end_count {
                    0 => "missing".to_owned(),
                    1 if report.session_end_is_terminal => "present and terminal".to_owned(),
                    1 => "not terminal".to_owned(),
                    n => format!("duplicate (count={n})"),
                };
                eprintln!("    - SessionEnd: {session_end_summary}");
            }
        }
    }

    if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

pub(crate) fn truncate_hash(hash: &akmon_journal::Hash) -> String {
    let hex = hash.to_hex();
    if hex.len() <= 8 {
        format!("{hex}...")
    } else {
        format!("{}...", &hex[..8])
    }
}

fn format_hash_full(hash: &akmon_journal::Hash) -> String {
    hash.to_hex()
}

fn format_optional_hash_full(hash: Option<&akmon_journal::Hash>) -> String {
    hash.map_or_else(|| "none".to_owned(), format_hash_full)
}

const RESOLVE_TEXT_MAX_BYTES: usize = 10 * 1024;
const RESOLVE_TEXT_PREVIEW_MAX_LINES: usize = 5;
const RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES: usize = 1024;
const RESOLVE_BINARY_HEX_MAX_BYTES: usize = 64;
const RESOLVE_BINARY_BASE64_MAX_CHARS: usize = 128;

fn format_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    let preview_len = bytes.len().min(max_bytes);
    let preview = bytes[..preview_len]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    if bytes.len() > max_bytes {
        format!(
            "{preview}... (truncated, {} more bytes)",
            bytes.len() - max_bytes
        )
    } else {
        preview
    }
}

fn format_base64_preview(bytes: &[u8], max_chars: usize) -> String {
    use base64::Engine;
    let full = base64::engine::general_purpose::STANDARD.encode(bytes);
    if full.len() > max_chars {
        format!(
            "{}... (truncated, {} more chars)",
            &full[..max_chars],
            full.len() - max_chars
        )
    } else {
        full
    }
}

// Duplicated from akmon-diff::resolve; promote to shared module when a third caller appears (Item 7.6 follow-up).
fn truncate_line_to_max_bytes(line: &str, max_bytes: usize) -> (&str, usize) {
    if line.len() <= max_bytes {
        return (line, 0);
    }
    let mut end = 0;
    for (idx, ch) in line.char_indices() {
        let next = idx + ch.len_utf8();
        if next <= max_bytes {
            end = next;
        } else {
            break;
        }
    }
    let omitted = line.len() - end;
    (&line[..end], omitted)
}

fn format_resolved_human(
    value_label: &str,
    hash: &akmon_journal::Hash,
    bytes: Option<Vec<u8>>,
    binary: BinaryMode,
) -> Vec<String> {
    let Some(bytes) = bytes else {
        return vec!["  | <unresolved>".to_owned()];
    };
    match classify_resolved(&bytes) {
        ResolvedContentClass::Sentinel(marker, _) => vec![
            format!("  {value_label}: [REDACTED: {}]", marker.reason),
            format!("  | original size: {} bytes", marker.original_size),
            format!("  | original hash: {}", marker.original_hash),
            format!("  | redacted at: {}", marker.redacted_at),
        ],
        ResolvedContentClass::Empty => vec!["  | <empty>".to_owned()],
        ResolvedContentClass::Binary(size) => {
            let mut out = vec![format!(
                "  | <binary, {size} bytes, hash: {}>",
                truncate_hash(hash)
            )];
            match binary {
                BinaryMode::Meta => {}
                BinaryMode::Hex => out.push(format!(
                    "  | {}",
                    format_hex_preview(&bytes, RESOLVE_BINARY_HEX_MAX_BYTES)
                )),
                BinaryMode::Base64 => out.push(format!(
                    "  | {}",
                    format_base64_preview(&bytes, RESOLVE_BINARY_BASE64_MAX_CHARS)
                )),
            }
            out
        }
        ResolvedContentClass::Text(text, _) => {
            let lines: Vec<&str> = text.lines().collect();
            if lines.is_empty() {
                return vec!["  | <empty>".to_owned()];
            }
            if text.len() > RESOLVE_TEXT_MAX_BYTES || lines.len() > RESOLVE_TEXT_PREVIEW_MAX_LINES {
                let shown = lines
                    .iter()
                    .take(RESOLVE_TEXT_PREVIEW_MAX_LINES)
                    .map(|line| {
                        if line.len() > RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES {
                            let (prefix, _) = truncate_line_to_max_bytes(
                                line,
                                RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES,
                            );
                            format!(
                                "  | {}... (truncated, full hash: {})",
                                prefix,
                                hash.to_hex()
                            )
                        } else {
                            format!("  | {line}")
                        }
                    })
                    .collect::<Vec<_>>();
                let more = lines.len().saturating_sub(RESOLVE_TEXT_PREVIEW_MAX_LINES);
                let mut out = shown;
                out.push(format!(
                    "  | ... ({more} more lines, full content via --format json)"
                ));
                out
            } else {
                lines
                    .iter()
                    .map(|line| {
                        if line.len() > RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES {
                            let (prefix, _) = truncate_line_to_max_bytes(
                                line,
                                RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES,
                            );
                            format!(
                                "  | {}... (truncated, full hash: {})",
                                prefix,
                                hash.to_hex()
                            )
                        } else {
                            format!("  | {line}")
                        }
                    })
                    .collect()
            }
        }
    }
}

fn push_hash_with_optional_resolution(
    lines: &mut Vec<String>,
    label: &str,
    value_label: &str,
    hash: &akmon_journal::Hash,
    store: &akmon_journal::RedbObjectStore,
    resolve: bool,
    binary: BinaryMode,
) {
    let rendered = truncate_hash(hash);
    lines.push(format!("  {label}: {rendered}"));
    if resolve {
        lines.extend(format_resolved_human(
            value_label,
            hash,
            resolve_object(store, hash),
            binary,
        ));
    }
}

fn attempt_status_name(status: &akmon_journal::AttemptStatus) -> String {
    match status {
        akmon_journal::AttemptStatus::Success => "Success".to_owned(),
        akmon_journal::AttemptStatus::RateLimited => "RateLimited".to_owned(),
        akmon_journal::AttemptStatus::NetworkError => "NetworkError".to_owned(),
        akmon_journal::AttemptStatus::ServerError => "ServerError".to_owned(),
        akmon_journal::AttemptStatus::ClientError => "ClientError".to_owned(),
        akmon_journal::AttemptStatus::Cancelled => "Cancelled".to_owned(),
        akmon_journal::AttemptStatus::Other(other) => format!("Other({other})"),
    }
}

fn summarize_attempts(attempts: &[akmon_journal::AttemptRecord]) -> String {
    if attempts.is_empty() {
        return "0 attempts".to_owned();
    }
    let mut counts: Vec<(String, usize)> = Vec::new();
    for attempt in attempts {
        let name = attempt_status_name(&attempt.status);
        if let Some((_, count)) = counts.iter_mut().find(|(status, _)| *status == name) {
            *count += 1;
        } else {
            counts.push((name, 1));
        }
    }
    let mut parts = Vec::with_capacity(counts.len());
    for (status, count) in counts {
        if count == 1 {
            parts.push(format!("1 {status}"));
        } else {
            parts.push(format!("{count} {status}"));
        }
    }
    let noun = if attempts.len() == 1 {
        "1 attempt"
    } else {
        "attempts"
    };
    if attempts.len() == 1 {
        format!("{noun}: {}", parts.join(", "))
    } else {
        format!("{} {noun}: {}", attempts.len(), parts.join(", "))
    }
}

fn event_kind_name(kind: &akmon_journal::EventKind) -> &'static str {
    match kind {
        akmon_journal::EventKind::SessionStart { .. } => "SessionStart",
        akmon_journal::EventKind::UserTurn { .. } => "UserTurn",
        akmon_journal::EventKind::ProviderCall { .. } => "ProviderCall",
        akmon_journal::EventKind::ToolCall { .. } => "ToolCall",
        akmon_journal::EventKind::RetrievalCall { .. } => "RetrievalCall",
        akmon_journal::EventKind::PermissionGate { .. } => "PermissionGate",
        akmon_journal::EventKind::AssistantTurn { .. } => "AssistantTurn",
        akmon_journal::EventKind::SessionEnd { .. } => "SessionEnd",
    }
}

pub(crate) fn format_iso_utc(epoch_seconds: i64, nanos: u32) -> String {
    DateTime::<Utc>::from_timestamp(epoch_seconds, nanos)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
        .unwrap_or_else(|| "invalid-timestamp".to_owned())
}

fn format_time_utc(epoch_seconds: i64, nanos: u32) -> String {
    DateTime::<Utc>::from_timestamp(epoch_seconds, nanos)
        .map(|dt| dt.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| "invalid-time".to_owned())
}

fn format_parents_verbose(parents: &[akmon_journal::Hash]) -> Vec<String> {
    if parents.is_empty() {
        return vec!["  parent: none".to_owned()];
    }
    if parents.len() == 1 {
        return vec![format!("  parent: {}", format_hash_full(&parents[0]))];
    }
    let mut lines = vec!["  parents:".to_owned()];
    for parent in parents {
        lines.push(format!("    - {}", format_hash_full(parent)));
    }
    lines
}

fn format_event_summary(
    seq: usize,
    hash: &akmon_journal::Hash,
    event: &akmon_journal::Event,
    store: &akmon_journal::RedbObjectStore,
    resolve: bool,
    binary: BinaryMode,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "[{seq}] {}  hash={}",
        event_kind_name(&event.kind),
        truncate_hash(hash)
    ));
    match &event.kind {
        akmon_journal::EventKind::SessionStart {
            cwd_hash,
            config_hash,
        } => {
            push_hash_with_optional_resolution(
                &mut lines, "cwd_hash", "cwd", cwd_hash, store, resolve, binary,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "config_hash",
                "config",
                config_hash,
                store,
                resolve,
                binary,
            );
        }
        akmon_journal::EventKind::UserTurn { prompt_hash } => {
            push_hash_with_optional_resolution(
                &mut lines,
                "prompt_hash",
                "prompt",
                prompt_hash,
                store,
                resolve,
                binary,
            );
        }
        akmon_journal::EventKind::ProviderCall {
            provider_id,
            attempts,
            stream_hash,
        } => {
            lines.push(format!("  provider: {provider_id}"));
            lines.push(format!("  attempts: {}", summarize_attempts(attempts)));
            if let Some(stream_hash) = stream_hash.as_ref() {
                push_hash_with_optional_resolution(
                    &mut lines,
                    "stream_hash",
                    "stream",
                    stream_hash,
                    store,
                    resolve,
                    binary,
                );
            } else {
                lines.push("  stream_hash: none".to_owned());
            }
        }
        akmon_journal::EventKind::ToolCall {
            tool_id,
            input_hash,
            output_hash,
            side_effects_hash,
        } => {
            lines.push(format!("  tool: {tool_id}"));
            push_hash_with_optional_resolution(
                &mut lines,
                "input_hash",
                "input",
                input_hash,
                store,
                resolve,
                binary,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "output_hash",
                "output",
                output_hash,
                store,
                resolve,
                binary,
            );
            lines.push(format!(
                "  side_effects: {}",
                if side_effects_hash.is_some() {
                    "yes"
                } else {
                    "no"
                }
            ));
            if let Some(side_effects_hash) = side_effects_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "side_effects",
                    side_effects_hash,
                    resolve_object(store, side_effects_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::RetrievalCall {
            index_id,
            query_hash,
            results_hash,
        } => {
            lines.push(format!("  index_id: {index_id}"));
            push_hash_with_optional_resolution(
                &mut lines,
                "query_hash",
                "query",
                query_hash,
                store,
                resolve,
                binary,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "results_hash",
                "results",
                results_hash,
                store,
                resolve,
                binary,
            );
        }
        akmon_journal::EventKind::PermissionGate {
            policy_id,
            decision,
            context_hash,
        } => {
            lines.push(format!("  policy: {policy_id}"));
            lines.push(format!("  decision: {decision}"));
            push_hash_with_optional_resolution(
                &mut lines,
                "context_hash",
                "context",
                context_hash,
                store,
                resolve,
                binary,
            );
        }
        akmon_journal::EventKind::AssistantTurn {
            message_hash,
            tool_calls_hash,
        } => {
            push_hash_with_optional_resolution(
                &mut lines,
                "message_hash",
                "message",
                message_hash,
                store,
                resolve,
                binary,
            );
            lines.push(format!(
                "  tool_calls: {}",
                if tool_calls_hash.is_some() {
                    "yes"
                } else {
                    "no"
                }
            ));
            if let Some(tool_calls_hash) = tool_calls_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "tool_calls",
                    tool_calls_hash,
                    resolve_object(store, tool_calls_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::SessionEnd { summary_hash } => {
            if let Some(summary_hash) = summary_hash.as_ref() {
                push_hash_with_optional_resolution(
                    &mut lines,
                    "summary_hash",
                    "summary",
                    summary_hash,
                    store,
                    resolve,
                    binary,
                );
            } else {
                lines.push("  summary_hash: none".to_owned());
            }
        }
    }
    lines.join("\n")
}

fn format_event_verbose(
    seq: usize,
    hash: &akmon_journal::Hash,
    event: &akmon_journal::Event,
    store: &akmon_journal::RedbObjectStore,
    resolve: bool,
    binary: BinaryMode,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{}  seq={seq}  hash={}",
        event_kind_name(&event.kind),
        format_hash_full(hash)
    ));
    lines.extend(format_parents_verbose(&event.parents));
    lines.push(format!(
        "  emitted_at: {}",
        format_iso_utc(
            event.emitted_at.unix_timestamp(),
            event.emitted_at.nanosecond()
        )
    ));
    match &event.kind {
        akmon_journal::EventKind::SessionStart {
            cwd_hash,
            config_hash,
        } => {
            push_hash_with_optional_resolution(
                &mut lines, "cwd_hash", "cwd", cwd_hash, store, resolve, binary,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "config_hash",
                "config",
                config_hash,
                store,
                resolve,
                binary,
            );
        }
        akmon_journal::EventKind::UserTurn { prompt_hash } => {
            push_hash_with_optional_resolution(
                &mut lines,
                "prompt_hash",
                "prompt",
                prompt_hash,
                store,
                resolve,
                binary,
            );
        }
        akmon_journal::EventKind::ProviderCall {
            provider_id,
            attempts,
            stream_hash,
        } => {
            lines.push(format!("  provider: {provider_id}"));
            lines.push("  attempts:".to_owned());
            for attempt in attempts {
                lines.push(format!(
                    "    [{}] {}  started={}  ended={}",
                    attempt.attempt_number,
                    attempt_status_name(&attempt.status),
                    format_time_utc(
                        attempt.started_at.unix_timestamp(),
                        attempt.started_at.nanosecond()
                    ),
                    format_time_utc(
                        attempt.ended_at.unix_timestamp(),
                        attempt.ended_at.nanosecond()
                    )
                ));
                lines.push(format!(
                    "        request_hash: {}",
                    format_hash_full(&attempt.request_hash)
                ));
                if resolve {
                    lines.extend(format_resolved_human(
                        "request",
                        &attempt.request_hash,
                        resolve_object(store, &attempt.request_hash),
                        binary,
                    ));
                }
                lines.push(format!(
                    "        response_hash: {}",
                    format_optional_hash_full(attempt.response_hash.as_ref())
                ));
                if let Some(response_hash) = attempt.response_hash.as_ref()
                    && resolve
                {
                    lines.extend(format_resolved_human(
                        "response",
                        response_hash,
                        resolve_object(store, response_hash),
                        binary,
                    ));
                }
                lines.push(format!(
                    "        stream_hash: {}",
                    format_optional_hash_full(attempt.stream_hash.as_ref())
                ));
                if let Some(stream_hash) = attempt.stream_hash.as_ref()
                    && resolve
                {
                    lines.extend(format_resolved_human(
                        "stream",
                        stream_hash,
                        resolve_object(store, stream_hash),
                        binary,
                    ));
                }
                lines.push(format!(
                    "        error: {}",
                    attempt
                        .error_message
                        .as_ref()
                        .map_or_else(|| "none".to_owned(), std::clone::Clone::clone)
                ));
            }
            lines.push(format!(
                "  stream_hash: {}",
                format_optional_hash_full(stream_hash.as_ref())
            ));
            if let Some(stream_hash) = stream_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "stream",
                    stream_hash,
                    resolve_object(store, stream_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::ToolCall {
            tool_id,
            input_hash,
            output_hash,
            side_effects_hash,
        } => {
            lines.push(format!("  tool: {tool_id}"));
            push_hash_with_optional_resolution(
                &mut lines,
                "input_hash",
                "input",
                input_hash,
                store,
                resolve,
                binary,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "output_hash",
                "output",
                output_hash,
                store,
                resolve,
                binary,
            );
            lines.push(format!(
                "  side_effects_hash: {}",
                format_optional_hash_full(side_effects_hash.as_ref())
            ));
            if let Some(side_effects_hash) = side_effects_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "side_effects",
                    side_effects_hash,
                    resolve_object(store, side_effects_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::RetrievalCall {
            index_id,
            query_hash,
            results_hash,
        } => {
            lines.push(format!("  index_id: {index_id}"));
            push_hash_with_optional_resolution(
                &mut lines,
                "query_hash",
                "query",
                query_hash,
                store,
                resolve,
                binary,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "results_hash",
                "results",
                results_hash,
                store,
                resolve,
                binary,
            );
        }
        akmon_journal::EventKind::PermissionGate {
            policy_id,
            decision,
            context_hash,
        } => {
            lines.push(format!("  policy: {policy_id}"));
            lines.push(format!("  decision: {decision}"));
            push_hash_with_optional_resolution(
                &mut lines,
                "context_hash",
                "context",
                context_hash,
                store,
                resolve,
                binary,
            );
        }
        akmon_journal::EventKind::AssistantTurn {
            message_hash,
            tool_calls_hash,
        } => {
            push_hash_with_optional_resolution(
                &mut lines,
                "message_hash",
                "message",
                message_hash,
                store,
                resolve,
                binary,
            );
            lines.push(format!(
                "  tool_calls_hash: {}",
                format_optional_hash_full(tool_calls_hash.as_ref())
            ));
            if let Some(tool_calls_hash) = tool_calls_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "tool_calls",
                    tool_calls_hash,
                    resolve_object(store, tool_calls_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::SessionEnd { summary_hash } => {
            lines.push(format!(
                "  summary_hash: {}",
                format_optional_hash_full(summary_hash.as_ref())
            ));
            if let Some(summary_hash) = summary_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "summary",
                    summary_hash,
                    resolve_object(store, summary_hash),
                    binary,
                ));
            }
        }
    }
    lines.join("\n")
}

fn format_event(
    seq: usize,
    hash: &akmon_journal::Hash,
    event: &akmon_journal::Event,
    store: &akmon_journal::RedbObjectStore,
    resolve: bool,
    verbose: bool,
    binary: BinaryMode,
) -> String {
    if verbose {
        format_event_verbose(seq, hash, event, store, resolve, binary)
    } else {
        format_event_summary(seq, hash, event, store, resolve, binary)
    }
}

/// The `--binary` value exactly as the user types it (`hex`, `base64`, `meta`).
fn binary_mode_flag_value(binary: BinaryMode) -> String {
    binary
        .to_possible_value()
        .map(|v| v.get_name().to_owned())
        .unwrap_or_else(|| format!("{binary:?}").to_ascii_lowercase())
}

fn run_inspect(
    session_id: uuid::Uuid,
    journal: Option<PathBuf>,
    format: InspectFormat,
    verbose: bool,
    resolve: bool,
    binary: BinaryMode,
) -> ExitCode {
    if matches!(binary, BinaryMode::Hex | BinaryMode::Base64) && !resolve {
        let msg = format!(
            "--binary {} requires --resolve",
            binary_mode_flag_value(binary)
        );
        if matches!(format, InspectFormat::Json) {
            let _ = print_inspect_json_error("usage", msg);
        } else {
            eprintln!("error: {msg}");
        }
        return ExitCode::from(2);
    }
    let journal_dir = match journal {
        Some(path) => path,
        None => match default_journal_dir() {
            Ok(path) => path,
            Err(err) => {
                let msg = format!("cannot resolve default journal directory: {err}");
                if matches!(format, InspectFormat::Json) {
                    let _ = print_inspect_json_error(inspect_error_category(&msg), msg);
                } else {
                    eprintln!("akmon: inspect: {msg}");
                }
                return ExitCode::from(3);
            }
        },
    };
    let handle = match open_journal_read_only(journal_dir.as_path(), session_id) {
        Ok(h) => h,
        Err(err) => {
            let msg = format!(
                "cannot open journal {} for session {}: {err}",
                journal_dir.display(),
                session_id
            );
            if matches!(format, InspectFormat::Json) {
                let _ = print_inspect_json_error(inspect_error_category(&msg), msg);
            } else {
                eprintln!("akmon: inspect: {msg}");
            }
            return ExitCode::from(3);
        }
    };
    let graph = handle
        .graph
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let history = match graph.history() {
        Ok(h) => h,
        Err(err) => {
            let msg = format!("failed to read session history: {err}");
            if matches!(format, InspectFormat::Json) {
                let _ = print_inspect_json_error("history_read_error", msg);
            } else {
                eprintln!("akmon: inspect: {msg}");
            }
            return ExitCode::from(3);
        }
    };
    if matches!(format, InspectFormat::Json) {
        let body = inspect_report_v1(
            session_id,
            journal_dir.as_path(),
            handle.store.as_ref(),
            resolve,
            &history,
        );
        if let Err(err) = print_inspect_json_report(&body) {
            eprintln!("akmon: inspect: failed to render JSON output: {err}");
            return ExitCode::from(3);
        }
        return ExitCode::SUCCESS;
    }
    let journal_display =
        dunce::canonicalize(journal_dir.as_path()).unwrap_or_else(|_| journal_dir.clone());
    println!("session: {session_id}");
    println!("events: {}", history.len());
    println!("journal: {}", journal_display.display());
    for (idx, (hash, event)) in history.iter().enumerate() {
        println!();
        println!(
            "{}",
            format_event(
                idx,
                hash,
                event,
                handle.store.as_ref(),
                resolve,
                verbose,
                binary
            )
        );
    }
    ExitCode::SUCCESS
}

/// Builds the tool registry; [`ShellTool`] is registered only when at least one `--shell-allow` pattern is set
/// and `plan_mode` is `false`.
///
/// [`WebFetchTool`] is registered only when `web_fetch` is true (`--web-fetch`).
///
/// When `plan_mode` is `true`, only read-oriented tools are registered (no write, shell, git, MCP added here).
fn build_tool_registry(
    shell_allow: &[String],
    web_fetch: bool,
    has_git_root: bool,
    plan_mode: bool,
) -> Vec<Box<dyn akmon_tools::Tool>> {
    if plan_mode {
        let mut tools: Vec<Box<dyn akmon_tools::Tool>> = vec![
            Box::new(ReadFileTool::new()),
            Box::new(ListDirectoryTool::new()),
            Box::new(SearchTool::new()),
            Box::new(AskFollowupTool),
            Box::new(TodoWriteTool),
            Box::new(MemoryWriteTool),
        ];
        if web_fetch {
            tools.push(Box::new(WebFetchTool::new()));
        }
        return tools;
    }
    let mut tools: Vec<Box<dyn akmon_tools::Tool>> = vec![
        Box::new(ReadFileTool::new()),
        Box::new(WriteFileTool::new()),
        Box::new(ListDirectoryTool::new()),
        Box::new(SearchTool::new()),
        Box::new(EditTool::new()),
        Box::new(PatchTool::new()),
        Box::new(ApplyPatchTool::new()),
        Box::new(AskFollowupTool),
        Box::new(TodoWriteTool),
        Box::new(MemoryWriteTool),
    ];
    if web_fetch {
        tools.push(Box::new(WebFetchTool::new()));
    }
    if !shell_allow.is_empty() {
        tools.push(Box::new(ShellTool::new(shell_allow.to_vec())));
    }
    if has_git_root {
        tools.push(Box::new(GitTool::new()));
    }
    tools
}

fn load_user_global_config() -> AkmonGlobalConfig {
    let Some(path) = akmon_config::akmon_config_path() else {
        return AkmonGlobalConfig::default();
    };
    match akmon_config::load_config_from(&path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "akmon: warning: ignoring invalid config {}: {e}",
                path.display()
            );
            AkmonGlobalConfig::default()
        }
    }
}

const DEFAULT_CLI_MODEL: &str = "llama3.2";
const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";

fn merged_cli_model(cli: &Cli, global: &AkmonGlobalConfig) -> String {
    if cli.model != DEFAULT_CLI_MODEL {
        return cli.model.clone();
    }
    global
        .default_model
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cli.model.clone())
}

fn effective_ollama_url(cli: &Cli, global: &AkmonGlobalConfig) -> String {
    if cli.ollama_url != DEFAULT_OLLAMA_URL {
        return cli.ollama_url.clone();
    }
    global
        .ollama_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cli.ollama_url.clone())
}

fn merged_mcp_server_configs(cli: &Cli, global: &AkmonGlobalConfig) -> Vec<McpServerConfig> {
    let mut servers = Vec::new();
    for entry in &global.mcp {
        if entry.enabled {
            servers.push(McpServerConfig {
                name: entry.name.clone(),
                url: entry.url.clone(),
                description: String::new(),
            });
        }
    }
    for url in &cli.mcp_server {
        if !servers.iter().any(|s| s.url == *url) {
            servers.push(McpServerConfig {
                name: url.clone(),
                url: url.clone(),
                description: String::new(),
            });
        }
    }
    servers
}

async fn register_mcp_tools(
    tools: &mut Vec<Box<dyn akmon_tools::Tool>>,
    servers: &[McpServerConfig],
) {
    for server in servers {
        match discover_mcp_tools(server).await {
            Ok(mcp_tools) => {
                eprintln!(
                    "akmon: MCP server {} — {} tools registered",
                    server.url,
                    mcp_tools.len()
                );
                for t in mcp_tools {
                    tools.push(Box::new(t));
                }
            }
            Err(e) => {
                eprintln!("akmon: MCP server {} unavailable: {e}", server.url);
            }
        }
    }
}

fn provider_resolution_for_cli(cli: &Cli) -> ProviderResolutionTrace {
    let global = load_user_global_config();
    llm_connect_from_cli(cli, &global, merged_cli_model(cli, &global)).explain_provider_resolution()
}

fn coalesce_opt(a: Option<String>, b: Option<String>) -> Option<String> {
    a.filter(|s| !s.trim().is_empty())
        .or_else(|| b.filter(|s| !s.trim().is_empty()))
}

/// Builds [`LlmConnectConfig`] from CLI flags merged with `~/.akmon/config.toml`.
pub(crate) fn llm_connect_from_cli(
    cli: &Cli,
    global: &AkmonGlobalConfig,
    model: String,
) -> LlmConnectConfig {
    let azure_ver = if cli.azure_api_version.is_empty() {
        global
            .azure_api_version
            .clone()
            .unwrap_or_else(|| "2024-02-01".into())
    } else {
        cli.azure_api_version.clone()
    };
    LlmConnectConfig {
        model,
        ollama_url: effective_ollama_url(cli, global),
        anthropic_api_key: coalesce_opt(
            cli.anthropic_key.clone(),
            global.anthropic_api_key.clone(),
        ),
        openrouter_api_key: coalesce_opt(
            cli.openrouter_key.clone(),
            global.openrouter_api_key.clone(),
        ),
        openai_api_key: coalesce_opt(cli.openai_key.clone(), global.openai_api_key.clone()),
        groq_api_key: coalesce_opt(cli.groq_key.clone(), global.groq_api_key.clone()),
        azure_openai_endpoint: coalesce_opt(
            cli.azure_endpoint.clone(),
            global.azure_openai_endpoint.clone(),
        ),
        azure_openai_api_key: coalesce_opt(
            cli.azure_key.clone(),
            global.azure_openai_api_key.clone(),
        ),
        azure_api_version: azure_ver,
        bedrock_explicit: cli.bedrock,
        aws_region: cli.aws_region.clone(),
        openai_compatible_url: coalesce_opt(
            cli.openai_compatible_url.clone(),
            global.openai_compatible_url.clone(),
        ),
        openai_compatible_api_key: coalesce_opt(
            cli.openai_compatible_key.clone(),
            global.openai_compatible_api_key.clone(),
        ),
    }
}

fn resolve_llm(
    cli: &Cli,
    global: &AkmonGlobalConfig,
    model: String,
) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    llm_connect_from_cli(cli, global, model).resolve()
}

/// Resolves the planner model for architect mode: `--planner-model`, then `~/.akmon/config.toml` `[architect]`, then `llama3.2`.
pub(crate) fn planner_model_for_tui(cli: &Cli) -> String {
    let global = load_user_global_config();
    cli.planner_model
        .clone()
        .or(global.architect.planner_model.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "llama3.2".into())
}

/// Default JSONL audit path under `project_root`: `.akmon/audit/{session_id}.jsonl`.
fn default_audit_log_path(project_root: &Path, session_id: uuid::Uuid) -> PathBuf {
    project_root
        .join(".akmon")
        .join("audit")
        .join(format!("{session_id}.jsonl"))
}

/// Resolves the audit file path: explicit `--audit-log` or the default under `.akmon/audit/`.
fn resolve_audit_log_path(
    project_root: &Path,
    session_id: uuid::Uuid,
    custom: Option<PathBuf>,
) -> PathBuf {
    match custom {
        Some(p) => p,
        None => default_audit_log_path(project_root, session_id),
    }
}

/// Default evidence path under `project_root`: `.akmon/evidence/{session_id}.json`.
fn default_evidence_path(project_root: &Path, session_id: uuid::Uuid) -> PathBuf {
    project_root
        .join(".akmon")
        .join("evidence")
        .join(format!("{session_id}.json"))
}

/// Resolves evidence output path: explicit `--evidence-path` or default under `.akmon/evidence/`.
fn resolve_evidence_path(
    project_root: &Path,
    session_id: uuid::Uuid,
    custom: Option<PathBuf>,
) -> PathBuf {
    match custom {
        Some(p) => p,
        None => default_evidence_path(project_root, session_id),
    }
}

fn build_evidence_artifact<S, G>(
    session: &AgentSession<S, G>,
    audit_log_path: &Path,
) -> EvidenceArtifact
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    let snapshot = session.evidence_data();
    let reliability = snapshot.reliability_metrics.clone();
    let replay = snapshot
        .replay_metadata
        .unwrap_or_else(|| replay_metadata_for_report(session));
    let (audit_chain_valid, session_final_hash, note) = match verify_audit_jsonl(audit_log_path) {
        Ok(s) => (true, s.session_final_hash, None),
        Err(e) => (
            false,
            None,
            Some(format!("audit chain validation failed: {e}")),
        ),
    };
    let total = snapshot.tools.len() as u64;
    let success = snapshot.tools.iter().filter(|t| t.success).count() as u64;
    let failure = total.saturating_sub(success);
    let mut artifact = EvidenceArtifact::new(
        snapshot.session_id,
        Utc::now(),
        replay,
        EvidenceAudit {
            audit_log_path: audit_log_path.to_string_lossy().into_owned(),
            audit_chain_valid,
            session_final_hash,
        },
        EvidencePolicy {
            allow: snapshot.policy.allow,
            deny: snapshot.policy.deny,
            prompted: snapshot.policy.prompted,
            decision_samples: snapshot.policy.decision_samples,
        },
        EvidenceTools {
            timeline: snapshot
                .tools
                .into_iter()
                .map(|t| EvidenceToolCall {
                    name: t.name,
                    success: t.success,
                    message: t.message,
                })
                .collect(),
            total,
            success,
            failure,
        },
        snapshot.files_touched,
        EvidenceVerification {
            outcomes: Vec::new(),
            unavailable_reason: Some("verification commands not collected in this run".into()),
        },
    );
    artifact.reliability_metrics = reliability;
    if let Some(n) = note {
        artifact.notes.push(n);
    }
    artifact
}

fn write_evidence_artifact<S, G>(
    session: &AgentSession<S, G>,
    audit_log_path: &Path,
    evidence_path: &Path,
) -> std::io::Result<()>
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    let artifact = build_evidence_artifact(session, audit_log_path);
    write_evidence_json(evidence_path, &artifact)
}

fn resolve_resume_session_id(cli: &Cli, project_root: &Path) -> Result<Option<uuid::Uuid>, String> {
    if cli.continue_last {
        let index = session_index::SessionIndex::load();
        let Some(entry) = index.get_for_project(project_root) else {
            return Err("No previous session found for this directory.".into());
        };
        let u = uuid::Uuid::parse_str(&entry.session_id)
            .map_err(|e| format!("invalid session id in index: {e}"))?;
        return Ok(Some(u));
    }
    if let Some(ref s) = cli.resume_session {
        return session_transcript::resolve_session_id_from_cli_arg(s).map(Some);
    }
    Ok(None)
}

fn sandbox_for_cli(
    project_root: PathBuf,
    has_git_root: bool,
    add_dirs: &[PathBuf],
) -> Arc<Sandbox> {
    let extra: Vec<PathBuf> = add_dirs
        .iter()
        .filter_map(|p| dunce::canonicalize(p).ok())
        .collect();
    if extra.is_empty() {
        Arc::new(Sandbox::with_git_root(project_root, has_git_root))
    } else {
        Arc::new(Sandbox::with_additional_roots_git(
            project_root,
            extra,
            has_git_root,
        ))
    }
}

fn model_messages_to_tui(msgs: Vec<Message>) -> Vec<akmon_tui::TuiMessage> {
    use akmon_tui::TuiMessage;
    msgs.into_iter()
        .filter_map(|m| match m.role {
            MessageRole::User => Some(TuiMessage::User { content: m.content }),
            MessageRole::Assistant => Some(TuiMessage::Assistant {
                content: m.content,
                complete: true,
            }),
            _ => None,
        })
        .collect()
}

fn exit_reason_ok<S, G>(session: &AgentSession<S, G>) -> ExitReason
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    match session.last_run_exit() {
        SessionRunExit::BudgetLimit => ExitReason::BudgetLimit,
        SessionRunExit::Completed => ExitReason::Completed,
    }
}

fn exit_reason_err(e: &AgentError) -> ExitReason {
    match e {
        AgentError::IterationLimitReached { .. } => ExitReason::MaxTurns,
        _ => ExitReason::Error,
    }
}

fn headless_persist<S, G>(
    project_root: &Path,
    session: &AgentSession<S, G>,
    model: &str,
    started_at: chrono::DateTime<chrono::Utc>,
) where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    let msgs: Vec<Message> = session.context_messages().to_vec();
    let started_str = started_at.to_rfc3339();
    if let Err(e) = session_transcript::save_headless_session_file(
        session_transcript::HeadlessSessionSnapshot {
            session_id: session.session_id(),
            project_root,
            model,
            messages: &msgs,
            started_at_rfc3339: &started_str,
            total_input_tokens: session.total_input_tokens(),
            total_cache_read_tokens: session.total_cache_read_tokens(),
            total_output_tokens: session.total_output_tokens(),
        },
    ) {
        eprintln!("akmon: warning: could not save session snapshot: {e}");
    }
    let mut index = session_index::SessionIndex::load();
    index.record(
        project_root,
        session_index::SessionEntry {
            session_id: session.session_id().to_string(),
            model: model.into(),
            started_at: started_str,
            turn_count: session.user_turns_finished,
        },
    );
}

/// A confirmation request denied without asking, because nobody could answer it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct UnattendedDenial {
    /// What the agent asked permission for.
    request: String,
    /// Why no approval could be collected.
    reason: &'static str,
}

/// Why a headless run cannot ask for approval, or `None` when it can prompt on the terminal.
fn no_approver_reason(output: OutputFormat, stdin_is_terminal: bool) -> Option<&'static str> {
    if output == OutputFormat::Json {
        Some("no interactive approver (--output json never prompts)")
    } else if !stdin_is_terminal {
        Some("no interactive approver (stdin is not a terminal)")
    } else {
        None
    }
}

/// Prints [`AgentEvent`]s for the TTY and forwards interactive policy replies.
///
/// Prompts go to stderr, so stdout carries only the agent's output. With `no_approver` set,
/// confirmations are denied without prompting and returned for the run report.
async fn run_event_printer(
    mut ev_rx: mpsc::Receiver<AgentEvent>,
    policy_tx: mpsc::Sender<InteractivePolicyReply>,
    output: OutputFormat,
    no_approver: Option<&'static str>,
) -> Vec<UnattendedDenial> {
    let mut unattended = Vec::new();
    while let Some(ev) = ev_rx.recv().await {
        match ev {
            AgentEvent::TextDelta { text } => {
                if output == OutputFormat::Text {
                    print!("{text}");
                    let _ = std::io::stdout().flush();
                }
            }
            AgentEvent::ToolCallDispatched { name, .. } => {
                if output == OutputFormat::Text {
                    println!("\n→ {name}");
                }
            }
            AgentEvent::ToolCallCompleted {
                name,
                success,
                message,
                ..
            } => {
                if output == OutputFormat::Text {
                    if success {
                        println!("✓ {name}");
                    } else {
                        eprintln!("✗ {name}: {message}");
                    }
                }
            }
            AgentEvent::StatusInfo { message } => {
                if output == OutputFormat::Text {
                    eprintln!("{message}");
                }
            }
            AgentEvent::SummarizationStarted => {
                if output == OutputFormat::Text {
                    eprintln!("akmon: context summarization started…");
                }
            }
            AgentEvent::ContextSummarized {
                messages_replaced,
                tokens_freed,
            } => {
                if output == OutputFormat::Text {
                    eprintln!(
                        "akmon: context summarized (messages_replaced={messages_replaced}, tokens_freed≈{tokens_freed})"
                    );
                }
            }
            AgentEvent::ConfirmationRequired {
                description,
                diff_preview,
            } => {
                eprintln!("{description}");
                if let Some(diff) = diff_preview {
                    let colored = akmon_tools::colorize_unified_diff(&diff);
                    eprint!("{colored}");
                }
                if let Some(reason) = no_approver {
                    eprintln!(
                        "akmon: denied: {reason}; allow it with a policy (--policy-profile, --policy-pack)"
                    );
                    unattended.push(UnattendedDenial {
                        request: description,
                        reason,
                    });
                    let _ = policy_tx.send(InteractivePolicyReply::deny()).await;
                    continue;
                }
                let line: String = tokio::task::spawn_blocking(|| {
                    eprint!("Allow? [y=once / Y=remember session / n=N]: ");
                    let _ = std::io::stderr().flush();
                    let mut buf = String::new();
                    let _ = std::io::stdin().read_line(&mut buf);
                    buf
                })
                .await
                .unwrap_or_default();
                let t = line.trim();
                let reply = if t == "Y" {
                    InteractivePolicyReply {
                        verdict: PolicyVerdict::Allow,
                        remember_for_session: true,
                        allow_all_writes_session: false,
                        shell_allow_prefix: None,
                    }
                } else if t.eq_ignore_ascii_case("y") {
                    InteractivePolicyReply::allow_once()
                } else {
                    InteractivePolicyReply::deny()
                };
                let _ = policy_tx.send(reply).await;
            }
            AgentEvent::UsageReport {
                input_tokens,
                cache_read_tokens,
                cache_creation_tokens,
                ..
            } => {
                if output == OutputFormat::Text
                    && (cache_read_tokens > 0 || cache_creation_tokens > 0)
                {
                    eprintln!(
                        "akmon: tokens — input:{input_tokens} cache_hit:{cache_read_tokens} cache_write:{cache_creation_tokens}"
                    );
                }
            }
            AgentEvent::Done => {
                if output == OutputFormat::Text {
                    println!("\nDone.");
                }
            }
            AgentEvent::Error { error, .. } => {
                if output == OutputFormat::Text {
                    eprintln!("{error}");
                }
            }
            _ => {}
        }
    }
    unattended
}

fn seed_project_dot_akmon_if_applicable(project_root: &Path, has_git_root: bool) {
    if !cli_project::should_ensure_project_dot_akmon(project_root, has_git_root) {
        return;
    }
    if let Err(e) = akmon_core::ensure_dot_akmon_layout(project_root) {
        eprintln!("akmon: warning: could not create .akmon directories: {e}");
    }
}

/// Whether the "no git repository found" sandbox notice is relevant for `command` (F-15).
///
/// Only paths that run the agent in a project sandbox (`chat`, the bare command, `init`) print it.
fn sandbox_warning_applies(command: Option<&Commands>) -> bool {
    matches!(command, None | Some(Commands::Chat | Commands::Init))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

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

    let Some(task) = cli.task.clone() else {
        seed_project_dot_akmon_if_applicable(&project_root, has_git_root);
        let global = load_user_global_config();
        let azure_ver = if cli.azure_api_version.is_empty() {
            global
                .azure_api_version
                .clone()
                .unwrap_or_else(|| "2024-02-01".into())
        } else {
            cli.azure_api_version.clone()
        };
        let akmon_content = match load_akmon_md(&project_root) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("akmon: warning: failed to read AKMON.md: {e}");
                None
            }
        };
        let has_akmon_md = project_root.join("AKMON.md").is_file();

        let mode_label = if cli.yes { "AUTO" } else { "INTERACTIVE" };
        let resolved_resume = match resolve_resume_session_id(&cli, &project_root) {
            Ok(x) => x,
            Err(e) => {
                exit_resume_session_error(&cli, e);
            }
        };
        let session_id = resolved_resume.unwrap_or_else(uuid::Uuid::new_v4);
        let resume_messages = if resolved_resume.is_some() {
            match session_transcript::load_resume_messages(session_id, &project_root) {
                Ok(m) => Some(model_messages_to_tui(m)),
                Err(e) => {
                    eprintln!("akmon: warning: could not load session transcript: {e}");
                    None
                }
            }
        } else {
            None
        };
        let audit_log_path =
            resolve_audit_log_path(&project_root, session_id, cli.audit_log.clone());

        let tui_config = TuiLaunchConfig {
            version: env!("CARGO_PKG_VERSION").to_string(),
            project_root: project_root.clone(),
            model_name: merged_cli_model(&cli, &global),
            mode_label: mode_label.to_string(),
            session_id,
            max_iterations: AgentConfig::default().max_iterations,
            anthropic_key: coalesce_opt(
                cli.anthropic_key.clone(),
                global.anthropic_api_key.clone(),
            ),
            openrouter_key: coalesce_opt(
                cli.openrouter_key.clone(),
                global.openrouter_api_key.clone(),
            ),
            openai_key: coalesce_opt(cli.openai_key.clone(), global.openai_api_key.clone()),
            groq_key: coalesce_opt(cli.groq_key.clone(), global.groq_api_key.clone()),
            azure_endpoint: coalesce_opt(
                cli.azure_endpoint.clone(),
                global.azure_openai_endpoint.clone(),
            ),
            azure_key: coalesce_opt(cli.azure_key.clone(), global.azure_openai_api_key.clone()),
            azure_api_version: azure_ver,
            bedrock: cli.bedrock,
            aws_region: cli.aws_region.clone(),
            openai_compatible_url: coalesce_opt(
                cli.openai_compatible_url.clone(),
                global.openai_compatible_url.clone(),
            ),
            openai_compatible_key: coalesce_opt(
                cli.openai_compatible_key.clone(),
                global.openai_compatible_api_key.clone(),
            ),
            ollama_url: effective_ollama_url(&cli, &global),
            shell_allow: cli.shell_allow.clone(),
            web_fetch: cli.web_fetch,
            yes_web: cli.yes_web,
            auto_yes: cli.yes,
            mcp_servers: merged_mcp_server_configs(&cli, &global)
                .into_iter()
                .map(|s| s.url)
                .collect(),
            audit_log_path,
            akmon_md: akmon_content,
            has_akmon_md,
            sandbox_has_git_root: has_git_root,
            auto_commit: cli.auto_commit,
            planner_model: planner_model_for_tui(&cli),
            display_theme: global.display.theme,
            session_display_name: cli.session_name.clone(),
            resume_messages,
            journal_resume: resolved_resume.is_some(),
            model_estimates: global.model_estimates.clone(),
        };
        return match akmon_tui::run_interactive(tui_config).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("akmon: TUI error: {e}");
                ExitCode::from(1)
            }
        };
    };

    seed_project_dot_akmon_if_applicable(&project_root, has_git_root);

    let akmon_content = match load_akmon_md(&project_root) {
        Ok(c) => c,
        Err(e) => {
            exit_early_config_error(&cli, format!("failed to read AKMON.md: {e}"), 2);
        }
    };

    if cli.plan && cli.architect {
        exit_early_config_error(&cli, "--plan cannot be combined with --architect".into(), 2);
    }

    if cli.output == OutputFormat::Text {
        eprintln!("akmon: project root: {}", project_root.display());
        match &akmon_content {
            Some(text) => eprintln!("akmon: AKMON.md loaded ({} bytes)", text.len()),
            None => eprintln!("akmon: AKMON.md not found (optional)"),
        }
    }

    let resolved_resume = match resolve_resume_session_id(&cli, &project_root) {
        Ok(x) => x,
        Err(e) => {
            exit_resume_session_error(&cli, e);
        }
    };
    let session_id = resolved_resume.unwrap_or_else(uuid::Uuid::new_v4);
    let headless_started_at = chrono::Utc::now();
    let resume_ctx: Vec<Message> = if resolved_resume.is_some() {
        session_transcript::load_resume_messages(session_id, &project_root).unwrap_or_else(|e| {
            eprintln!("akmon: warning: could not load session transcript: {e}");
            Vec::new()
        })
    } else {
        Vec::new()
    };

    let audit_log_path = resolve_audit_log_path(&project_root, session_id, cli.audit_log.clone());
    let evidence_path = resolve_evidence_path(&project_root, session_id, cli.evidence_path.clone());
    let global = load_user_global_config();
    let run_model = merged_cli_model(&cli, &global);
    let mcp_servers = merged_mcp_server_configs(&cli, &global);
    let journal_resume = resolved_resume.is_some();
    let agent_config = AgentConfig {
        session_id,
        auto_commit: cli.auto_commit,
        max_budget_usd: cli.max_budget_usd,
        fallback_model: cli.fallback_model.clone(),
        model_estimates: global.model_estimates.clone(),
        ..Default::default()
    };

    let resolved_policy = policy_cmd::resolve_effective_policy(
        &project_root,
        &global,
        &policy_cmd::PolicyResolutionOptions {
            profile: cli.policy_profile.map(Into::into),
            pack_paths: cli.policy_pack.clone(),
            override_path: cli.policy_override.clone(),
        }
        .with_cli_paths_relative_to(&cwd),
    );
    let policy_mode = match resolved_policy {
        Ok(Some(resolved)) => PolicyEngineMode::Configured(resolved.effective),
        Ok(None) => {
            if cli.yes {
                if cli.web_fetch && cli.yes_web {
                    PolicyEngineMode::AutoApproveReadsAndFetch {
                        confirm_writes: true,
                    }
                } else {
                    PolicyEngineMode::AutoApproveReads {
                        confirm_writes: true,
                    }
                }
            } else {
                PolicyEngineMode::Interactive
            }
        }
        Err(e) => {
            exit_early_config_error(&cli, format!("failed to resolve effective policy: {e}"), 2);
        }
    };
    let policy = Arc::new(PolicyEngine::new(policy_mode));
    let no_approver = no_approver_reason(cli.output, std::io::stdin().is_terminal());
    let sandbox = sandbox_for_cli(project_root.clone(), has_git_root, &cli.add_dirs);

    if cli.plan {
        let provider = match resolve_llm(&cli, &global, run_model.clone()) {
            Ok(p) => p,
            Err(e) => {
                exit_early_config_error(&cli, e.to_string(), 2);
            }
        };
        let tools = build_tool_registry(&cli.shell_allow, cli.web_fetch, has_git_root, true);
        let plan_agent_config = AgentConfig {
            auto_commit: false,
            ..agent_config.clone()
        };
        let journal = match open_or_resume_default_journal_handle(
            plan_agent_config.session_id,
            journal_resume,
        ) {
            Ok(j) => j,
            Err(e) => exit_early_config_error(&cli, format!("journal: {e}"), 2),
        };
        let mut session = match AgentSession::new(
            plan_agent_config,
            Arc::clone(&policy),
            provider,
            tools,
            Arc::clone(&sandbox),
            akmon_content.clone(),
            true,
            journal,
        ) {
            Ok(s) => s,
            Err(e) => exit_early_config_error(&cli, format!("session: {e}"), 2),
        };
        if !resume_ctx.is_empty() {
            session.restore_context_from_messages(resume_ctx.clone());
        }
        let (ev_tx, ev_rx) = mpsc::channel::<AgentEvent>(256);
        let (policy_tx, policy_rx) = mpsc::channel::<InteractivePolicyReply>(32);
        let printer = tokio::spawn(run_event_printer(ev_rx, policy_tx, cli.output, no_approver));
        let mut policy_opt = Some(policy_rx);
        let run_outcome = session
            .run(task.clone(), ev_tx, &mut policy_opt, &mut None, None)
            .await;
        drop(policy_opt);
        let unattended_denials = printer.await.unwrap_or_default();
        let plan_body = session.result_text().to_string();
        let saved_path = match akmon_core::save_plan_markdown(&project_root, &task, &plan_body) {
            Ok(p) => p,
            Err(e) => {
                exit_early_config_error(&cli, format!("failed to save plan: {e}"), 2);
            }
        };
        if cli.output == OutputFormat::Text {
            println!("{plan_body}");
            println!();
            println!("Plan saved to {}", saved_path.display());
            println!();
            println!("Review:  cat {}", saved_path.display());
            println!("Edit:    $EDITOR {}", saved_path.display());
            println!(
                "Implement: akmon --task 'implement the plan in {}'",
                saved_path.display()
            );
        }
        if let Err(e) = write_audit_jsonl(&audit_log_path, session.audit_events()) {
            eprintln!(
                "akmon: failed to write audit log {}: {e}",
                audit_log_path.display()
            );
        }
        if run_outcome.is_ok()
            && let Err(e) = write_evidence_artifact(&session, &audit_log_path, &evidence_path)
        {
            eprintln!(
                "akmon: warning: failed to write evidence artifact {}: {e}",
                evidence_path.display()
            );
        }
        let _ = write_handoff_file(&session, &project_root, &cli.model);
        headless_persist(&project_root, &session, &cli.model, headless_started_at);
        if cli.output == OutputFormat::Json {
            let (status, error_opt): (&'static str, Option<String>) = match &run_outcome {
                Ok(()) => ("success", None),
                Err(e) => ("error", Some(e.to_string())),
            };
            let exit_reason = match &run_outcome {
                Ok(()) => exit_reason_ok(&session),
                Err(e) => exit_reason_err(e),
            };
            let report = RunReport {
                session_id: session.session_id().to_string(),
                planner_session_id: None,
                status,
                exit_reason,
                result: plan_body,
                tool_calls: session.tool_call_summaries().to_vec(),
                error: error_opt,
                audit_log_path: audit_log_path.to_string_lossy().into_owned(),
                usage: RunUsageSummary {
                    total_input_tokens: session.total_input_tokens(),
                    total_cache_read_tokens: session.total_cache_read_tokens(),
                    total_output_tokens: session.total_output_tokens(),
                },
                cost_usd: session.total_cost_usd(),
                cache_read_tokens: u64::from(session.total_cache_read_tokens()),
                files_written: session
                    .modified_paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect(),
                replay_metadata: replay_metadata_for_report(&session),
                reliability_metrics: session.reliability_metrics(),
                unattended_denials,
                provider_resolution: Some(provider_resolution_for_cli(&cli)),
            };
            let json_line = match serde_json::to_string(&report) {
                Ok(s) => s,
                Err(e) => {
                    print_json_early_error_and_exit(format!("failed to serialize run report: {e}"));
                }
            };
            println!("{json_line}");
        }
        return match run_outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                if cli.output == OutputFormat::Text {
                    eprintln!("akmon: {e}");
                }
                exit_code_for_agent_error(&e)
            }
        };
    }

    if cli.architect {
        let planner_model = planner_model_for_tui(&cli);
        let provider_planner = match resolve_llm(&cli, &global, planner_model.clone()) {
            Ok(p) => p,
            Err(e) => {
                exit_early_config_error(&cli, e.to_string(), 2);
            }
        };
        let tools_planner =
            build_tool_registry(&cli.shell_allow, cli.web_fetch, has_git_root, true);
        // The planner records its own journal session: closing it ends that session, and a second
        // SessionEnd on the implementation session would make it fail verification.
        let planner_session_id = uuid::Uuid::new_v4();
        let planner_agent_config = AgentConfig {
            session_id: planner_session_id,
            auto_commit: false,
            ..agent_config.clone()
        };
        let journal = match open_or_resume_default_journal_handle(planner_session_id, false) {
            Ok(j) => j,
            Err(e) => exit_early_config_error(&cli, format!("journal: {e}"), 2),
        };
        let mut planner_session = match AgentSession::new(
            planner_agent_config,
            Arc::clone(&policy),
            provider_planner,
            tools_planner,
            Arc::clone(&sandbox),
            akmon_content.clone(),
            true,
            journal,
        ) {
            Ok(s) => s,
            Err(e) => exit_early_config_error(&cli, format!("session: {e}"), 2),
        };
        if !resume_ctx.is_empty() {
            planner_session.restore_context_from_messages(resume_ctx.clone());
        }
        let (ev_tx, ev_rx) = mpsc::channel::<AgentEvent>(256);
        let (policy_tx, policy_rx) = mpsc::channel::<InteractivePolicyReply>(32);
        let printer = tokio::spawn(run_event_printer(ev_rx, policy_tx, cli.output, no_approver));
        let mut policy_opt = Some(policy_rx);
        let plan_run = planner_session
            .run(task.clone(), ev_tx, &mut policy_opt, &mut None, None)
            .await;
        drop(policy_opt);
        let mut unattended_denials = printer.await.unwrap_or_default();
        if let Err(e) = plan_run {
            if let Err(audit_err) =
                write_audit_jsonl(&audit_log_path, planner_session.audit_events())
            {
                eprintln!(
                    "akmon: failed to write audit log {}: {audit_err}",
                    audit_log_path.display()
                );
            }
            if cli.output == OutputFormat::Text {
                eprintln!("akmon: {e}");
            }
            let code = exit_code_for_agent_error(&e);
            if cli.output == OutputFormat::Json {
                let mut report = build_run_report(
                    &cli,
                    &planner_session,
                    &Err(e),
                    planner_session.result_text().to_string(),
                    RunTotals::of(&planner_session),
                    &audit_log_path,
                    unattended_denials,
                );
                report.planner_session_id = Some(planner_session_id.to_string());
                print_run_report(&report);
            }
            return code;
        }
        let plan_text = planner_session.result_text().to_string();
        eprintln!("akmon: architect — plan complete (planner: {planner_model})");
        if let Err(e) = akmon_core::save_plan_markdown(&project_root, &task, &plan_text) {
            eprintln!("akmon: warning: failed to save plan file: {e}");
        }
        let planner_totals = RunTotals::of(&planner_session);
        let mut combined_audit: Vec<AuditEvent> = planner_session.audit_events().to_vec();
        // The journal is single-writer: release the planner's handle before reopening it.
        drop(planner_session);
        let provider_main = match resolve_llm(&cli, &global, run_model.clone()) {
            Ok(p) => p,
            Err(e) => {
                exit_early_config_error(&cli, e.to_string(), 2);
            }
        };
        let mut tools = build_tool_registry(&cli.shell_allow, cli.web_fetch, has_git_root, false);
        register_mcp_tools(&mut tools, &mcp_servers).await;
        let journal =
            match open_or_resume_default_journal_handle(agent_config.session_id, journal_resume) {
                Ok(j) => j,
                Err(e) => exit_early_config_error(&cli, format!("journal: {e}"), 2),
            };
        let mut session = match AgentSession::new(
            agent_config,
            Arc::clone(&policy),
            provider_main,
            tools,
            Arc::clone(&sandbox),
            akmon_content,
            false,
            journal,
        ) {
            Ok(s) => s,
            Err(e) => exit_early_config_error(&cli, format!("session: {e}"), 2),
        };
        let impl_task = format!(
            "Implement this plan exactly:\n\n{plan_text}\n\nOriginal task: {task}\n\nFollow the plan step by step.\nDo not deviate from the plan without explaining why."
        );
        let (ev_tx, ev_rx) = mpsc::channel::<AgentEvent>(256);
        let (policy_tx, policy_rx) = mpsc::channel::<InteractivePolicyReply>(32);
        let printer = tokio::spawn(run_event_printer(ev_rx, policy_tx, cli.output, no_approver));
        let mut policy_opt = Some(policy_rx);
        let run_outcome = session
            .run(impl_task, ev_tx, &mut policy_opt, &mut None, None)
            .await;
        drop(policy_opt);
        unattended_denials.extend(printer.await.unwrap_or_default());
        combined_audit.extend(session.audit_events().iter().cloned());
        if let Err(e) = write_audit_jsonl(&audit_log_path, &combined_audit) {
            eprintln!(
                "akmon: failed to write audit log {}: {e}",
                audit_log_path.display()
            );
        }
        if run_outcome.is_ok()
            && let Err(e) = write_evidence_artifact(&session, &audit_log_path, &evidence_path)
        {
            eprintln!(
                "akmon: warning: failed to write evidence artifact {}: {e}",
                evidence_path.display()
            );
        }
        let _ = write_handoff_file(&session, &project_root, &cli.model);
        headless_persist(&project_root, &session, &cli.model, headless_started_at);
        if cli.output == OutputFormat::Json {
            let mut report = build_run_report(
                &cli,
                &session,
                &run_outcome,
                session.result_text().to_string(),
                planner_totals.then(RunTotals::of(&session)),
                &audit_log_path,
                unattended_denials,
            );
            report.planner_session_id = Some(planner_session_id.to_string());
            print_run_report(&report);
        }
        return match run_outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                if cli.output == OutputFormat::Text {
                    eprintln!("akmon: {e}");
                }
                exit_code_for_agent_error(&e)
            }
        };
    }

    let provider = match resolve_llm(&cli, &global, run_model.clone()) {
        Ok(p) => p,
        Err(e) => {
            exit_early_config_error(&cli, e.to_string(), 2);
        }
    };

    let mut tools = build_tool_registry(&cli.shell_allow, cli.web_fetch, has_git_root, false);
    register_mcp_tools(&mut tools, &mcp_servers).await;

    let journal =
        match open_or_resume_default_journal_handle(agent_config.session_id, journal_resume) {
            Ok(j) => j,
            Err(e) => exit_early_config_error(&cli, format!("journal: {e}"), 2),
        };
    let mut session = match AgentSession::new(
        agent_config,
        Arc::clone(&policy),
        provider,
        tools,
        Arc::clone(&sandbox),
        akmon_content,
        false,
        journal,
    ) {
        Ok(s) => s,
        Err(e) => exit_early_config_error(&cli, format!("session: {e}"), 2),
    };

    if !resume_ctx.is_empty() {
        session.restore_context_from_messages(resume_ctx);
    }

    let (ev_tx, ev_rx) = mpsc::channel::<AgentEvent>(256);
    let (policy_tx, policy_rx) = mpsc::channel::<InteractivePolicyReply>(32);
    let printer = tokio::spawn(run_event_printer(ev_rx, policy_tx, cli.output, no_approver));

    let mut policy_opt = Some(policy_rx);
    let run_outcome = session
        .run(task, ev_tx, &mut policy_opt, &mut None, None)
        .await;

    drop(policy_opt);

    let unattended_denials = printer.await.unwrap_or_default();

    if let Err(e) = write_audit_jsonl(&audit_log_path, session.audit_events()) {
        eprintln!(
            "akmon: failed to write audit log {}: {e}",
            audit_log_path.display()
        );
    }
    if run_outcome.is_ok()
        && let Err(e) = write_evidence_artifact(&session, &audit_log_path, &evidence_path)
    {
        eprintln!(
            "akmon: warning: failed to write evidence artifact {}: {e}",
            evidence_path.display()
        );
    }

    let _ = write_handoff_file(&session, &project_root, &cli.model);

    headless_persist(&project_root, &session, &cli.model, headless_started_at);

    let audit_log_path_str = audit_log_path.to_string_lossy().into_owned();

    if cli.output == OutputFormat::Json {
        let (status, error_opt): (&'static str, Option<String>) = match &run_outcome {
            Ok(()) => ("success", None),
            Err(e) => ("error", Some(e.to_string())),
        };
        let exit_reason = match &run_outcome {
            Ok(()) => exit_reason_ok(&session),
            Err(e) => exit_reason_err(e),
        };
        let report = RunReport {
            session_id: session.session_id().to_string(),
            planner_session_id: None,
            status,
            exit_reason,
            result: session.result_text().to_string(),
            tool_calls: session.tool_call_summaries().to_vec(),
            error: error_opt,
            audit_log_path: audit_log_path_str,
            usage: RunUsageSummary {
                total_input_tokens: session.total_input_tokens(),
                total_cache_read_tokens: session.total_cache_read_tokens(),
                total_output_tokens: session.total_output_tokens(),
            },
            cost_usd: session.total_cost_usd(),
            cache_read_tokens: u64::from(session.total_cache_read_tokens()),
            files_written: session
                .modified_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            replay_metadata: replay_metadata_for_report(&session),
            reliability_metrics: session.reliability_metrics(),
            unattended_denials,
            provider_resolution: Some(provider_resolution_for_cli(&cli)),
        };
        let json_line = match serde_json::to_string(&report) {
            Ok(s) => s,
            Err(e) => {
                print_json_early_error_and_exit(format!("failed to serialize run report: {e}"));
            }
        };
        println!("{json_line}");
        return match run_outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(ref e) => exit_code_for_agent_error(e),
        };
    }

    match run_outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("akmon: {e}");
            exit_code_for_agent_error(&e)
        }
    }
}

fn exit_code_for_agent_error(e: &AgentError) -> ExitCode {
    match e {
        AgentError::PolicyDenied { .. } => ExitCode::from(3),
        AgentError::IterationLimitReached { .. }
        | AgentError::ModelError { .. }
        | AgentError::ToolError { .. }
        | AgentError::ResponseTruncated
        | AgentError::SessionFailed { .. }
        | AgentError::InvalidTransition { .. } => ExitCode::from(1),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use akmon_journal::{HashAlgorithm, MemoryObjectStore, MemorySessionGraph};
    use akmon_query::JournalHandle;
    use clap::CommandFactory;

    fn test_journal_sid(
        session_id: uuid::Uuid,
    ) -> JournalHandle<MemoryObjectStore, MemorySessionGraph> {
        let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
        let graph = Arc::new(Mutex::new(MemorySessionGraph::open_new(
            Arc::clone(&store),
            session_id,
        )));
        JournalHandle::new(store, graph)
    }

    fn reg(
        shell_allow: &[String],
        web_fetch: bool,
        has_git_root: bool,
        plan_mode: bool,
    ) -> Vec<Box<dyn akmon_tools::Tool>> {
        build_tool_registry(shell_allow, web_fetch, has_git_root, plan_mode)
    }

    #[test]
    fn shell_tool_omitted_without_allow_flags() {
        let t = reg(&[], false, false, false);
        assert!(!t.iter().any(|x| x.name() == "shell"));
    }

    #[test]
    fn shell_tool_registered_when_allow_patterns_present() {
        let t = reg(&["echo *".into()], false, false, false);
        assert!(t.iter().any(|x| x.name() == "shell"));
    }

    #[test]
    fn web_fetch_tool_omitted_without_flag() {
        let t = reg(&[], false, false, false);
        assert!(!t.iter().any(|x| x.name() == "web_fetch"));
    }

    #[test]
    fn web_fetch_tool_registered_when_flag_set() {
        let t = reg(&[], true, false, false);
        assert!(t.iter().any(|x| x.name() == "web_fetch"));
    }

    #[test]
    fn git_tool_registered_when_has_git_root() {
        let t = reg(&[], false, true, false);
        assert!(t.iter().any(|x| x.name() == "git"));
        let t2 = reg(&[], false, false, false);
        assert!(!t2.iter().any(|x| x.name() == "git"));
    }

    #[test]
    fn plan_mode_registry_has_reads_only() {
        let t = reg(&["echo *".into()], true, true, true);
        assert!(t.iter().any(|x| x.name() == "read_file"));
        assert!(t.iter().any(|x| x.name() == "list_directory"));
        assert!(t.iter().any(|x| x.name() == "search"));
        assert!(t.iter().any(|x| x.name() == "web_fetch"));
        assert!(!t.iter().any(|x| x.name() == "write_file"));
        assert!(!t.iter().any(|x| x.name() == "shell"));
        assert!(!t.iter().any(|x| x.name() == "git"));
    }

    #[test]
    fn run_report_json_has_expected_shape() {
        let report = RunReport {
            session_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            planner_session_id: None,
            status: "success",
            exit_reason: ExitReason::Completed,
            result: "hello".into(),
            tool_calls: vec![ToolCallSummary {
                name: "read_file".into(),
                success: true,
                message: "ok".into(),
            }],
            error: None,
            audit_log_path: "/tmp/x.jsonl".into(),
            usage: RunUsageSummary {
                total_input_tokens: 10,
                total_cache_read_tokens: 3,
                total_output_tokens: 7,
            },
            cost_usd: 0.01,
            cache_read_tokens: 3,
            files_written: vec!["src/main.rs".into()],
            replay_metadata: ReplayMetadata {
                hash_algorithm: REPLAY_HASH_ALGORITHM.into(),
                provider_name: "ollama".into(),
                model_id: "llama3.2".into(),
                session_id: "550e8400-e29b-41d4-a716-446655440000".into(),
                policy_hash: "a".repeat(64),
                config_hash: "b".repeat(64),
                tool_registry_hash: "c".repeat(64),
                prompt_assembly_hash: Some("d".repeat(64)),
            },
            reliability_metrics: RunReliabilityMetrics {
                tool_calls_total: 1,
                tool_calls_success: 1,
                tool_calls_failure: 0,
                tool_latency_ms_total: 12,
                tool_latency_ms_avg: 12,
                tool_latency_ms_p95: Some(12),
                policy_denials_total: 0,
                retries_total: 0,
                timeouts_total: 0,
            },
            unattended_denials: Vec::new(),
            provider_resolution: None,
        };
        let v = serde_json::to_value(&report).expect("serialize");
        assert_eq!(v["session_id"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(v["status"], "success");
        assert_eq!(v["exit_reason"], "completed");
        assert_eq!(v["result"], "hello");
        assert!(v["error"].is_null());
        assert_eq!(v["audit_log_path"], "/tmp/x.jsonl");
        assert_eq!(v["usage"]["total_input_tokens"], 10);
        assert_eq!(v["usage"]["total_cache_read_tokens"], 3);
        assert_eq!(v["usage"]["total_output_tokens"], 7);
        assert_eq!(v["cost_usd"], 0.01);
        assert_eq!(v["cache_read_tokens"], 3);
        let files = v["files_written"].as_array().expect("files");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0], "src/main.rs");
        let tools = v["tool_calls"].as_array().expect("array");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "read_file");
        assert_eq!(tools[0]["success"], true);
        assert_eq!(tools[0]["message"], "ok");
        assert_eq!(v["replay_metadata"]["hash_algorithm"], "sha256");
        assert_eq!(v["replay_metadata"]["provider_name"], "ollama");
        assert_eq!(v["replay_metadata"]["model_id"], "llama3.2");
        assert_eq!(
            v["replay_metadata"]["policy_hash"]
                .as_str()
                .map(|s| s.len()),
            Some(64)
        );
        assert_eq!(v["reliability_metrics"]["tool_calls_total"], 1);
        assert_eq!(v["reliability_metrics"]["tool_latency_ms_avg"], 12);
        assert!(v.get("provider_resolution").is_none());
    }

    #[test]
    fn run_report_reliability_metrics_is_additive_to_existing_schema() {
        let report = RunReport {
            session_id: "s".into(),
            planner_session_id: None,
            status: "success",
            exit_reason: ExitReason::Completed,
            result: "ok".into(),
            tool_calls: vec![],
            error: None,
            audit_log_path: "/tmp/audit.jsonl".into(),
            usage: RunUsageSummary {
                total_input_tokens: 1,
                total_cache_read_tokens: 0,
                total_output_tokens: 1,
            },
            cost_usd: 0.0,
            cache_read_tokens: 0,
            files_written: vec!["src/lib.rs".into()],
            replay_metadata: ReplayMetadata {
                hash_algorithm: REPLAY_HASH_ALGORITHM.into(),
                provider_name: "ollama".into(),
                model_id: "llama3.2".into(),
                session_id: "s".into(),
                policy_hash: "a".repeat(64),
                config_hash: "b".repeat(64),
                tool_registry_hash: "c".repeat(64),
                prompt_assembly_hash: None,
            },
            reliability_metrics: RunReliabilityMetrics::default(),
            unattended_denials: Vec::new(),
            provider_resolution: None,
        };
        let v = serde_json::to_value(&report).expect("serialize");
        assert!(v.get("session_id").is_some());
        assert!(v.get("tool_calls").is_some());
        assert!(v.get("usage").is_some());
        assert!(v.get("replay_metadata").is_some());
        assert!(v.get("reliability_metrics").is_some());
    }

    #[test]
    fn evidence_path_defaults_under_dot_akmon() {
        let root = std::path::Path::new("/tmp/proj");
        let session_id = uuid::Uuid::nil();
        let p = default_evidence_path(root, session_id);
        assert_eq!(
            p,
            root.join(".akmon/evidence/00000000-0000-0000-0000-000000000000.json")
        );
    }

    #[test]
    fn evidence_path_override_is_used() {
        let root = std::path::Path::new("/tmp/proj");
        let session_id = uuid::Uuid::nil();
        let custom = PathBuf::from("/tmp/custom-evidence.json");
        let p = resolve_evidence_path(root, session_id, Some(custom.clone()));
        assert_eq!(p, custom);
    }

    #[test]
    fn t_verify_subcommand_parses_session_id() {
        let cli = Cli::try_parse_from(["akmon", "verify", "550e8400-e29b-41d4-a716-446655440000"])
            .expect("parse verify");
        match cli.command {
            Some(Commands::Verify {
                session_id,
                journal,
                format,
                verbose,
            }) => {
                assert_eq!(
                    session_id.to_string(),
                    "550e8400-e29b-41d4-a716-446655440000"
                );
                assert!(journal.is_none());
                assert_eq!(format, VerifyFormat::Human);
                assert!(!verbose);
            }
            other => panic!("expected verify command, got {other:?}"),
        }
    }

    #[test]
    fn t_replay_subcommand_parses_session_id() {
        let cli = Cli::try_parse_from(["akmon", "replay", "550e8400-e29b-41d4-a716-446655440000"])
            .expect("parse replay");
        match cli.command {
            Some(Commands::Replay(args)) => {
                assert_eq!(
                    args.session_id.to_string(),
                    "550e8400-e29b-41d4-a716-446655440000"
                );
                assert!(args.journal.is_none());
                assert_eq!(args.mode, ReplayModeArg::Default);
                assert!(!args.persist);
                assert!(args.persist_to.is_none());
                assert_eq!(args.format, ReplayFormat::Human);
            }
            other => panic!("expected replay command, got {other:?}"),
        }
    }

    #[test]
    fn t_replay_subcommand_parses_all_flags() {
        let cli = Cli::try_parse_from([
            "akmon",
            "replay",
            "550e8400-e29b-41d4-a716-446655440000",
            "--journal",
            "/tmp/source-journal",
            "--mode",
            "strict",
            "--persist",
            "--persist-to",
            "/tmp/replay-journal",
            "--format",
            "json",
        ])
        .expect("parse replay flags");
        match cli.command {
            Some(Commands::Replay(args)) => {
                assert_eq!(args.journal, Some(PathBuf::from("/tmp/source-journal")));
                assert_eq!(args.mode, ReplayModeArg::Strict);
                assert!(args.persist);
                assert_eq!(args.persist_to, Some(PathBuf::from("/tmp/replay-journal")));
                assert_eq!(args.format, ReplayFormat::Json);
            }
            other => panic!("expected replay command, got {other:?}"),
        }
    }

    #[test]
    fn t_replay_subcommand_rejects_persist_to_without_persist() {
        let err = Cli::try_parse_from([
            "akmon",
            "replay",
            "550e8400-e29b-41d4-a716-446655440000",
            "--persist-to",
            "/tmp/replay-journal",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("--persist") && rendered.contains("--persist-to"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_replay_subcommand_rejects_persist_without_persist_to() {
        let err = Cli::try_parse_from([
            "akmon",
            "replay",
            "550e8400-e29b-41d4-a716-446655440000",
            "--persist",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("--persist") && rendered.contains("--persist-to"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_replay_subcommand_rejects_invalid_mode() {
        let err = Cli::try_parse_from([
            "akmon",
            "replay",
            "550e8400-e29b-41d4-a716-446655440000",
            "--mode",
            "aggressive",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value") || rendered.contains("possible values"),
            "unexpected clap error: {rendered}"
        );
    }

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

    #[test]
    fn t_verify_subcommand_parses_optional_flags() {
        let cli = Cli::try_parse_from([
            "akmon",
            "verify",
            "550e8400-e29b-41d4-a716-446655440000",
            "--journal",
            "/tmp/journal.redb",
            "--format",
            "json",
            "--verbose",
        ])
        .expect("parse verify flags");
        match cli.command {
            Some(Commands::Verify {
                session_id,
                journal,
                format,
                verbose,
            }) => {
                assert_eq!(
                    session_id.to_string(),
                    "550e8400-e29b-41d4-a716-446655440000"
                );
                assert_eq!(journal, Some(PathBuf::from("/tmp/journal.redb")));
                assert_eq!(format, VerifyFormat::Json);
                assert!(verbose);
            }
            other => panic!("expected verify command, got {other:?}"),
        }
    }

    #[test]
    fn t_verify_subcommand_rejects_invalid_uuid() {
        let err = Cli::try_parse_from(["akmon", "verify", "not-a-uuid"]).expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value")
                || rendered.contains("invalid character")
                || rendered.contains("UUID"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_inspect_subcommand_parses_session_id() {
        let cli = Cli::try_parse_from(["akmon", "inspect", "550e8400-e29b-41d4-a716-446655440000"])
            .expect("parse inspect");
        match cli.command {
            Some(Commands::Inspect {
                session_id,
                journal,
                format,
                verbose,
                resolve,
                binary,
            }) => {
                assert_eq!(
                    session_id.to_string(),
                    "550e8400-e29b-41d4-a716-446655440000"
                );
                assert!(journal.is_none());
                assert_eq!(format, InspectFormat::Human);
                assert!(!verbose);
                assert!(!resolve);
                assert_eq!(binary, BinaryMode::Meta);
            }
            other => panic!("expected inspect command, got {other:?}"),
        }
    }

    #[test]
    fn t_inspect_subcommand_parses_optional_flags() {
        let cli = Cli::try_parse_from([
            "akmon",
            "inspect",
            "550e8400-e29b-41d4-a716-446655440000",
            "--journal",
            "/tmp/journal.redb",
            "--format",
            "json",
            "--verbose",
            "--resolve",
            "--binary",
            "hex",
        ])
        .expect("parse inspect flags");
        match cli.command {
            Some(Commands::Inspect {
                session_id,
                journal,
                format,
                verbose,
                resolve,
                binary,
            }) => {
                assert_eq!(
                    session_id.to_string(),
                    "550e8400-e29b-41d4-a716-446655440000"
                );
                assert_eq!(journal, Some(PathBuf::from("/tmp/journal.redb")));
                assert_eq!(format, InspectFormat::Json);
                assert!(verbose);
                assert!(resolve);
                assert_eq!(binary, BinaryMode::Hex);
            }
            other => panic!("expected inspect command, got {other:?}"),
        }
    }

    #[test]
    fn t_inspect_subcommand_rejects_invalid_uuid() {
        let err = Cli::try_parse_from(["akmon", "inspect", "not-a-uuid"]).expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value")
                || rendered.contains("invalid character")
                || rendered.contains("UUID"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_inspect_subcommand_rejects_invalid_format() {
        let err = Cli::try_parse_from([
            "akmon",
            "inspect",
            "550e8400-e29b-41d4-a716-446655440000",
            "--format",
            "yaml",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value") || rendered.contains("possible values"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_inspect_subcommand_rejects_invalid_binary_mode() {
        let err = Cli::try_parse_from([
            "akmon",
            "inspect",
            "550e8400-e29b-41d4-a716-446655440000",
            "--binary",
            "raw",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value") || rendered.contains("possible values"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_format_resolved_human_long_line_with_multibyte_chars() {
        let mut line = String::new();
        while line.len() < 1100 {
            line.push_str("你好");
        }
        assert!(
            !line.is_char_boundary(RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES),
            "byte {RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES} must fall inside a multi-byte character (你好 is 6 bytes; 1020 + 4 = 1024)"
        );
        assert!(
            line.len() > RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES,
            "need a line longer than preview cap"
        );
        let text = format!("{line}\nrest");
        let hash = akmon_journal::Hash::from_bytes(HashAlgorithm::Sha256, [0u8; 32]);
        let rendered =
            format_resolved_human("value", &hash, Some(text.into_bytes()), BinaryMode::Meta);
        assert!(!rendered.is_empty());
        assert!(
            rendered
                .iter()
                .any(|entry| entry.contains("truncated, full hash"))
        );
    }

    #[test]
    fn t_redact_subcommand_parses_required_flags() {
        let cli = Cli::try_parse_from([
            "akmon",
            "redact",
            "550e8400-e29b-41d4-a716-446655440000",
            "--output",
            "out.akmon",
            "--object",
            "abc",
            "--reason",
            "test",
        ])
        .expect("parse redact");
        match cli.command {
            Some(Commands::Redact(args)) => {
                assert_eq!(
                    args.session_id.to_string(),
                    "550e8400-e29b-41d4-a716-446655440000"
                );
                assert_eq!(args.output, PathBuf::from("out.akmon"));
                assert_eq!(args.object, vec!["abc".to_owned()]);
                assert_eq!(args.reason, "test");
                assert!(args.journal.is_none());
                assert_eq!(args.format, redact_cmd::RedactFormat::Human);
            }
            other => panic!("expected redact command, got {other:?}"),
        }
    }

    #[test]
    fn t_redact_subcommand_parses_repeatable_objects() {
        let cli = Cli::try_parse_from([
            "akmon",
            "redact",
            "550e8400-e29b-41d4-a716-446655440000",
            "--output",
            "out.akmon",
            "--object",
            "abc",
            "--object",
            "def",
            "--reason",
            "test",
        ])
        .expect("parse redact");
        match cli.command {
            Some(Commands::Redact(args)) => {
                assert_eq!(args.object, vec!["abc".to_owned(), "def".to_owned()]);
            }
            other => panic!("expected redact command, got {other:?}"),
        }
    }

    #[test]
    fn t_redact_subcommand_parses_optional_journal() {
        let cli = Cli::try_parse_from([
            "akmon",
            "redact",
            "550e8400-e29b-41d4-a716-446655440000",
            "--output",
            "out.akmon",
            "--object",
            "abc",
            "--reason",
            "test",
            "--journal",
            "/tmp/journal.redb",
        ])
        .expect("parse redact");
        match cli.command {
            Some(Commands::Redact(args)) => {
                assert_eq!(args.journal, Some(PathBuf::from("/tmp/journal.redb")));
            }
            other => panic!("expected redact command, got {other:?}"),
        }
    }

    #[test]
    fn t_redact_subcommand_rejects_missing_session_id() {
        let err = Cli::try_parse_from([
            "akmon",
            "redact",
            "--output",
            "out.akmon",
            "--object",
            "abc",
            "--reason",
            "test",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("required arguments were not provided")
                || rendered.contains("<SESSION_ID>")
                || rendered.contains("Usage:"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_redact_subcommand_rejects_missing_output() {
        let err = Cli::try_parse_from([
            "akmon",
            "redact",
            "550e8400-e29b-41d4-a716-446655440000",
            "--object",
            "abc",
            "--reason",
            "test",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("required arguments were not provided")
                || rendered.contains("--output")
                || rendered.contains("Usage:"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_redact_subcommand_rejects_missing_object() {
        let err = Cli::try_parse_from([
            "akmon",
            "redact",
            "550e8400-e29b-41d4-a716-446655440000",
            "--output",
            "out.akmon",
            "--reason",
            "test",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("required arguments were not provided")
                || rendered.contains("--object")
                || rendered.contains("Usage:"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_redact_subcommand_rejects_missing_reason() {
        let err = Cli::try_parse_from([
            "akmon",
            "redact",
            "550e8400-e29b-41d4-a716-446655440000",
            "--output",
            "out.akmon",
            "--object",
            "abc",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("required arguments were not provided")
                || rendered.contains("--reason")
                || rendered.contains("Usage:"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_redact_subcommand_rejects_invalid_uuid() {
        let err = Cli::try_parse_from([
            "akmon",
            "redact",
            "not-a-uuid",
            "--output",
            "out.akmon",
            "--object",
            "abc",
            "--reason",
            "test",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value")
                || rendered.contains("invalid character")
                || rendered.contains("UUID"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_redact_subcommand_rejects_invalid_format() {
        let err = Cli::try_parse_from([
            "akmon",
            "redact",
            "550e8400-e29b-41d4-a716-446655440000",
            "--output",
            "out.akmon",
            "--object",
            "abc",
            "--reason",
            "test",
            "--format",
            "yaml",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value") || rendered.contains("possible values"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_redact_subcommand_accepts_default_format() {
        let cli = Cli::try_parse_from([
            "akmon",
            "redact",
            "550e8400-e29b-41d4-a716-446655440000",
            "--output",
            "out.akmon",
            "--object",
            "abc",
            "--reason",
            "test",
        ])
        .expect("parse redact");
        match cli.command {
            Some(Commands::Redact(args)) => {
                assert_eq!(args.format, redact_cmd::RedactFormat::Human)
            }
            other => panic!("expected redact command, got {other:?}"),
        }
    }

    #[test]
    fn t_bundle_export_subcommand_parses_session_id() {
        let cli = Cli::try_parse_from([
            "akmon",
            "bundle",
            "export",
            "550e8400-e29b-41d4-a716-446655440000",
        ])
        .expect("parse bundle export");
        match cli.command {
            Some(Commands::Bundle(bundle)) => match bundle.command {
                bundle_cmd::BundleCommands::Export(args) => {
                    assert_eq!(
                        args.session_id.to_string(),
                        "550e8400-e29b-41d4-a716-446655440000"
                    );
                    assert!(args.output.is_none());
                    assert!(args.journal.is_none());
                    assert_eq!(args.format, bundle_cmd::BundleExportFormat::Human);
                }
                _ => panic!("expected bundle export command"),
            },
            other => panic!("expected bundle export command, got {other:?}"),
        }
    }

    #[test]
    fn t_bundle_export_subcommand_parses_optional_flags() {
        let cli = Cli::try_parse_from([
            "akmon",
            "bundle",
            "export",
            "550e8400-e29b-41d4-a716-446655440000",
            "--output",
            "/tmp/session.akmon",
            "--journal",
            "/tmp/journal.redb",
            "--format",
            "json",
        ])
        .expect("parse bundle export flags");
        match cli.command {
            Some(Commands::Bundle(bundle)) => match bundle.command {
                bundle_cmd::BundleCommands::Export(args) => {
                    assert_eq!(
                        args.session_id.to_string(),
                        "550e8400-e29b-41d4-a716-446655440000"
                    );
                    assert_eq!(args.output, Some(PathBuf::from("/tmp/session.akmon")));
                    assert_eq!(args.journal, Some(PathBuf::from("/tmp/journal.redb")));
                    assert_eq!(args.format, bundle_cmd::BundleExportFormat::Json);
                }
                _ => panic!("expected bundle export command"),
            },
            other => panic!("expected bundle export command, got {other:?}"),
        }
    }

    #[test]
    fn t_bundle_export_subcommand_rejects_invalid_uuid() {
        let err = Cli::try_parse_from(["akmon", "bundle", "export", "not-a-uuid"])
            .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value")
                || rendered.contains("invalid character")
                || rendered.contains("UUID"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_bundle_export_subcommand_rejects_missing_uuid() {
        let err = Cli::try_parse_from(["akmon", "bundle", "export"]).expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("required arguments were not provided")
                || rendered.contains("<SESSION_ID>")
                || rendered.contains("Usage:"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_bundle_subcommand_without_subcommand_rejected() {
        let err = Cli::try_parse_from(["akmon", "bundle"]).expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("subcommand")
                || rendered.contains("required")
                || rendered.contains("Usage:"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_bundle_export_format_invalid_value_rejected() {
        let err = Cli::try_parse_from([
            "akmon",
            "bundle",
            "export",
            "550e8400-e29b-41d4-a716-446655440000",
            "--format",
            "yaml",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value") || rendered.contains("possible values"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_bundle_subcommand_lists_export_and_import() {
        let mut cmd = Cli::command();
        let bundle_cmd = cmd
            .find_subcommand_mut("bundle")
            .expect("bundle subcommand");
        let names: std::collections::HashSet<String> = bundle_cmd
            .get_subcommands()
            .map(|s| s.get_name().to_owned())
            .collect();
        assert!(names.contains("export"));
        assert!(names.contains("import"));
    }

    #[test]
    fn t_bundle_import_subcommand_parses_bundle_path() {
        let cli = Cli::try_parse_from(["akmon", "bundle", "import", "test.akmon"]).expect("parse");
        match cli.command {
            Some(Commands::Bundle(bundle)) => match bundle.command {
                bundle_cmd::BundleCommands::Import(args) => {
                    assert_eq!(args.bundle, PathBuf::from("test.akmon"));
                    assert!(args.journal.is_none());
                    assert_eq!(args.format, bundle_cmd::BundleImportFormat::Human);
                    assert!(!args.verify_only);
                    assert!(!args.allow_extra_files);
                    assert!(args.rename_to.is_none());
                }
                _ => panic!("expected bundle import command"),
            },
            other => panic!("expected bundle import command, got {other:?}"),
        }
    }

    #[test]
    fn t_bundle_import_subcommand_parses_optional_flags() {
        let cli = Cli::try_parse_from([
            "akmon",
            "bundle",
            "import",
            "audit.akmon",
            "--journal",
            "/data/journal",
            "--format",
            "json",
            "--verify-only",
            "--allow-extra-files",
            "--rename-to",
            "7c9e6679-7425-40de-944b-e07fc1f90ae7",
        ])
        .expect("parse import flags");
        match cli.command {
            Some(Commands::Bundle(bundle)) => match bundle.command {
                bundle_cmd::BundleCommands::Import(args) => {
                    assert_eq!(args.bundle, PathBuf::from("audit.akmon"));
                    assert_eq!(args.journal, Some(PathBuf::from("/data/journal")));
                    assert_eq!(args.format, bundle_cmd::BundleImportFormat::Json);
                    assert!(args.verify_only);
                    assert!(args.allow_extra_files);
                    assert_eq!(
                        args.rename_to,
                        Some(
                            uuid::Uuid::parse_str("7c9e6679-7425-40de-944b-e07fc1f90ae7").unwrap()
                        )
                    );
                }
                _ => panic!("expected bundle import command"),
            },
            other => panic!("expected bundle import command, got {other:?}"),
        }
    }

    #[test]
    fn t_bundle_import_subcommand_rejects_missing_bundle_path() {
        let err = Cli::try_parse_from(["akmon", "bundle", "import"]).expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("required arguments were not provided")
                || rendered.contains("<BUNDLE>")
                || rendered.contains("Usage:"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_bundle_import_subcommand_rejects_invalid_rename_uuid() {
        let err = Cli::try_parse_from([
            "akmon",
            "bundle",
            "import",
            "x.akmon",
            "--rename-to",
            "invalid_value",
        ])
        .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value")
                || rendered.contains("invalid character")
                || rendered.contains("UUID"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_bundle_import_format_invalid_value_rejected() {
        let err = Cli::try_parse_from(["akmon", "bundle", "import", "x.akmon", "--format", "yaml"])
            .expect_err("must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("invalid value") || rendered.contains("possible values"),
            "unexpected clap error: {rendered}"
        );
    }

    #[test]
    fn t_bundle_import_verify_only_flag_default_false() {
        let cli = Cli::try_parse_from(["akmon", "bundle", "import", "b.akmon"]).expect("parse");
        match cli.command {
            Some(Commands::Bundle(bundle)) => match bundle.command {
                bundle_cmd::BundleCommands::Import(args) => assert!(!args.verify_only),
                _ => panic!("expected import"),
            },
            _ => panic!("expected bundle import"),
        }
    }

    #[test]
    fn t_bundle_import_allow_extra_files_flag_default_false() {
        let cli = Cli::try_parse_from(["akmon", "bundle", "import", "b.akmon"]).expect("parse");
        match cli.command {
            Some(Commands::Bundle(bundle)) => match bundle.command {
                bundle_cmd::BundleCommands::Import(args) => assert!(!args.allow_extra_files),
                _ => panic!("expected import"),
            },
            _ => panic!("expected bundle import"),
        }
    }

    #[test]
    fn evidence_writer_uses_default_path() {
        let dir = tempfile::tempdir().expect("tmp");
        let session_id = uuid::Uuid::new_v4();
        let audit_path = dir.path().join("audit.jsonl");
        write_audit_jsonl(
            &audit_path,
            &[AuditEvent::AgentStep {
                session_id: session_id.to_string(),
                timestamp: Utc::now(),
                description: "step".into(),
            }],
        )
        .expect("write audit");
        let sandbox = Arc::new(Sandbox::new(dir.path()));
        let session = AgentSession::new(
            AgentConfig {
                session_id,
                ..Default::default()
            },
            Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
            Arc::new(akmon_models::OllamaBackend::new(
                "http://localhost:11434",
                "llama3.2",
            )),
            vec![],
            sandbox,
            None,
            false,
            test_journal_sid(session_id),
        )
        .expect("session");
        let default_path = default_evidence_path(dir.path(), session_id);
        write_evidence_artifact(&session, &audit_path, &default_path).expect("write evidence");
        assert!(default_path.is_file());
    }

    #[test]
    fn evidence_writer_uses_override_path() {
        let dir = tempfile::tempdir().expect("tmp");
        let session_id = uuid::Uuid::new_v4();
        let audit_path = dir.path().join("audit.jsonl");
        write_audit_jsonl(
            &audit_path,
            &[AuditEvent::AgentStep {
                session_id: session_id.to_string(),
                timestamp: Utc::now(),
                description: "step".into(),
            }],
        )
        .expect("write audit");
        let sandbox = Arc::new(Sandbox::new(dir.path()));
        let session = AgentSession::new(
            AgentConfig {
                session_id,
                ..Default::default()
            },
            Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
            Arc::new(akmon_models::OllamaBackend::new(
                "http://localhost:11434",
                "llama3.2",
            )),
            vec![],
            sandbox,
            None,
            false,
            test_journal_sid(session_id),
        )
        .expect("session");
        let custom = dir.path().join("custom").join("evidence.json");
        write_evidence_artifact(&session, &audit_path, &custom).expect("write evidence");
        assert!(custom.is_file());
    }

    #[test]
    fn evidence_writer_includes_reliability_metrics_block() {
        let dir = tempfile::tempdir().expect("tmp");
        let session_id = uuid::Uuid::new_v4();
        let audit_path = dir.path().join("audit.jsonl");
        write_audit_jsonl(
            &audit_path,
            &[AuditEvent::AgentStep {
                session_id: session_id.to_string(),
                timestamp: Utc::now(),
                description: "step".into(),
            }],
        )
        .expect("write audit");
        let sandbox = Arc::new(Sandbox::new(dir.path()));
        let session = AgentSession::new(
            AgentConfig {
                session_id,
                ..Default::default()
            },
            Arc::new(PolicyEngine::new(PolicyEngineMode::DenyAll)),
            Arc::new(akmon_models::OllamaBackend::new(
                "http://localhost:11434",
                "llama3.2",
            )),
            vec![],
            sandbox,
            None,
            false,
            test_journal_sid(session_id),
        )
        .expect("session");
        let evidence_path = dir.path().join("evidence.json");
        write_evidence_artifact(&session, &audit_path, &evidence_path).expect("write evidence");
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&evidence_path).expect("read"))
                .expect("json");
        assert!(parsed.get("reliability_metrics").is_some());
        assert_eq!(parsed["reliability_metrics"]["tool_calls_total"], 0);
    }

    #[test]
    fn agent_flags_are_global_and_parse_after_the_subcommand() {
        // F-6: documented as global, so they must work after `chat` as well as before it.
        let cli = Cli::try_parse_from([
            "akmon",
            "chat",
            "--web-fetch",
            "--yes-web",
            "--shell-allow",
            "cargo *",
            "--mcp-server",
            "http://127.0.0.1:9/mcp",
            "--audit-log",
            "a.jsonl",
            "--evidence-path",
            "e.json",
        ])
        .expect("global agent flags after the subcommand");
        assert!(cli.web_fetch && cli.yes_web);
        assert_eq!(cli.shell_allow, vec!["cargo *".to_owned()]);
        assert_eq!(cli.mcp_server, vec!["http://127.0.0.1:9/mcp".to_owned()]);
        assert_eq!(cli.audit_log, Some(PathBuf::from("a.jsonl")));
        assert_eq!(cli.evidence_path, Some(PathBuf::from("e.json")));
    }

    #[test]
    fn run_totals_add_up_across_sessions() {
        let totals = |input, latency, p95, file: &str| RunTotals {
            tool_calls: vec![ToolCallSummary {
                name: "read_file".into(),
                success: true,
                message: "ok".into(),
            }],
            input_tokens: input,
            cache_read_tokens: 1,
            output_tokens: 2,
            cost_usd: 0.25,
            files_written: vec![file.to_owned()],
            metrics: RunReliabilityMetrics {
                tool_calls_total: 1,
                tool_calls_success: 1,
                tool_latency_ms_total: latency,
                tool_latency_ms_avg: latency,
                tool_latency_ms_p95: p95,
                policy_denials_total: 1,
                ..RunReliabilityMetrics::default()
            },
        };
        let both = totals(10, 4, Some(4), "a").then(totals(5, 8, Some(8), "a"));
        assert_eq!(both.input_tokens, 15);
        assert_eq!(both.cache_read_tokens, 2);
        assert_eq!(both.output_tokens, 4);
        assert!((both.cost_usd - 0.5).abs() < 1e-9);
        assert_eq!(both.tool_calls.len(), 2);
        assert_eq!(both.files_written, vec!["a".to_owned()]);
        assert_eq!(both.metrics.tool_calls_total, 2);
        assert_eq!(both.metrics.tool_latency_ms_avg, 6);
        assert_eq!(both.metrics.tool_latency_ms_p95, None);
        assert_eq!(both.metrics.policy_denials_total, 2);
        let idle = RunTotals::default().then(totals(5, 8, Some(8), "b"));
        assert_eq!(idle.metrics.tool_latency_ms_p95, Some(8));
    }

    #[test]
    fn only_text_mode_on_a_terminal_can_prompt() {
        assert!(no_approver_reason(OutputFormat::Text, true).is_none());
        assert!(no_approver_reason(OutputFormat::Text, false).is_some());
        assert!(no_approver_reason(OutputFormat::Json, true).is_some());
        assert!(no_approver_reason(OutputFormat::Json, false).is_some());
    }

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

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

    #[test]
    fn binary_mode_flag_value_matches_cli_spelling() {
        assert_eq!(binary_mode_flag_value(BinaryMode::Hex), "hex");
        assert_eq!(binary_mode_flag_value(BinaryMode::Base64), "base64");
        assert_eq!(binary_mode_flag_value(BinaryMode::Meta), "meta");
    }
}
