//! Machine-readable outcome of a headless run: the `--output json` report, the evidence artifact,
//! and the process exit code.

use std::path::Path;
use std::process::ExitCode;

use akmon_core::UtcTimestamp;
use akmon_core::{
    AgentError, EvidenceArtifact, EvidenceAudit, EvidencePolicy, EvidenceToolCall, EvidenceTools,
    EvidenceVerification, REPLAY_HASH_ALGORITHM, ReplayMetadata, RunReliabilityMetrics,
    verify_audit_jsonl, write_evidence_json,
};
use akmon_journal::{ObjectStore, SessionGraph};
use akmon_models::ProviderResolutionTrace;
use akmon_query::{AgentSession, SessionRunExit, ToolCallSummary};
use serde::Serialize;
use serde_json::json;

use crate::agent_setup::provider_resolution_for_cli;
use crate::cli_args::Cli;

/// Aggregated token counters for `--output json` (Anthropic cache fields are zero when unused).
#[derive(Debug, Serialize)]
pub(crate) struct RunUsageSummary {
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
pub(crate) enum ExitReason {
    Completed,
    MaxTurns,
    BudgetLimit,
    Error,
    Interrupted,
}

/// A confirmation request denied without asking, because nobody could answer it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnattendedDenial {
    /// What the agent asked permission for.
    pub(crate) request: String,
    /// Why no approval could be collected.
    pub(crate) reason: &'static str,
}

/// Resolved run summary for `--output json` (stable field names for automation).
#[derive(Debug, Serialize)]
pub(crate) struct RunReport {
    /// Session identifier ([`AgentConfig::session_id`] as hyphenated `Uuid`).
    session_id: String,
    /// Journal session of the planning run (`--architect` only; equals `session_id` when the
    /// planner failed and no implementation session was started).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) planner_session_id: Option<String>,
    /// Earlier session whose conversation this run continued (`--continue` / `--session`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resumed_session_id: Option<String>,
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
pub(crate) struct RunTotals {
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
    pub(crate) fn of<S, G>(session: &AgentSession<S, G>) -> Self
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
    pub(crate) fn then(mut self, later: Self) -> Self {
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
pub(crate) fn combine_metrics(
    a: &RunReliabilityMetrics,
    b: &RunReliabilityMetrics,
) -> RunReliabilityMetrics {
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
pub(crate) fn build_run_report<S, G>(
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
        resumed_session_id: None,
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
pub(crate) fn print_run_report(report: &RunReport) {
    match serde_json::to_string(report) {
        Ok(line) => println!("{line}"),
        Err(e) => {
            print_json_early_error_and_exit(format!("failed to serialize run report: {e}"));
        }
    }
}

pub(crate) fn replay_metadata_for_report<S, G>(session: &AgentSession<S, G>) -> ReplayMetadata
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
pub(crate) fn print_json_early_error_and_exit(error: String) -> ! {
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

pub(crate) fn exit_reason_ok<S, G>(session: &AgentSession<S, G>) -> ExitReason
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    match session.last_run_exit() {
        SessionRunExit::BudgetLimit => ExitReason::BudgetLimit,
        SessionRunExit::Completed => ExitReason::Completed,
    }
}

pub(crate) fn exit_reason_err(e: &AgentError) -> ExitReason {
    match e {
        AgentError::IterationLimitReached { .. } => ExitReason::MaxTurns,
        _ => ExitReason::Error,
    }
}

pub(crate) fn exit_code_for_agent_error(e: &AgentError) -> ExitCode {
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

pub(crate) fn build_evidence_artifact<S, G>(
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
        UtcTimestamp::now(),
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

pub(crate) fn write_evidence_artifact<S, G>(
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

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use akmon_core::{
        AgentConfig, AuditEvent, PolicyEngine, PolicyEngineMode, Sandbox, write_audit_jsonl,
    };
    use akmon_journal::{HashAlgorithm, MemoryObjectStore, MemorySessionGraph};

    use akmon_query::JournalHandle;

    use super::*;
    use crate::headless::default_evidence_path;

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

    #[test]
    fn run_report_json_has_expected_shape() {
        let report = RunReport {
            session_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            planner_session_id: None,
            resumed_session_id: None,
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
            resumed_session_id: None,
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
    fn evidence_writer_uses_default_path() {
        let dir = tempfile::tempdir().expect("tmp");
        let session_id = uuid::Uuid::new_v4();
        let audit_path = dir.path().join("audit.jsonl");
        write_audit_jsonl(
            &audit_path,
            &[AuditEvent::AgentStep {
                session_id: session_id.to_string(),
                timestamp: UtcTimestamp::now(),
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
                timestamp: UtcTimestamp::now(),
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
                timestamp: UtcTimestamp::now(),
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
}
