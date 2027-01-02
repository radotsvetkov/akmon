//! **Internal and unstable** — Akmon core primitives (policy, sandbox, secrets, audit).
//!
//! This crate is part of the Akmon workspace. The supported integration surface for
//! external tools in v1 is the **Akmon binary** (CLI, JSON output, exit codes, audit
//! files), not this library API.
//!
//! # Modules
//!
//! - [`secret`] — zeroizing [`Secret`] wrapper
//! - [`sandbox`] — [`Sandbox`] path boundary checks
//! - [`permission`] — [`Permission`] requests
//! - [`audit`] — [`AuditEvent`] records
//! - [`policy`] — [`PolicyEngine`] enforcement
//! - [`replay`] — deterministic replay metadata hashes
//! - [`evidence`] — deterministic CI/PR run artifacts
//! - [`reliability`] — run reliability counters
//! - [`fsm`] — agent state machine types and transition validation
//! - [`mcp`] — MCP server configuration
//! - [`net`] — URL host extraction for policy and URL redaction for records
//! - [`terminal`] — escaping of untrusted text for terminal display
//! - [`timestamp`] — UTC timestamps with a fixed text form

#![warn(missing_docs)]

pub mod audit;
pub mod context_import;
pub mod cost_estimate;
pub mod evidence;
pub mod fsm;
/// Stack detection and capped “project intelligence” snippets for model context.
pub mod lang_profile;
pub mod mcp;
pub mod net;
pub mod permission;
pub mod policy;
pub mod policy_profiles;
pub mod project;
pub mod project_files;
pub mod reliability;
pub mod replay;
pub mod sandbox;
pub mod secret;
pub mod terminal;
pub mod text;
pub mod timestamp;

pub use audit::{
    AUDIT_CHAIN_SCHEMA_VERSION, AuditChainError, AuditChainRecord, AuditChainSummary, AuditEvent,
    InteractivePolicyReply, PolicyVerdict, ToolOutcomeKind, USER_DENIED_REASON, build_audit_chain,
    verify_audit_chain, verify_audit_jsonl, write_audit_jsonl,
};
pub use context_import::{
    CONTEXT_FILE_MAX_BYTES, ContextFile, ContextScan, ToolOrigin, primary_tool_from_files,
    scan_context_files, strip_mdc_style_frontmatter,
};
pub use cost_estimate::{
    ModelCostEstimateRow, TokenPricing, context_window_tokens_hint, estimate_cost_usd,
    estimate_cost_usd_from_pricing, estimate_cost_usd_with_rows, match_model_cost_row,
    pricing_for_model, resolve_token_pricing_merged,
};
pub use evidence::{
    EVIDENCE_SCHEMA_VERSION, EvidenceArtifact, EvidenceAudit, EvidencePolicy, EvidenceToolCall,
    EvidenceTools, EvidenceValidationError, EvidenceVerification, EvidenceVerificationOutcome,
    validate_evidence_artifact, validate_evidence_json, write_evidence_json,
};
pub use fsm::{
    AgentConfig, AgentError, AgentEvent, AgentState, ConfirmationRequest, check_iteration_limit,
    validate_transition,
};
pub use lang_profile::{
    ArchitecturePattern, DataTool, Database, DatabaseAbstraction, Framework, FrameworkProfile,
    LangProfile, Language, LanguageProfile, ProjectProfile, build_project_profile,
    detect_architecture_hints, detect_data_tools, detect_databases, detect_frameworks,
    detect_language, format_language_rules, format_project_intelligence_for_root,
    format_project_profile_capped, framework_profile, lang_profile, language_incremental_profile,
    language_incremental_profile_for_root,
};
pub use mcp::McpServerConfig;
pub use net::{redact_url, url_origin};
pub use permission::Permission;
pub use policy::{
    AutoApproval, FilesystemPolicyConfig, McpPolicyConfig, NetworkPolicyConfig, PatternRuleSet,
    PolicyConfig, PolicyDecision, PolicyEngine, PolicyEngineError, PolicyEngineMode,
    ShellPolicyConfig, ToolPolicyConfig, policy_subject_path, policy_subjects_equivalent,
    shell_prefix_matches,
};
pub use policy_profiles::{
    PolicyPackError, PolicyProfileName, built_in_policy_profile, merge_policy_config,
    parse_policy_config_file, restrict_policy_config,
};
pub use sandbox::{Sandbox, SandboxError};
pub use secret::Secret;
pub use terminal::{escape_inline, escape_preview, escape_text, is_unsafe_in_terminal};
pub use text::{truncate_at_char_boundary, truncate_string_at_char_boundary};
pub use timestamp::{TimestampError, UtcTimestamp};

pub use project::{ensure_dot_akmon_layout, save_plan_markdown, task_slug_for_plan_filename};
pub use project_files::{
    list_project_dir, prepare_project_output, project_dir, read_project_bytes, read_project_file,
    write_project_file,
};
pub use reliability::RunReliabilityMetrics;
pub use replay::{
    REPLAY_HASH_ALGORITHM, ReplayHashInputs, ReplayMetadata, ReplayMetadataError,
    build_replay_metadata, canonical_json_sha256, validate_replay_metadata,
    validate_replay_metadata_integrity,
};
