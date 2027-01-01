//! Command-line argument types: the [`Cli`] root, its [`Commands`], and their value enums.

use std::path::PathBuf;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

use crate::{
    audit_cmd, bundle_cmd, cli_project, config_cmd, diff_cmd, doctor_cmd, evidence_cmd, otel_cmd,
    policy_cmd, redact_cmd, seal_cmd,
};

/// How human-readable versus machine-readable the process should be on stdout.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum OutputFormat {
    /// Stream assistant text and tool progress to the terminal (default).
    #[default]
    Text,
    /// Suppress streaming output; emit a single JSON object on stdout when the run finishes.
    Json,
}

/// Output format for `akmon verify`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum VerifyFormat {
    /// Human-readable summary and optional detail output.
    #[default]
    Human,
    /// Machine-readable JSON output for CI automation.
    Json,
}

/// Output format for `akmon inspect`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum InspectFormat {
    /// Human-readable summary and optional detail output.
    #[default]
    Human,
    /// Machine-readable JSON output for automation.
    Json,
}

/// Output format for `akmon replay` status messages.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum ReplayFormat {
    /// Human-readable status messages.
    #[default]
    Human,
    /// Machine-readable JSON status messages.
    Json,
}

/// Replay comparison mode for `akmon replay`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum ReplayModeArg {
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
pub(crate) enum BinaryMode {
    /// Show binary metadata only (`<binary, N bytes, hash: ...>`).
    #[default]
    Meta,
    /// Show a truncated hexadecimal preview.
    Hex,
    /// Show a truncated base64 preview.
    Base64,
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
    pub(crate) command: Option<Commands>,
    /// Task string for a headless agent run. When omitted, Akmon opens the interactive TUI.
    #[arg(help_heading = AGENT_OPTIONS, short = 't', long = "task", global = true)]
    pub(crate) task: Option<String>,
    /// Model name: Ollama tag (e.g. llama3.2), or a Claude id if `ANTHROPIC_API_KEY` / `--anthropic-key` is set.
    #[arg(help_heading = AGENT_OPTIONS, long = "model", default_value = "llama3.2", global = true)]
    pub(crate) model: String,
    /// Anthropic API key; defaults to the `ANTHROPIC_API_KEY` environment variable when unset.
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "anthropic-key",
        env = "ANTHROPIC_API_KEY",
        hide_env_values = true,
        global = true,
        help = "Anthropic API key (falls back to ANTHROPIC_API_KEY env var)"
    )]
    pub(crate) anthropic_key: Option<String>,
    /// OpenRouter API key (`OPENROUTER_API_KEY`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "openrouter-key",
        env = "OPENROUTER_API_KEY",
        hide_env_values = true,
        global = true
    )]
    pub(crate) openrouter_key: Option<String>,
    /// OpenAI API key (`OPENAI_API_KEY`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "openai-key",
        env = "OPENAI_API_KEY",
        hide_env_values = true,
        global = true
    )]
    pub(crate) openai_key: Option<String>,
    /// Groq API key (`GROQ_API_KEY`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "groq-key",
        env = "GROQ_API_KEY",
        hide_env_values = true,
        global = true
    )]
    pub(crate) groq_key: Option<String>,
    /// Azure OpenAI deployment URL (…/deployments/NAME/chat/completions).
    #[arg(help_heading = AGENT_OPTIONS, long = "azure-endpoint", env = "AZURE_OPENAI_ENDPOINT", global = true)]
    pub(crate) azure_endpoint: Option<String>,
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "azure-key",
        env = "AZURE_OPENAI_API_KEY",
        hide_env_values = true,
        global = true
    )]
    pub(crate) azure_key: Option<String>,
    /// Azure `api-version` query parameter (default `2024-02-01`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "azure-api-version",
        default_value = "2024-02-01",
        global = true
    )]
    pub(crate) azure_api_version: String,
    /// Use Amazon Bedrock (reads `AWS_*` credentials from the environment).
    #[arg(help_heading = AGENT_OPTIONS, long = "bedrock", global = true)]
    pub(crate) bedrock: bool,
    /// AWS region for Bedrock.
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "aws-region",
        env = "AWS_DEFAULT_REGION",
        default_value = "us-east-1",
        global = true
    )]
    pub(crate) aws_region: String,
    /// Custom OpenAI-compatible API base (no `/chat/completions` suffix).
    #[arg(help_heading = AGENT_OPTIONS, long = "openai-compatible-url", global = true)]
    pub(crate) openai_compatible_url: Option<String>,
    #[arg(help_heading = AGENT_OPTIONS, long = "openai-compatible-key", hide_env_values = true, global = true)]
    pub(crate) openai_compatible_key: Option<String>,
    /// Base URL for the Ollama HTTP API (ignored when using Anthropic).
    #[arg(
        help_heading = AGENT_OPTIONS,
        long = "ollama-url",
        default_value = "http://localhost:11434",
        global = true
    )]
    pub(crate) ollama_url: String,
    /// Auto-approve read-only tools only; writes and `shell` still require confirmation.
    #[arg(help_heading = AGENT_OPTIONS, short = 'y', long = "yes", global = true)]
    pub(crate) yes: bool,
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
    pub(crate) output: OutputFormat,
    /// JSON Lines audit file path (default: `<project>/.akmon/audit/<session_id>.jsonl`).
    #[arg(help_heading = AGENT_OPTIONS, long = "audit-log", value_name = "PATH", global = true)]
    pub(crate) audit_log: Option<PathBuf>,
    /// Evidence artifact output path (default: `<project>/.akmon/evidence/<session_id>.json`).
    #[arg(help_heading = AGENT_OPTIONS, long = "evidence-path", value_name = "PATH", global = true)]
    pub(crate) evidence_path: Option<PathBuf>,
    /// Select built-in policy profile (`dev`, `staging`, `prod`).
    #[arg(help_heading = AGENT_OPTIONS, long = "policy-profile", value_enum, global = true)]
    pub(crate) policy_profile: Option<policy_cmd::PolicyProfileArg>,
    /// Add a policy pack file (repeatable).
    #[arg(help_heading = AGENT_OPTIONS, long = "policy-pack", value_name = "PATH", action = clap::ArgAction::Append, global = true)]
    pub(crate) policy_pack: Vec<PathBuf>,
    /// Highest-precedence policy override file.
    #[arg(help_heading = AGENT_OPTIONS, long = "policy-override", value_name = "PATH", global = true)]
    pub(crate) policy_override: Option<PathBuf>,
    /// Glob pattern allowed for the `shell` tool (argv-style commands only). Repeat for multiple patterns.
    #[arg(help_heading = AGENT_OPTIONS, long = "shell-allow", value_name = "PATTERN", global = true)]
    pub(crate) shell_allow: Vec<String>,
    /// Enable the `web_fetch` tool. Disabled by default. When enabled, the agent can fetch public URLs. Internal and private network addresses are always blocked.
    #[arg(help_heading = AGENT_OPTIONS, long = "web-fetch", global = true)]
    pub(crate) web_fetch: bool,
    /// Auto-approve `web_fetch` requests to public URLs (use with `--web-fetch` and `--yes`). SSRF protection still applies. `WriteFile` and `shell` still require confirmation.
    #[arg(help_heading = AGENT_OPTIONS, long = "yes-web", global = true)]
    pub(crate) yes_web: bool,
    /// Connect to an MCP server at this URL and register all tools it lists (repeatable for multiple servers).
    #[arg(help_heading = AGENT_OPTIONS, long = "mcp-server", value_name = "URL", global = true)]
    pub(crate) mcp_server: Vec<String>,
    /// After each successful `edit` or `write_file`, run `git add` and `git commit` with an auto-generated message (requires a git repo).
    #[arg(help_heading = AGENT_OPTIONS, long = "auto-commit", global = true)]
    pub(crate) auto_commit: bool,
    /// Analyze the codebase and produce a written plan. The agent uses read-only tools only; the plan is saved under `.akmon/plans/`. Run again without `--plan` to implement.
    #[arg(help_heading = AGENT_OPTIONS, long = "plan", global = true)]
    pub(crate) plan: bool,
    /// Use architect mode: plan with `--planner-model` (or config), then implement with `--model`.
    #[arg(help_heading = AGENT_OPTIONS, long = "architect", global = true)]
    pub(crate) architect: bool,
    /// Model id for the planning phase when using `--architect`. Overrides `[architect] planner_model` in `~/.akmon/config.toml`; default `llama3.2`.
    #[arg(help_heading = AGENT_OPTIONS, long = "planner-model", value_name = "MODEL", global = true)]
    pub(crate) planner_model: Option<String>,
    /// Continue the last conversation of this project directory in a new session (uses `~/.akmon/last_session.json`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        short = 'c',
        long = "continue",
        global = true,
        conflicts_with = "resume_session"
    )]
    pub(crate) continue_last: bool,
    /// Continue the conversation of a specific session in a new session (full UUID or unique `*.json` prefix under `~/.akmon/sessions/`).
    #[arg(
        help_heading = AGENT_OPTIONS,
        short = 's',
        long = "session",
        global = true,
        conflicts_with = "continue_last"
    )]
    pub(crate) resume_session: Option<String>,
    /// Display name for this session (status line / JSON tooling).
    #[arg(help_heading = AGENT_OPTIONS, short = 'n', long = "name", global = true)]
    pub(crate) session_name: Option<String>,
    /// Stop after estimated spend reaches this USD amount (headless only; ignored for Ollama).
    #[arg(help_heading = AGENT_OPTIONS, long = "max-budget-usd", global = true, value_name = "USD")]
    pub(crate) max_budget_usd: Option<f64>,
    /// Extra directories merged into the sandbox (in addition to the project root). Repeatable.
    #[arg(help_heading = AGENT_OPTIONS, long = "add-dir", global = true, value_name = "DIR", action = clap::ArgAction::Append)]
    pub(crate) add_dirs: Vec<PathBuf>,
    /// Model to try on repeated HTTP 429/529 before giving up (headless only).
    #[arg(help_heading = AGENT_OPTIONS, long = "fallback-model", global = true, value_name = "MODEL")]
    pub(crate) fallback_model: Option<String>,
}

/// Subcommands that only produce, check or compare evidence and never start the agent.
const EVIDENCE_COMMANDS: [&str; 10] = [
    "seal", "bundle", "otel", "verify", "inspect", "redact", "diff", "replay", "audit", "evidence",
];

/// The `akmon` command line, with the agent flags left out of the evidence commands' help and
/// usage.
///
/// The flags are global, so clap would list all of them under every subcommand and name the ones
/// set through the environment in usage errors. A subcommand that already has an argument keeps
/// its own definition, so giving each evidence command hidden copies changes what is shown and
/// nothing about what parses. Nested subcommands (`bundle export`) inherit the hidden copies.
pub(crate) fn cli_command() -> clap::Command {
    let mut command = Cli::command();
    let hidden: Vec<clap::Arg> = command
        .get_arguments()
        .filter(|arg| arg.is_global_set())
        .map(|arg| arg.clone().hide(true))
        .collect();
    for name in EVIDENCE_COMMANDS {
        command = command.mut_subcommand(name, |sub| sub.args(hidden.iter().cloned()));
    }
    command
}

/// Parses a session id and says what to do when a bundle or other file is given instead.
pub(crate) fn parse_session_id(value: &str) -> Result<uuid::Uuid, String> {
    uuid::Uuid::parse_str(value).map_err(|_| {
        if std::path::Path::new(value).is_file() {
            format!(
                "this is a file, not a session id; to check a bundle: akmon bundle verify {value}"
            )
        } else {
            "expected a session id such as 550e8400-e29b-41d4-a716-446655440000".to_owned()
        }
    })
}

/// Whether `error` reports that the private signing key (`--key`) was not given.
fn is_missing_signing_key(error: &clap::Error) -> bool {
    error.kind() == ErrorKind::MissingRequiredArgument
        && matches!(
            error.get(ContextKind::InvalidArg),
            Some(ContextValue::Strings(args)) if args.iter().any(|a| a.starts_with("--key "))
        )
}

impl Cli {
    /// Parses the process arguments with [`cli_command`]; prints help or a usage error and exits
    /// like [`clap::Parser::parse`].
    pub(crate) fn from_process_args() -> Self {
        let mut command = cli_command();
        let matches = command
            .try_get_matches_from_mut(std::env::args_os())
            .unwrap_or_else(|e| {
                if !is_missing_signing_key(&e) {
                    e.exit();
                }
                let _ = e.print();
                eprintln!(
                    "\nTo create a signing key: akmon bundle keygen --out signer.pk8 --public-out signer.pub"
                );
                std::process::exit(e.exit_code());
            });
        Self::from_arg_matches(&matches).unwrap_or_else(|e| e.format(&mut command).exit())
    }
}

/// Top-level `akmon` subcommands.
#[derive(Subcommand, Debug, Clone)]
pub(crate) enum Commands {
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
without --operator-key removes a stale <OUTPUT>.operator.pub. A signature \
proves no trusted time. --tsa-url adds an RFC 3161 timestamp over it and is the only option that \
uses the network; with --tsa-ca the timestamp must verify under that CA.\n\n\
Exit codes:\n\
  0 - sealed and self-verified\n\
  1 - integrity or verification failure\n\
  2 - usage error or bad input (unknown input, unparseable trace, invalid key, output exists)\n\
  3 - I/O or environment error\n\
  4 - sealed, but --tsa-url gave no usable timestamp; the signed bundle was written without one"
    )]
    Seal(seal_cmd::SealArgs),
    /// Seal, sign, attest, and verify AGEF evidence bundles.
    #[command(
        long_about = "Seal, sign, attest, and verify AGEF evidence bundles.\n\n\
Bundles are portable artifacts containing a complete session graph plus all referenced objects. \
Operations: export, import, verify, sign, prove-openssl, keygen, attest, timestamp. \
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
        /// Session id (UUID), as printed by an agent run, `akmon seal` or `akmon otel import`.
        #[arg(value_parser = parse_session_id)]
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
        /// Session id (UUID), as printed by an agent run, `akmon seal` or `akmon otel import`.
        #[arg(value_parser = parse_session_id)]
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
The derivative has a new session head, so it is written without signatures, operator attestations \
and timestamps: those made for a bundle of the original session cover the old head. Sign and \
timestamp the derivative again with `akmon bundle sign` and `akmon bundle timestamp`.\n\n\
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
pub(crate) struct ReplayArgs {
    /// Source session id (UUID).
    #[arg(value_parser = parse_session_id)]
    pub(crate) session_id: uuid::Uuid,
    /// Source journal directory.
    ///
    /// Defaults to per-user journal location (`$XDG_STATE_HOME/akmon/journal`).
    #[arg(long)]
    pub(crate) journal: Option<PathBuf>,
    /// Replay comparison mode.
    #[arg(long, value_enum, default_value_t = ReplayModeArg::Default)]
    pub(crate) mode: ReplayModeArg,
    /// Persist replay session to journal (default: report-only).
    #[arg(long, requires = "persist_to")]
    pub(crate) persist: bool,
    /// Target journal directory for persisted replay session.
    #[arg(long, requires = "persist")]
    pub(crate) persist_to: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = ReplayFormat::Human)]
    pub(crate) format: ReplayFormat,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod bundle_tests;
