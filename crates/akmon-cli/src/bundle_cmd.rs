//! `akmon bundle` — export, import, and verify AGEF bundles (Item 4.3).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use akmon_bundle::report::{
    BundleVerifyReportV1, ToolErrorV1, VerifyPolicy, bundle_read_error_category,
    bundle_read_exit_code, evaluate_bundle, integrity_failure_report,
};
use akmon_bundle::{
    BundleContents, BundleError, BundleVerificationReport, DEFAULT_MAX_BUNDLE_DECODED_BYTES,
    DEFAULT_MAX_BUNDLE_EVENTS, DEFAULT_MAX_EVENT_FRAME_LEN, Manifest, ManifestSignature, Producer,
    ReadBundleLimits, ReadBundleOptions, SCHEME_ED25519, SIG_STATEMENT_VERSION, SessionMetadata,
    WriteBundleOptions, escape_json_text, human_lines, key_id, markdown, parse_algorithm,
    public_key_from_pkcs8, read_bundle, read_bundle_with_limits, sanitize_line, sign_statement,
    signing_statement, verify_bundle, write_bundle,
};
use akmon_journal::{
    AGEF_SPEC_VERSION, Event, EventKind, Hash, HashAlgorithm, JournalDirOwner, ObjectStore,
    RedbSessionGraph, SessionGraph, open_or_create_journal_store,
    referenced_object_hashes_for_kind,
};
use akmon_query::{default_journal_dir, journal_contains_session, open_journal_read_only};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::input_files::{SigningKey, load_signing_key, open_bundle};

/// Required capture level for `akmon bundle verify --require-capture`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum RequireCapture {
    /// Require that the session captured full message content.
    Full,
}

/// Output format for `akmon bundle export`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum BundleExportFormat {
    /// Human-readable status messages.
    #[default]
    Human,
    /// Machine-readable JSON status messages.
    Json,
}

/// Output format for `akmon bundle verify`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum BundleVerifyFormat {
    /// Human-readable report on stderr.
    #[default]
    Human,
    /// Machine-readable `BundleVerifyReportV1` JSON on stdout.
    Json,
    /// Plain-language Markdown auditor report on stdout.
    Markdown,
}

impl From<BundleImportFormat> for BundleVerifyFormat {
    fn from(value: BundleImportFormat) -> Self {
        match value {
            BundleImportFormat::Human => Self::Human,
            BundleImportFormat::Json => Self::Json,
        }
    }
}

/// Output format for `akmon bundle import` status messages.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum BundleImportFormat {
    /// Human-readable status messages.
    #[default]
    Human,
    /// Machine-readable JSON status messages.
    Json,
}

/// Stable JSON shape for `akmon bundle export --format json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct BundleExportReportV1 {
    /// CLI crate version that produced this report.
    akmon_version: String,
    /// AGEF specification version written into the bundle manifest.
    agef_version: String,
    /// Hyphenated session UUID.
    session_id: String,
    /// Absolute or relative path of the written bundle file.
    output_path: String,
    /// Number of session events exported.
    events_exported: u64,
    /// Number of distinct content-addressed objects exported.
    objects_exported: u64,
    /// On-disk bundle size in bytes after write.
    bundle_size_bytes: u64,
}

/// Machine-readable bundle import result (`akmon bundle import --format json`).
#[derive(Debug, Serialize, Deserialize)]
pub struct BundleImportReportV1 {
    /// CLI crate version that produced this report.
    akmon_version: String,
    /// AGEF specification version declared by the bundle manifest.
    agef_version: String,
    /// Path to the bundle file that was imported.
    bundle_path: String,
    /// Session UUID from the bundle manifest before any rename.
    original_session_id: String,
    /// Session UUID written into the target journal (rename target or original).
    imported_session_id: String,
    /// Number of events imported from `events.bin`.
    events_imported: u64,
    /// Number of objects decoded from `objects/`.
    objects_total: u64,
    /// Number of objects newly written into the local store.
    objects_new: u64,
    /// Number of objects already present in the local store with matching bytes.
    objects_existing: u64,
    /// Resolved journal directory where import was written.
    journal_path: String,
}

/// Arguments for `akmon bundle`.
#[derive(Args, Debug, Clone)]
pub struct BundleArgs {
    /// Bundle command to execute.
    #[command(subcommand)]
    pub(crate) command: BundleCommands,
}

/// Nested bundle subcommands.
#[derive(Subcommand, Debug, Clone)]
pub enum BundleCommands {
    /// Export a session as an AGEF bundle.
    #[command(long_about = "Export a session as an AGEF bundle.\n\n\
Reads the named session from the on-disk journal and writes a self-contained .akmon archive \
(tar.zst per AGEF v0.1.1) at the specified path.\n\n\
Examples:\n\
  akmon bundle export 550e8400-e29b-41d4-a716-446655440000\n\
  akmon bundle export 550e8400-... --output ~/audit/q3.akmon\n\
  akmon bundle export 550e8400-... --format json\n\n\
Exit codes:\n\
  0 — bundle written successfully\n\
  1 — (reserved; not currently emitted)\n\
  2 — usage error (e.g., output path already exists)\n\
  3 — journal/session not found, incomplete store, malformed session bounds, or bundle write error")]
    Export(BundleExportArgs),
    /// Import an AGEF bundle into the local journal.
    #[command(long_about = "Import an AGEF bundle into the local journal.\n\n\
Reads the named .akmon bundle file, validates it per AGEF v0.1.1 (manifest schema, framing, \
hash-chain integrity, object closure, head consistency), and writes its objects and events into \
the target journal as a new session.\n\n\
Use `akmon bundle verify` (or `--verify-only` here) to validate without modifying the journal. \
Use --rename-to <NEW_UUID> to import a bundle whose session_id already exists locally, assigning a \
different ID. Use --allow-extra-files to accept bundles that include files outside the AGEF \
normative set (default behavior is strict reject).\n\n\
Examples:\n\
  akmon bundle import audit.akmon\n\
  akmon bundle verify audit.akmon\n\
  akmon bundle import audit.akmon --rename-to 7c9a...\n\
  akmon bundle import audit.akmon --format json\n\n\
Exit codes:\n\
  0 — bundle imported successfully (or verified if --verify-only)\n\
  1 — verification failed (chain integrity, object closure, head, etc.), including a malformed, \
corrupt, truncated, or oversized archive\n\
  2 — usage error (e.g., session_id collision without --rename-to, or the target journal uses a \
different hash algorithm than the bundle)\n\
  3 — I/O or environment error (bundle/journal not found or unreadable, journal write failure)")]
    Import(BundleImportArgs),
    /// Verify an AGEF bundle without modifying the local journal.
    #[command(
        long_about = "Verify an AGEF bundle without modifying the local journal.\n\n\
Validates manifest schema, event framing, object re-hashing, hash-chain integrity, object \
closure (every referenced object present, no unreferenced objects), and manifest head consistency \
via the same shared implementation as `akmon bundle import --verify-only` and the standalone \
`agef-verify` tool. Without --require-signature a pass means INTEGRITY ONLY; the headline and the \
JSON field signature_verified say whether a trusted --verify-key authenticated the head.\n\n\
Examples:\n\
  akmon bundle verify audit.akmon\n\
  akmon bundle verify audit.akmon --verify-key signer.pub.hex --require-signature\n\
  akmon bundle verify audit.akmon --format json\n\
  akmon bundle verify audit.akmon --verify-key signer.pub.hex --format markdown > report.md\n\
  akmon bundle verify audit.akmon --verify-key signer.pub.hex --tsa-ca tsa-ca.pem --require-timestamp\n\n\
Exit codes:\n\
  0 — verification passed (integrity, plus any --require-* requirements)\n\
  1 — verification failed (chain integrity, object closure, head, signature, etc.), including a \
malformed, corrupt, truncated, or oversized archive\n\
  2 — usage error (invalid arguments)\n\
  3 — I/O or environment error (bundle, key, or CA file not found/unreadable, or not a key/certificate)"
    )]
    Verify(BundleVerifyArgs),
    /// Sign an AGEF bundle's session head with an Ed25519 key (AGEF v0.1.2).
    #[command(
        long_about = "Sign an AGEF bundle's session head with an Ed25519 key (AGEF v0.1.2).\n\n\
Reads the bundle, verifies its integrity (a bundle whose head does not match its contents is \
refused, so you never sign a head that commits to nothing), signs the canonical AGEF-SIG-v1 \
statement over its session head with the given PKCS#8 Ed25519 private key, appends the detached signature to manifest.signatures[], and writes \
the signed bundle (in place, or to --output). Prints the signer's public key as hex for \
distribution to verifiers (`akmon bundle verify --verify-key` / `agef-verify --verify-key`). agef_version is \
only stamped on an unsigned, unattested bundle, so co-signing never invalidates an existing \
signature or attestation.\n\n\
Generate a key with: akmon bundle keygen --out signer.pk8 (writes the raw PKCS#8 v2 DER this \
command expects). NOTE: `openssl genpkey -algorithm ed25519` emits PKCS#8 v1, which ring rejects — \
it is NOT a usable key for this command.\n\n\
Examples:\n\
  akmon bundle sign audit.akmon --key signer.pk8\n\
  akmon bundle sign audit.akmon --key signer.pk8 --output signed.akmon\n\n\
Exit codes:\n\
  0 — bundle signed successfully\n\
  1 — refused: the bundle failed integrity verification, or the archive is malformed/corrupt\n\
  2 — usage error (invalid Ed25519 key)\n\
  3 — I/O or environment error (bundle or key file not found/unreadable, write error)"
    )]
    Sign(BundleSignArgs),
    /// Emit artifacts to verify a bundle's signature with stock `openssl` alone (AGEF v0.1.2).
    #[command(
        long_about = "Emit the artifacts a third party needs to verify a bundle's Ed25519 \
signature with stock OpenSSL 3.x — no Akmon binary, no cloud (metric F.1).\n\n\
Reads the signed bundle (read-only) and REFUSES unless the bundle passes full AGEF integrity \
verification and the selected signature (and, with --operator-key, the operator attestation) \
verifies against the supplied key. Only then does it reconstruct the canonical AGEF-SIG-v1 \
statement over the session head, extract the matching detached signature from \
manifest.signatures[], and write three files into --out-dir: statement.bin (the exact signed message), signature.bin (the 64-byte \
raw signature), and pubkey.pem (the supplied public key in SPKI PEM form). It then prints the \
exact openssl command to run. This signs nothing and never modifies the bundle.\n\n\
What the openssl check proves: the holder of the key signed session head H. What ties H to the \
bundle's events and objects is the AGEF hash chain, checked by `agef-verify` (or `akmon bundle \
verify`); this command ran that check before writing the artifacts.\n\n\
The signature is selected by matching the supplied --verify-key (the signer's public key as 64 \
hex chars, the same artifact `akmon bundle sign` prints) against manifest.signatures[].key_id.\n\n\
NOTE: stock LibreSSL (macOS /usr/bin/openssl) cannot verify Ed25519; the verifier needs \
OpenSSL 3.x.\n\n\
Examples:\n\
  akmon bundle prove-openssl audit.akmon --verify-key signer.pub.hex\n\
  akmon bundle prove-openssl audit.akmon --verify-key signer.pub.hex --out-dir ./proof\n\
  akmon bundle prove-openssl audit.akmon --verify-key signer.pub.hex --format json\n\n\
Exit codes:\n\
  0 — artifacts written; printed openssl command is ready to run\n\
  1 — refused: integrity verification failed, the archive is malformed/corrupt, no signature \
matches the supplied key, or the signature/attestation is unsupported, malformed, or does not verify\n\
  3 — I/O or environment error (bundle/--verify-key unreadable, out-dir not writable)"
    )]
    ProveOpenssl(crate::bundle_prove::BundleProveArgs),
    /// Generate an Ed25519 signing key for `akmon bundle sign` (AGEF v0.1.2).
    #[command(
        long_about = "Generate a fresh Ed25519 signing key for `akmon bundle sign`.\n\n\
Writes the raw PKCS#8 v2 DER private key to --out (the exact byte form `akmon bundle sign --key` \
consumes), created with 0600 permissions on unix at create time. It refuses to overwrite an \
existing --out unless --force is given, so it never silently destroys a private key. It always \
surfaces the public key (64 hex chars) and its key_id so you can hand the public half to verifiers; \
--public-out also writes the public-key hex to a file for `akmon bundle verify --verify-key` / \
`akmon bundle prove-openssl --verify-key`.\n\n\
This is the supported way to make a usable key: `openssl genpkey -algorithm ed25519` emits PKCS#8 \
v1, which ring REJECTS — so an openssl-generated key cannot sign an Akmon bundle.\n\n\
Examples:\n\
  akmon bundle keygen --out signer.pk8\n\
  akmon bundle keygen --out signer.pk8 --public-out signer.pub.hex\n\
  akmon bundle keygen --out signer.pk8 --force --format json\n\n\
Exit codes:\n\
  0 — key written; public key hex + key_id surfaced\n\
  2 — refused: --out or --public-out already exists (use --force)\n\
  3 — I/O error or key generation failure"
    )]
    Keygen(crate::bundle_keygen::BundleKeygenArgs),
    /// Record a signed operator attestation on a bundle (AGEF v0.1.3, decision D-20).
    #[command(
        long_about = "Record a signed operator attestation on an AGEF bundle (AGEF v0.1.3).\n\n\
Answers \"who claims to have operated this session\" — independently of the bundle's integrity hash \
chain and of any head signature. Reads the bundle, signs the canonical AGEF-OPERATOR-v1 statement \
over its session head plus the four operator identity fields (operator-id, display-name, role, org) \
with the given PKCS#8 Ed25519 private key, appends the attestation to manifest.operator_attestations[], \
and writes the bundle (in place, or to --output). The bundle must pass integrity verification first. \
It is purely additive: an existing AGEF-SIG-v1 head \
signature is left byte-untouched (agef_version is only stamped when the bundle has no head \
signatures and no operator attestations). Prints the operator's public key as hex for distribution to verifiers; the private key \
is NEVER printed.\n\n\
The identity fields are self-asserted: a verifier learns nothing about WHO the operator is until \
they verify the attestation against a trusted operator public key (`akmon bundle verify \
--operator-key` / `agef-verify --operator-key`).\n\n\
Generate a key with: akmon bundle keygen --out operator.pk8 (writes the raw PKCS#8 v2 DER this \
command expects). NOTE: `openssl genpkey -algorithm ed25519` emits PKCS#8 v1, which ring rejects.\n\n\
Examples:\n\
  akmon bundle attest audit.akmon --key operator.pk8 --operator-id alice@example.com --role approver\n\
  akmon bundle attest audit.akmon --key operator.pk8 --operator-id alice@example.com --output attested.akmon\n\n\
Exit codes:\n\
  0 — bundle attested successfully\n\
  1 — refused: the bundle failed integrity verification, or the archive is malformed/corrupt\n\
  2 — usage error (invalid Ed25519 key, or an empty/illegal operator identity field)\n\
  3 — I/O or environment error (bundle or key file not found/unreadable, write error)"
    )]
    Attest(crate::bundle_attest::BundleAttestArgs),
    /// Add an RFC 3161 trusted timestamp to a bundle (AGEF v0.1.4).
    #[command(
        long_about = "Add an RFC 3161 trusted timestamp to an AGEF bundle (AGEF v0.1.4).\n\n\
A time-stamping authority (TSA) signs a hash together with its own clock time. Stored in the bundle, \
its token shows anyone who trusts that TSA's CA that the signature (or the session head) existed no \
later than that time. It does not show when the recorded events happened, and revocation is not \
checked.\n\n\
Three ways to use it:\n\
  --tsa-url <URL>      ask this TSA now. This is the only option that uses the network. It sends the \
SHA-256 of a short statement, a random nonce, and a request for the TSA's certificate. There is no \
default TSA.\n\
  --query-out <TSQ>    write the request to a file, to be sent from another machine.\n\
  --token <TSR>        store the answer (a TimeStampResp or a bare token, DER).\n\n\
--target signature (default) stamps one head signature: it shows that the signature existed by then. \
--target head-statement stamps the AGEF-SIG-v1 statement, which needs no signature. With --tsa-ca the \
token must also verify under that CA, or nothing is stored. Existing signatures stay valid.\n\n\
Examples:\n\
  akmon bundle timestamp audit.akmon --tsa-url http://tsa.example/tsr --tsa-ca tsa-ca.pem\n\
  akmon bundle timestamp audit.akmon --query-out request.tsq\n\
  akmon bundle timestamp audit.akmon --token response.tsr --tsa-ca tsa-ca.pem\n\n\
Exit codes:\n\
  0 — timestamp stored (or request written)\n\
  1 — refused: integrity failure, malformed archive, or a token that does not fit this bundle\n\
  2 — usage error (no such signature, several signatures without --key-id, --query-out exists)\n\
  3 — I/O or environment error (bundle, token, or CA file unreadable, write error)\n\
  4 — the TSA could not be reached or did not grant a usable token; the bundle is unchanged"
    )]
    Timestamp(crate::bundle_timestamp::BundleTimestampArgs),
}

/// Arguments for `akmon bundle export`.
#[derive(Args, Debug, Clone)]
pub struct BundleExportArgs {
    /// Session id (UUID), as printed by an agent run, `akmon seal` or `akmon otel import`.
    #[arg(value_parser = crate::cli_args::parse_session_id)]
    pub(crate) session_id: uuid::Uuid,
    /// Path where the bundle file will be written.
    ///
    /// If omitted, defaults to `<session-id>.akmon` in the current directory.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    /// Path to the journal directory.
    ///
    /// Defaults to per-user journal location (`$XDG_STATE_HOME/akmon/journal`).
    #[arg(long)]
    pub(crate) journal: Option<PathBuf>,
    /// Output format for status messages: human (default) or json.
    #[arg(long, default_value = "human")]
    pub(crate) format: BundleExportFormat,
}

/// Arguments for `akmon bundle import`.
#[derive(Args, Debug, Clone)]
pub struct BundleImportArgs {
    /// Path to the `.akmon` bundle file to import.
    pub(crate) bundle: PathBuf,
    /// Path to the journal directory.
    ///
    /// Defaults to per-user journal location (`$XDG_STATE_HOME/akmon/journal`).
    #[arg(long)]
    pub(crate) journal: Option<PathBuf>,
    /// Output format for status messages: human (default) or json.
    #[arg(long, default_value = "human")]
    pub(crate) format: BundleImportFormat,
    /// Verify the bundle without modifying the local journal.
    ///
    /// When set, the bundle is fully validated per AGEF Sections 13 and 14 but no objects or
    /// events are written.
    #[arg(long)]
    pub(crate) verify_only: bool,
    /// Allow the import to succeed when the tar archive contains files outside the AGEF normative
    /// set (`manifest.json`, `events.bin`, `objects/<hex>`).
    ///
    /// Default is strict: unknown files cause hard reject.
    #[arg(long)]
    pub(crate) allow_extra_files: bool,
    /// Re-map the bundle's `session_id` to a different UUID during import.
    ///
    /// Useful when importing a bundle whose `session_id` already exists in the local journal.
    /// Required when the local journal already contains the bundle's `session_id`.
    #[arg(long, value_name = "NEW_UUID")]
    pub(crate) rename_to: Option<uuid::Uuid>,
}

/// Arguments for `akmon bundle verify`.
#[derive(Args, Debug, Clone)]
pub struct BundleVerifyArgs {
    /// Path to the `.akmon` bundle file to verify.
    bundle: PathBuf,
    /// Output format: human (stderr, default), json (stdout), or markdown (auditor report, stdout).
    #[arg(long, default_value = "human")]
    format: BundleVerifyFormat,
    /// Allow the verify to succeed when the tar archive contains files outside the AGEF normative
    /// set (`manifest.json`, `events.bin`, `objects/<hex>`).
    ///
    /// Default is strict: unknown files cause hard reject.
    #[arg(long)]
    allow_extra_files: bool,
    /// Trusted Ed25519 public key as hex (64 chars), read from a file. Repeatable. When provided,
    /// each `manifest.signatures[]` entry is verified against these keys (AGEF v0.1.2).
    #[arg(long = "verify-key", value_name = "HEX_FILE")]
    verify_keys: Vec<PathBuf>,
    /// Fail (exit 1) unless at least one signature verifies against a `--verify-key`.
    #[arg(long)]
    require_signature: bool,
    /// Trusted operator Ed25519 public key as hex (64 chars), read from a file. Repeatable. When
    /// provided, each `manifest.operator_attestations[]` entry is verified against these keys
    /// (AGEF v0.1.3, decision D-20).
    #[arg(long = "operator-key", value_name = "HEX_FILE")]
    operator_keys: Vec<PathBuf>,
    /// Fail (exit 1) unless at least one operator attestation verifies against an `--operator-key`.
    #[arg(long)]
    require_operator: bool,
    /// Trusted operator public key (hex file) that MUST have attested: fail unless THIS specific key
    /// has a verified attestation. Repeatable; implies trusting these keys for verification.
    #[arg(long = "require-operator-key", value_name = "HEX_FILE")]
    require_operator_keys: Vec<PathBuf>,
    /// Fail unless the session is known to have captured full message content. Rejects structural
    /// and partial OTEL imports, bundles whose capture record is missing, redacted, or not
    /// recognized, and bundles with redacted content.
    #[arg(long, value_enum, value_name = "LEVEL")]
    require_capture: Option<RequireCapture>,
    /// Trusted CA certificate (PEM) for RFC 3161 timestamps. Repeatable. There are no built-in
    /// roots: without this option no timestamp is trusted. Revocation is not checked.
    #[arg(long = "tsa-ca", value_name = "PEM")]
    tsa_ca: Vec<PathBuf>,
    /// Extra TSA certificate (PEM) for a timestamp token that does not carry its signer's
    /// certificate. Repeatable. Not trusted by itself; it must chain to a `--tsa-ca`.
    #[arg(long = "tsa-cert", value_name = "PEM")]
    tsa_cert: Vec<PathBuf>,
    /// Fail (exit 1) unless at least one timestamp is accepted: signed by a TSA under a `--tsa-ca`,
    /// over this bundle's head or over a signature that a `--verify-key` verified.
    #[arg(long)]
    require_timestamp: bool,
    /// Maximum total decompressed size of the bundle in bytes (decompression-bomb guard).
    #[arg(long, value_name = "BYTES", default_value_t = DEFAULT_MAX_BUNDLE_DECODED_BYTES)]
    max_decoded_bytes: u64,
    /// Maximum number of events decoded from the bundle (memory guard).
    #[arg(long, value_name = "COUNT", default_value_t = DEFAULT_MAX_BUNDLE_EVENTS)]
    max_events: u64,
}

/// Arguments for `akmon bundle sign`.
#[derive(Args, Debug, Clone)]
pub struct BundleSignArgs {
    /// Path to the `.akmon` bundle file to sign.
    bundle: PathBuf,
    /// Path to a PKCS#8 v2 Ed25519 private key (raw DER), as produced by
    /// `akmon bundle keygen --out`. (`openssl genpkey` emits PKCS#8 v1, which is rejected.)
    #[arg(long)]
    key: PathBuf,
    /// Destination for the signed bundle. Defaults to signing the input bundle in place.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Output format for status messages: human (default) or json.
    #[arg(long, default_value = "human")]
    format: BundleImportFormat,
}

pub(crate) fn format_bundle_byte_size(bytes: u64) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// A value from a bundle or the command line, as printed next to our own words.
pub(crate) fn shown(value: &str) -> String {
    akmon_bundle::plain_or_quoted(value, akmon_bundle::MAX_SHOWN_CHARS)
}

/// Longest run of blanks printed as it is. A longer one could push text to where the next line of a
/// terminal begins, so that it looks like our own output.
const MAX_BLANKS: usize = 16;

/// One line of recorded content, printed after a mark of our own. It stays readable, but it cannot
/// control the terminal or leave its line.
pub(crate) fn content_line(line: &str) -> String {
    let blank = |c: char| c.is_whitespace() || matches!(c, '\u{2800}' | '\u{3164}' | '\u{ffa0}');
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(first) = rest.chars().next() {
        let end = rest
            .find(|c| blank(c) != blank(first))
            .unwrap_or(rest.len());
        let (run, tail) = rest.split_at(end);
        rest = tail;
        if !blank(first) {
            out.push_str(&sanitize_line(run));
            continue;
        }
        let width: usize = run.chars().map(|c| if c == '\t' { 8 } else { 1 }).sum();
        let harmless = |c: char| matches!(c, ' ' | '\t' | '\u{a0}' | '\u{3000}');
        if width <= MAX_BLANKS && run.chars().all(harmless) {
            out.push_str(run);
        } else if run.chars().count() > MAX_BLANKS {
            out.push_str(&format!("[{} blanks]", run.chars().count()));
        } else {
            run.chars().for_each(|c| out.extend(c.escape_unicode()));
        }
    }
    out
}

pub(crate) fn bundle_export_output_display(path: &Path) -> String {
    dunce::canonicalize(path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.display().to_string())
}

fn print_bundle_export_json_report(report: &BundleExportReportV1) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(report).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{}", escape_json_text(&json));
    Ok(())
}

fn print_bundle_export_json_error(category: &'static str, error: String) -> std::io::Result<()> {
    ToolErrorV1::new("akmon", category, error).print_json();
    Ok(())
}

fn bundle_export_error_category(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("output path already exists") {
        "output_exists"
    } else if lower.contains("referenced object") && lower.contains("missing") {
        "missing_object"
    } else if lower.contains("malformed session") {
        "malformed_journal"
    } else if lower.contains("session not found") {
        "session_not_found"
    } else if let Some(category) = crate::journal_errors::journal_open_category(msg) {
        category
    } else if lower.contains("bundle") || lower.contains("invalid manifest") {
        "bundle_error"
    } else {
        "io_error"
    }
}

/// A refusal from a shared bundle step: `(category, message, exit_code)`.
pub(crate) type BundleStepError = (&'static str, String, u8);

/// An unsigned AGEF bundle assembled in memory from one journal session.
pub(crate) struct SessionBundle {
    /// The unsigned manifest (no signatures, no operator attestations).
    pub(crate) manifest: Manifest,
    /// Every event of the session, in journal order.
    pub(crate) events: Vec<Event>,
    /// Every object referenced by those events.
    pub(crate) objects: HashMap<Hash, Vec<u8>>,
}

/// Reads one session from the journal at `journal_dir` and assembles its unsigned bundle
/// (manifest + events + referenced objects). Shared by `akmon bundle export` and `akmon seal`.
pub(crate) fn assemble_session_bundle(
    session_id: uuid::Uuid,
    journal_dir: &Path,
) -> Result<SessionBundle, BundleStepError> {
    let handle = open_journal_read_only(journal_dir, session_id).map_err(|err| {
        let cause = err.to_string();
        let msg = crate::journal_errors::describe_open_failure(journal_dir, session_id, &cause);
        (bundle_export_error_category(&cause), msg, 3)
    })?;

    let (history, head_hash) = {
        let graph = handle
            .graph
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let history = graph
            .history()
            .map_err(|err| ("io_error", format!("cannot read session history: {err}"), 3))?;
        let head = graph
            .head()
            .map_err(|err| ("io_error", format!("cannot read session head: {err}"), 3))?;
        let Some(head_hash) = head else {
            return Err((
                "malformed_journal",
                "malformed session: empty event graph (no head)".to_owned(),
                3,
            ));
        };
        (history, head_hash)
    };

    let Some((_, start_event)) = history
        .iter()
        .find(|(_, e)| matches!(e.kind, EventKind::SessionStart { .. }))
    else {
        return Err((
            "malformed_journal",
            "malformed session: journal has no SessionStart event (cannot build bundle)".to_owned(),
            3,
        ));
    };

    let Some((_, end_event)) = history
        .iter()
        .rev()
        .find(|(_, e)| matches!(e.kind, EventKind::SessionEnd { .. }))
    else {
        return Err((
            "malformed_journal",
            "malformed session: journal has no SessionEnd event (cannot build bundle)".to_owned(),
            3,
        ));
    };

    let events: Vec<Event> = history.iter().map(|(_, e)| e.clone()).collect();

    let mut objects: HashMap<Hash, Vec<u8>> = HashMap::new();
    for (_, ev) in &history {
        for h in referenced_object_hashes_for_kind(&ev.kind) {
            if objects.contains_key(&h) {
                continue;
            }
            match handle.store.get(&h) {
                Ok(Some(bytes)) => {
                    objects.insert(h, bytes.to_vec());
                }
                Ok(None) => {
                    return Err((
                        "missing_object",
                        format!(
                            "referenced object {} is missing from the object store; journal is incomplete",
                            h.to_hex()
                        ),
                        3,
                    ));
                }
                Err(err) => {
                    return Err((
                        "io_error",
                        format!("object store read failed for {}: {err}", h.to_hex()),
                        3,
                    ));
                }
            }
        }
    }

    let created_at = crate::format_iso_utc(
        start_event.emitted_at.unix_timestamp(),
        start_event.emitted_at.nanosecond(),
    );
    let ended_at = crate::format_iso_utc(
        end_event.emitted_at.unix_timestamp(),
        end_event.emitted_at.nanosecond(),
    );

    let manifest = Manifest {
        agef_version: AGEF_SPEC_VERSION.to_owned(),
        producer: Producer {
            name: "akmon".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        session: SessionMetadata {
            id: session_id.as_hyphenated().to_string(),
            head: head_hash.to_hex(),
            created_at,
            ended_at,
        },
        hash_algorithm: handle.store.algorithm().to_string(),
        object_count: objects.len() as u64,
        event_count: events.len() as u64,
        signatures: None,
        operator_attestations: None,
        extra: BTreeMap::new(),
    };
    Ok(SessionBundle {
        manifest,
        events,
        objects,
    })
}

/// Creates (or truncates) `path`, writes a bundle to it, and syncs it to disk. On any failure the
/// partial file is removed, so a file that exists afterwards was written completely.
pub(crate) fn write_bundle_file(
    path: &Path,
    manifest: &Manifest,
    events: &[Event],
    objects: &HashMap<Hash, Vec<u8>>,
) -> Result<(), BundleStepError> {
    let mut file = std::fs::File::create(path).map_err(|err| {
        (
            "io_error",
            format!("cannot create bundle file {}: {err}", path.display()),
            3,
        )
    })?;
    let written = write_bundle(
        &mut file,
        manifest,
        events,
        objects,
        &WriteBundleOptions::default(),
    )
    .and_then(|()| file.sync_all().map_err(BundleError::Io));
    written.map_err(|err| {
        let _ = std::fs::remove_file(path);
        let msg = match err {
            BundleError::Io(e) => format!("bundle write I/O error: {e}"),
            other => format!("bundle write failed: {other}"),
        };
        ("bundle_error", msg, 3)
    })
}

/// Writes `contents` over `out_path` without ever risking the file already there: the bundle goes to
/// `tmp_path` in the same directory, is synced, read back, and verified, and only then renamed into
/// place. On any failure `tmp_path` is removed and `out_path` is untouched.
pub(crate) fn replace_bundle_file(
    tmp_path: &Path,
    out_path: &Path,
    contents: &BundleContents,
) -> Result<(), (String, String, u8)> {
    write_bundle_file(
        tmp_path,
        &contents.manifest,
        &contents.events,
        &contents.objects,
    )
    .map_err(|(category, msg, code)| (category.to_owned(), msg, code))?;
    let discard = |err| {
        let _ = std::fs::remove_file(tmp_path);
        err
    };
    let reread = read_bundle_verified_for_signing(tmp_path).map_err(discard)?;
    if reread.manifest != contents.manifest {
        return Err(discard((
            "bundle_error".to_owned(),
            format!(
                "the bundle written to {} does not read back with the same manifest",
                tmp_path.display()
            ),
            3,
        )));
    }
    std::fs::rename(tmp_path, out_path).map_err(|err| {
        discard((
            "io_error".to_owned(),
            format!("cannot finalize bundle {}: {err}", out_path.display()),
            3,
        ))
    })
}

fn run_bundle_export(
    session_id: uuid::Uuid,
    output: Option<PathBuf>,
    journal: Option<PathBuf>,
    format: BundleExportFormat,
) -> ExitCode {
    let journal_dir = match journal {
        Some(path) => path,
        None => match default_journal_dir() {
            Ok(path) => path,
            Err(err) => {
                let msg = format!("cannot resolve default journal directory: {err}");
                if matches!(format, BundleExportFormat::Json) {
                    let _ = print_bundle_export_json_error("journal_not_found", msg);
                } else {
                    eprintln!("akmon: bundle export: {}", sanitize_line(&msg));
                }
                return ExitCode::from(3);
            }
        },
    };

    let output_path =
        output.unwrap_or_else(|| PathBuf::from(format!("{}.akmon", session_id.as_hyphenated())));

    if output_path.exists() {
        let msg = format!(
            "error: output path already exists: {}\nuse a different --output path or remove the existing file",
            output_path.display()
        );
        if matches!(format, BundleExportFormat::Json) {
            let _ = print_bundle_export_json_error(
                "output_exists",
                format!("output path already exists: {}", output_path.display()),
            );
        } else {
            eprintln!("{msg}");
        }
        return ExitCode::from(2);
    }

    let SessionBundle {
        manifest,
        events,
        objects,
    } = match assemble_session_bundle(session_id, journal_dir.as_path()) {
        Ok(assembled) => assembled,
        Err((category, msg, code)) => {
            if matches!(format, BundleExportFormat::Json) {
                let _ = print_bundle_export_json_error(category, msg);
            } else {
                eprintln!("akmon: bundle export: {}", sanitize_line(&msg));
            }
            return ExitCode::from(code);
        }
    };
    if let Err((category, msg, code)) =
        write_bundle_file(&output_path, &manifest, &events, &objects)
    {
        if matches!(format, BundleExportFormat::Json) {
            let _ = print_bundle_export_json_error(category, msg);
        } else {
            eprintln!("akmon: bundle export: {}", sanitize_line(&msg));
        }
        return ExitCode::from(code);
    }

    let size_bytes = match std::fs::metadata(&output_path) {
        Ok(m) => m.len(),
        Err(err) => {
            let msg = format!("cannot stat bundle file {}: {err}", output_path.display());
            if matches!(format, BundleExportFormat::Json) {
                let _ = print_bundle_export_json_error("io_error", msg.clone());
            } else {
                eprintln!("akmon: bundle export: {}", sanitize_line(&msg));
            }
            return ExitCode::from(3);
        }
    };

    match format {
        BundleExportFormat::Json => {
            let report = BundleExportReportV1 {
                akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
                agef_version: AGEF_SPEC_VERSION.to_owned(),
                session_id: session_id.as_hyphenated().to_string(),
                output_path: bundle_export_output_display(output_path.as_path()),
                events_exported: events.len() as u64,
                objects_exported: objects.len() as u64,
                bundle_size_bytes: size_bytes,
            };
            if let Err(err) = print_bundle_export_json_report(&report) {
                eprintln!("akmon: bundle export: failed to render JSON output: {err}");
                return ExitCode::from(3);
            }
        }
        BundleExportFormat::Human => {
            eprintln!("exported: session {session_id}");
            eprintln!("  events: {}", events.len());
            eprintln!("  objects: {}", objects.len());
            eprintln!(
                "  bundle: {}",
                bundle_export_output_display(output_path.as_path())
            );
            eprintln!("  size: {}", format_bundle_byte_size(size_bytes));
        }
    }

    ExitCode::SUCCESS
}
fn print_bundle_import_infra_json_error(
    category: &str,
    error: String,
    colliding_session_id: Option<uuid::Uuid>,
) -> std::io::Result<()> {
    let mut body = ToolErrorV1::new("akmon", category, error);
    body.colliding_session_id = colliding_session_id.map(|u| u.as_hyphenated().to_string());
    body.print_json();
    Ok(())
}

fn print_bundle_verify_json_report(report: &BundleVerifyReportV1) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(report).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{}", escape_json_text(&json));
    Ok(())
}

fn print_bundle_import_json_report(report: &BundleImportReportV1) -> std::io::Result<()> {
    let json =
        serde_json::to_string_pretty(report).map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{}", escape_json_text(&json));
    Ok(())
}

fn bundle_import_history(
    contents: &BundleContents,
    algorithm: HashAlgorithm,
) -> Result<Vec<(Hash, Event)>, String> {
    let mut history = Vec::with_capacity(contents.events.len());
    for event in &contents.events {
        let hash = event
            .content_hash(algorithm)
            .map_err(|e| format!("event content hash failed: {e}"))?;
        history.push((hash, event.clone()));
    }
    Ok(history)
}

fn exit_bundle_verify_failed(
    bundle: &Path,
    contents: &BundleContents,
    format: BundleImportFormat,
    verification: &BundleVerificationReport,
) -> ExitCode {
    let report =
        integrity_failure_report(bundle_export_output_display(bundle), contents, verification);
    match format {
        BundleImportFormat::Json => {
            if let Err(err) = print_bundle_verify_json_report(&report) {
                eprintln!("akmon: bundle import: failed to render JSON output: {err}");
                return ExitCode::from(3);
            }
        }
        BundleImportFormat::Human => {
            for line in human_lines(&report) {
                eprintln!("{line}");
            }
        }
    }
    ExitCode::from(1)
}

/// Verifies a bundle file without journal access (Item 4.3 / F4).
///
/// The verification decision and every rendering come from `akmon_bundle::report` /
/// `akmon_bundle::render`, the same code `agef-verify` runs.
#[allow(clippy::too_many_arguments)]
fn run_bundle_verify(
    bundle: PathBuf,
    format: BundleVerifyFormat,
    allow_extra_files: bool,
    limits: ReadBundleLimits,
    policy_inputs: VerifyPolicyInputs,
    label: &'static str,
) -> ExitCode {
    let fail = |category: &str, msg: String, code: u8| -> ExitCode {
        if format == BundleVerifyFormat::Json {
            let _ = print_bundle_import_infra_json_error(category, msg, None);
        } else {
            eprintln!("akmon: {label}: {}", sanitize_line(&msg));
        }
        ExitCode::from(code)
    };

    let policy = match VerifyPolicy::load(
        &policy_inputs.verify_keys,
        policy_inputs.require_signature,
        &policy_inputs.operator_keys,
        policy_inputs.require_operator,
        &policy_inputs.require_operator_keys,
        matches!(policy_inputs.require_capture, Some(RequireCapture::Full)),
    )
    .and_then(|policy| {
        policy.with_timestamps(
            &policy_inputs.tsa_ca,
            &policy_inputs.tsa_cert,
            policy_inputs.require_timestamp,
        )
    }) {
        Ok(p) => p,
        Err(err) => return fail(err.category, err.message, 3),
    };

    let report = match read_and_evaluate_bundle(&bundle, allow_extra_files, &limits, &policy) {
        Ok(report) => report,
        Err((category, msg, code)) => return fail(category, msg, code),
    };

    match format {
        BundleVerifyFormat::Json => {
            if let Err(err) = print_bundle_verify_json_report(&report) {
                eprintln!("akmon: {label}: failed to render JSON output: {err}");
                return ExitCode::from(3);
            }
        }
        BundleVerifyFormat::Markdown => print!("{}", markdown(&report)),
        BundleVerifyFormat::Human => {
            for line in human_lines(&report) {
                eprintln!("{line}");
            }
        }
    }

    if report.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Reads `bundle` under the given resource limits and runs the full verification decision
/// ([`evaluate_bundle`]) against `policy`. Shared by `akmon bundle verify` and `akmon seal`'s
/// self-verification, so both apply exactly the same policy code.
pub(crate) fn read_and_evaluate_bundle(
    bundle: &Path,
    allow_extra_files: bool,
    limits: &ReadBundleLimits,
    policy: &VerifyPolicy,
) -> Result<BundleVerifyReportV1, BundleStepError> {
    let mut file = open_bundle(bundle)?;
    let options = ReadBundleOptions {
        allow_extra_files,
        max_event_frame_len: DEFAULT_MAX_EVENT_FRAME_LEN,
    };
    let contents = read_bundle_with_limits(&mut file, &options, limits).map_err(|err| {
        (
            bundle_read_error_category(&err),
            err.to_string(),
            bundle_read_exit_code(&err),
        )
    })?;
    Ok(evaluate_bundle(
        bundle_export_output_display(bundle),
        &contents,
        policy,
    ))
}

/// Key files and `--require-*` flags for [`run_bundle_verify`] (loaded via `VerifyPolicy::load`).
#[derive(Debug, Default)]
struct VerifyPolicyInputs {
    verify_keys: Vec<PathBuf>,
    require_signature: bool,
    operator_keys: Vec<PathBuf>,
    require_operator: bool,
    require_operator_keys: Vec<PathBuf>,
    require_capture: Option<RequireCapture>,
    tsa_ca: Vec<PathBuf>,
    tsa_cert: Vec<PathBuf>,
    require_timestamp: bool,
}

/// Reads a bundle for `sign`/`attest`/`prove-openssl` and refuses it unless it passes full AGEF
/// integrity verification, so a key holder never signs (or proves) a head that does not commit to
/// the bundle's contents. Returns `(category, message, exit_code)` on refusal.
pub(crate) fn read_bundle_verified_for_signing(
    bundle: &Path,
) -> Result<BundleContents, (String, String, u8)> {
    let mut file =
        open_bundle(bundle).map_err(|(category, msg, code)| (category.to_owned(), msg, code))?;
    let contents = read_bundle(&mut file, &ReadBundleOptions::default()).map_err(|err| {
        (
            bundle_read_error_category(&err).to_owned(),
            err.to_string(),
            bundle_read_exit_code(&err),
        )
    })?;
    let verification = verify_bundle(&contents);
    if let Some(first) = verification.violations.first() {
        return Err((
            "integrity_failed".to_owned(),
            format!(
                "refusing: bundle {} fails integrity verification ({} violation(s); first: [{}] {}); run `akmon bundle verify` for the full report",
                bundle.display(),
                verification.violations_total,
                first.category(),
                first.message()
            ),
            1,
        ));
    }
    Ok(contents)
}

fn run_bundle_import(
    bundle: PathBuf,
    journal: Option<PathBuf>,
    format: BundleImportFormat,
    verify_only: bool,
    allow_extra_files: bool,
    rename_to: Option<uuid::Uuid>,
) -> ExitCode {
    if verify_only {
        return run_bundle_verify(
            bundle,
            format.into(),
            allow_extra_files,
            ReadBundleLimits::default(),
            VerifyPolicyInputs::default(),
            "bundle import",
        );
    }

    let journal_owner = if journal.is_some() {
        JournalDirOwner::User
    } else {
        JournalDirOwner::Akmon
    };
    let journal_dir = match journal {
        Some(path) => path,
        None => match default_journal_dir() {
            Ok(path) => path,
            Err(err) => {
                let msg = format!("cannot resolve default journal directory: {err}");
                if matches!(format, BundleImportFormat::Json) {
                    let _ = print_bundle_import_infra_json_error(
                        "journal_not_found",
                        msg.clone(),
                        None,
                    );
                } else {
                    eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
                }
                return ExitCode::from(3);
            }
        },
    };

    let mut file = match open_bundle(&bundle) {
        Ok(f) => f,
        Err((category, msg, code)) => {
            if matches!(format, BundleImportFormat::Json) {
                let _ = print_bundle_import_infra_json_error(category, msg, None);
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(code);
        }
    };

    let options = ReadBundleOptions {
        allow_extra_files,
        ..ReadBundleOptions::default()
    };

    let contents = match read_bundle(&mut file, &options) {
        Ok(c) => c,
        Err(err) => {
            let msg = err.to_string();
            let category = bundle_read_error_category(&err);
            let code = bundle_read_exit_code(&err);
            if matches!(format, BundleImportFormat::Json) {
                let _ = print_bundle_import_infra_json_error(category, msg.clone(), None);
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(code);
        }
    };

    let bundle_sid = match uuid::Uuid::parse_str(contents.manifest.session.id.trim()) {
        Ok(u) => u,
        Err(err) => {
            let msg = format!("bundle manifest session id is not a valid UUID: {err}");
            if matches!(format, BundleImportFormat::Json) {
                let _ = print_bundle_import_infra_json_error(
                    "invalid_manifest_session_id",
                    msg.clone(),
                    None,
                );
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(1);
        }
    };

    let target_session_id = rename_to.unwrap_or(bundle_sid);

    match journal_contains_session(&journal_dir, target_session_id) {
        Ok(true) => {
            let msg = format!("target journal already contains session {target_session_id}");
            if matches!(format, BundleImportFormat::Json) {
                let _ = print_bundle_import_infra_json_error(
                    "session_id_collision",
                    msg,
                    Some(target_session_id),
                );
            } else {
                eprintln!("akmon: bundle import: error: {}", sanitize_line(&msg));
                if rename_to.is_none() {
                    eprintln!(
                        "akmon: bundle import: hint: use --rename-to <NEW_UUID> to import as a different session"
                    );
                } else {
                    eprintln!(
                        "akmon: bundle import: hint: --rename-to target also collides; choose a different UUID"
                    );
                }
            }
            return ExitCode::from(2);
        }
        Ok(false) => {}
        Err(err) => {
            let msg = err.to_string();
            if matches!(format, BundleImportFormat::Json) {
                let _ = print_bundle_import_infra_json_error(
                    crate::journal_errors::journal_access_category(&msg),
                    crate::journal_errors::with_journal_lock_hint(msg.clone()),
                    None,
                );
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(3);
        }
    }

    let verification = verify_bundle(&contents);
    if !verification.is_clean() {
        return exit_bundle_verify_failed(bundle.as_path(), &contents, format, &verification);
    }

    let Ok(algorithm) = parse_algorithm(&contents.manifest.hash_algorithm) else {
        let msg = format!(
            "unsupported hash algorithm in manifest: {}",
            shown(&contents.manifest.hash_algorithm)
        );
        if matches!(format, BundleImportFormat::Json) {
            let _ = print_bundle_import_infra_json_error(
                "unsupported_hash_algorithm",
                msg.clone(),
                None,
            );
        } else {
            eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
        }
        return ExitCode::from(1);
    };

    let history = match bundle_import_history(&contents, algorithm) {
        Ok(h) => h,
        Err(msg) => {
            if matches!(format, BundleImportFormat::Json) {
                let _ =
                    print_bundle_import_infra_json_error("verification_error", msg.clone(), None);
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(1);
        }
    };

    let store = match open_or_create_journal_store(&journal_dir, algorithm, journal_owner) {
        // Refuse BEFORE writing anything: a store keyed by a different algorithm would file
        // every object under the wrong digest and then fail re-verification (TC-11).
        Ok(s) if s.algorithm() != algorithm => {
            let msg = format!(
                "target journal uses hash algorithm {} but the bundle uses {algorithm}; import into a journal with a matching algorithm",
                s.algorithm()
            );
            if matches!(format, BundleImportFormat::Json) {
                let _ = print_bundle_import_infra_json_error(
                    "hash_algorithm_mismatch",
                    msg.clone(),
                    None,
                );
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(2);
        }
        Ok(s) => Arc::new(s),
        Err(err) => {
            let msg = format!(
                "cannot open or create journal store in {}: {err}",
                journal_dir.display()
            );
            if matches!(format, BundleImportFormat::Json) {
                let _ = print_bundle_import_infra_json_error(
                    crate::journal_errors::journal_access_category(&msg),
                    crate::journal_errors::with_journal_lock_hint(msg.clone()),
                    None,
                );
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(3);
        }
    };

    let mut objects_new: u64 = 0;
    let mut objects_existing: u64 = 0;
    for (hash, bytes) in &contents.objects {
        match store.contains(hash) {
            Ok(true) => {
                let existing = match store.get(hash) {
                    Ok(Some(b)) => b,
                    Ok(None) => {
                        let msg = format!(
                            "local store returned contains=true but missing object {}",
                            hash.to_hex()
                        );
                        if matches!(format, BundleImportFormat::Json) {
                            let _ = print_bundle_import_infra_json_error(
                                "local_store_corrupt",
                                msg.clone(),
                                None,
                            );
                        } else {
                            eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
                        }
                        return ExitCode::from(3);
                    }
                    Err(err) => {
                        let msg = format!("cannot read existing object {}: {err}", hash.to_hex());
                        if matches!(format, BundleImportFormat::Json) {
                            let _ = print_bundle_import_infra_json_error(
                                crate::journal_errors::journal_access_category(&msg),
                                crate::journal_errors::with_journal_lock_hint(msg.clone()),
                                None,
                            );
                        } else {
                            eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
                        }
                        return ExitCode::from(3);
                    }
                };
                if existing.as_ref() != bytes.as_slice() {
                    let msg = format!(
                        "local object bytes mismatch for hash {}; refusing import (local_store_corrupt)",
                        hash.to_hex()
                    );
                    if matches!(format, BundleImportFormat::Json) {
                        let _ = print_bundle_import_infra_json_error(
                            "local_store_corrupt",
                            msg.clone(),
                            None,
                        );
                    } else {
                        eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
                    }
                    return ExitCode::from(3);
                }
                objects_existing += 1;
            }
            Ok(false) => {
                if let Err(err) = store.put(bytes.as_slice()) {
                    let msg = format!("cannot write object {}: {err}", hash.to_hex());
                    if matches!(format, BundleImportFormat::Json) {
                        let _ = print_bundle_import_infra_json_error(
                            crate::journal_errors::journal_access_category(&msg),
                            crate::journal_errors::with_journal_lock_hint(msg.clone()),
                            None,
                        );
                    } else {
                        eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
                    }
                    return ExitCode::from(3);
                }
                objects_new += 1;
            }
            Err(err) => {
                let msg = format!("cannot probe existing object {}: {err}", hash.to_hex());
                if matches!(format, BundleImportFormat::Json) {
                    let _ = print_bundle_import_infra_json_error(
                        crate::journal_errors::journal_access_category(&msg),
                        crate::journal_errors::with_journal_lock_hint(msg.clone()),
                        None,
                    );
                } else {
                    eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
                }
                return ExitCode::from(3);
            }
        }
    }
    // NOTE(Item 4.3 layer 5b-3): object staging and graph import are intentionally not a
    // single transaction. Failures can leave orphan objects, which are content-addressed and
    // harmless; a future GC command may reclaim them.

    let mut graph = match RedbSessionGraph::open_new(Arc::clone(&store), target_session_id) {
        Ok(g) => g,
        Err(err) => {
            let msg = format!("cannot open target session {target_session_id}: {err}");
            if matches!(format, BundleImportFormat::Json) {
                let _ =
                    print_bundle_import_infra_json_error("session_open_failed", msg.clone(), None);
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(3);
        }
    };
    if let Err(err) = graph.import_verified_linear_history(&history) {
        let msg = format!("cannot import event history for session {target_session_id}: {err}");
        if matches!(format, BundleImportFormat::Json) {
            let _ = print_bundle_import_infra_json_error("import_failed", msg.clone(), None);
        } else {
            eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
        }
        return ExitCode::from(3);
    }

    let post = match graph.verify() {
        Ok(r) => r,
        Err(err) => {
            let msg = format!(
                "post-import verification errored for session {target_session_id}: {err}; manual cleanup may be required"
            );
            if matches!(format, BundleImportFormat::Json) {
                let _ = print_bundle_import_infra_json_error(
                    "post_import_verify_failed",
                    msg.clone(),
                    Some(target_session_id),
                );
            } else {
                eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
            }
            return ExitCode::from(3);
        }
    };
    if !post.is_clean() {
        let msg = format!(
            "post-import verification failed for session {target_session_id}; journal may contain a broken imported session and may require manual cleanup"
        );
        if matches!(format, BundleImportFormat::Json) {
            let _ = print_bundle_import_infra_json_error(
                "post_import_verify_failed",
                msg.clone(),
                Some(target_session_id),
            );
        } else {
            eprintln!("akmon: bundle import: {}", sanitize_line(&msg));
        }
        return ExitCode::from(3);
    }

    let report = BundleImportReportV1 {
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        agef_version: contents.manifest.agef_version.clone(),
        bundle_path: bundle_export_output_display(bundle.as_path()),
        original_session_id: contents.manifest.session.id.clone(),
        imported_session_id: target_session_id.as_hyphenated().to_string(),
        events_imported: contents.events.len() as u64,
        objects_total: contents.objects.len() as u64,
        objects_new,
        objects_existing,
        journal_path: bundle_export_output_display(journal_dir.as_path()),
    };
    match format {
        BundleImportFormat::Json => {
            if let Err(err) = print_bundle_import_json_report(&report) {
                eprintln!("akmon: bundle import: failed to render JSON output: {err}");
                return ExitCode::from(3);
            }
        }
        BundleImportFormat::Human => {
            eprintln!("imported bundle: {}", sanitize_line(&report.bundle_path));
            eprintln!("  original session: {}", shown(&report.original_session_id));
            if report.original_session_id == report.imported_session_id {
                eprintln!(
                    "  imported as: {} (same as original)",
                    report.imported_session_id
                );
            } else {
                eprintln!("  imported as: {} (renamed)", report.imported_session_id);
            }
            eprintln!("  events: {}", report.events_imported);
            eprintln!(
                "  objects: {} ({} new, {} existing in store)",
                report.objects_total, report.objects_new, report.objects_existing
            );
            eprintln!("  target journal: {}", report.journal_path);
        }
    }
    ExitCode::SUCCESS
}

/// Runs one `akmon bundle` subcommand.
/// Stable JSON shape for `akmon bundle sign --format json`.
#[derive(Debug, Serialize, Deserialize)]
struct BundleSignReportV1 {
    /// Producer tool name.
    tool: String,
    /// Akmon crate version.
    akmon_version: String,
    /// Path the signed bundle was written to.
    bundle_path: String,
    /// Session UUID from the bundle manifest.
    session_id: String,
    /// Signature scheme (`ed25519`).
    scheme: String,
    /// Signer key id (hex SHA-256 of the public key).
    key_id: String,
    /// Signer public key as lowercase hex (distribute this to verifiers).
    public_key_hex: String,
    /// Total signatures on the bundle after signing.
    signature_count: usize,
}

/// True when the manifest has no head signatures, no operator attestations, and no timestamps, i.e.
/// when re-stamping `agef_version` cannot invalidate anything already signed or stamped.
pub(crate) fn manifest_unsigned_and_unattested(manifest: &Manifest) -> bool {
    manifest.signatures.as_ref().is_none_or(Vec::is_empty)
        && manifest
            .operator_attestations
            .as_ref()
            .is_none_or(Vec::is_empty)
        && !manifest.has_timestamps()
}

/// Signs the manifest's session head (`AGEF-SIG-v1`) with the PKCS#8 Ed25519 key and appends the
/// signature to `manifest.signatures[]`. Shared by `akmon bundle sign` and `akmon seal`.
///
/// AGEF_VERSION rule (O9, shared with `attest`): stamp the current spec version ONLY on a bundle
/// that carries no head signatures, operator attestations, or timestamps. Their statements include
/// agef_version, so rewriting it would invalidate every one of them; a
/// co-signature is made over the bundle's existing agef_version instead.
pub(crate) fn add_head_signature(
    manifest: &mut Manifest,
    pkcs8: &[u8],
) -> Result<(), BundleStepError> {
    let public_key = public_key_from_pkcs8(pkcs8)
        .map_err(|err| ("invalid_key", format!("signing failed: {err}"), 2))?;
    if manifest_unsigned_and_unattested(manifest) {
        manifest.agef_version = AGEF_SPEC_VERSION.to_owned();
    }
    let statement = signing_statement(
        &manifest.agef_version,
        &manifest.hash_algorithm,
        &manifest.session.id,
        &manifest.session.head,
    );
    let signature = sign_statement(statement.as_bytes(), pkcs8)
        .map_err(|err| ("invalid_key", format!("signing failed: {err}"), 2))?;
    let created_at = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    manifest
        .signatures
        .get_or_insert_with(Vec::new)
        .push(ManifestSignature {
            scheme: SCHEME_ED25519.to_owned(),
            key_id: key_id(&public_key),
            statement_version: SIG_STATEMENT_VERSION.to_owned(),
            signature: hex::encode(&signature),
            created_at,
        });
    Ok(())
}

/// Reads a bundle, signs its session head with an Ed25519 PKCS#8 key, and writes the signed bundle.
fn run_bundle_sign(
    bundle: PathBuf,
    key_path: PathBuf,
    output: Option<PathBuf>,
    format: BundleImportFormat,
) -> ExitCode {
    let json = matches!(format, BundleImportFormat::Json);
    let fail = |category: &str, msg: String, code: u8| -> ExitCode {
        if json {
            let _ = print_bundle_import_infra_json_error(category, msg, None);
        } else {
            eprintln!("akmon: bundle sign: {}", sanitize_line(&msg));
        }
        ExitCode::from(code)
    };

    // Refuse to sign a bundle whose head does not commit to its contents (TC-05).
    let mut contents = match read_bundle_verified_for_signing(&bundle) {
        Ok(c) => c,
        Err((category, msg, code)) => return fail(&category, msg, code),
    };

    let SigningKey { pkcs8, public_key } = match load_signing_key(&key_path, "--key") {
        Ok(key) => key,
        Err((category, msg, code)) => return fail(category, msg, code),
    };

    if let Err((category, msg, code)) = add_head_signature(&mut contents.manifest, &pkcs8) {
        return fail(category, msg, code);
    }
    let public_key_hex = hex::encode(&public_key);
    let kid = key_id(&public_key);

    // Write, sync, and verify a temp file before the rename, so a failed write never clobbers the
    // input bundle.
    let out_path = output.unwrap_or_else(|| bundle.clone());
    let tmp_path = out_path.with_extension("akmon-signing-tmp");
    if let Err((category, msg, code)) = replace_bundle_file(&tmp_path, &out_path, &contents) {
        return fail(&category, msg, code);
    }

    let signature_count = contents.manifest.signatures.as_ref().map_or(0, Vec::len);
    match format {
        BundleImportFormat::Json => {
            let report = BundleSignReportV1 {
                tool: "akmon".to_owned(),
                akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
                bundle_path: out_path.display().to_string(),
                session_id: contents.manifest.session.id.clone(),
                scheme: SCHEME_ED25519.to_owned(),
                key_id: kid,
                public_key_hex,
                signature_count,
            };
            match serde_json::to_string_pretty(&report) {
                Ok(s) => println!("{}", escape_json_text(&s)),
                Err(err) => {
                    return fail(
                        "io_error",
                        format!("failed to render JSON output: {err}"),
                        3,
                    );
                }
            }
        }
        BundleImportFormat::Human => {
            let disp = bundle_export_output_display(out_path.as_path());
            eprintln!("signed bundle: {disp}");
            eprintln!("  session_id: {}", shown(&contents.manifest.session.id));
            eprintln!("  scheme: {SCHEME_ED25519}");
            eprintln!("  key_id: {kid}");
            eprintln!("  public key (hex): {public_key_hex}");
            eprintln!("  signatures: {signature_count}");
            eprintln!("  to verify, distribute the public key (hex above) and run:");
            eprintln!(
                "    agef-verify {} --verify-key <file-containing-the-public-key-hex>",
                crate::otel_cmd::shell_quote(&disp)
            );
        }
    }
    ExitCode::SUCCESS
}

pub fn run_bundle(args: &BundleArgs) -> ExitCode {
    match &args.command {
        BundleCommands::Export(export_args) => run_bundle_export(
            export_args.session_id,
            export_args.output.clone(),
            export_args.journal.clone(),
            export_args.format,
        ),
        BundleCommands::Import(import_args) => run_bundle_import(
            import_args.bundle.clone(),
            import_args.journal.clone(),
            import_args.format,
            import_args.verify_only,
            import_args.allow_extra_files,
            import_args.rename_to,
        ),
        BundleCommands::Verify(verify_args) => run_bundle_verify(
            verify_args.bundle.clone(),
            verify_args.format,
            verify_args.allow_extra_files,
            ReadBundleLimits {
                max_decoded_bytes: verify_args.max_decoded_bytes,
                max_events: verify_args.max_events,
            },
            VerifyPolicyInputs {
                verify_keys: verify_args.verify_keys.clone(),
                require_signature: verify_args.require_signature,
                operator_keys: verify_args.operator_keys.clone(),
                require_operator: verify_args.require_operator,
                require_operator_keys: verify_args.require_operator_keys.clone(),
                require_capture: verify_args.require_capture,
                tsa_ca: verify_args.tsa_ca.clone(),
                tsa_cert: verify_args.tsa_cert.clone(),
                require_timestamp: verify_args.require_timestamp,
            },
            "bundle verify",
        ),
        BundleCommands::Sign(sign_args) => run_bundle_sign(
            sign_args.bundle.clone(),
            sign_args.key.clone(),
            sign_args.output.clone(),
            sign_args.format,
        ),
        BundleCommands::ProveOpenssl(prove_args) => {
            crate::bundle_prove::run_bundle_prove_openssl(prove_args)
        }
        BundleCommands::Keygen(keygen_args) => crate::bundle_keygen::run_bundle_keygen(keygen_args),
        BundleCommands::Attest(attest_args) => crate::bundle_attest::run_bundle_attest(attest_args),
        BundleCommands::Timestamp(args) => crate::bundle_timestamp::run_bundle_timestamp(args),
    }
}

#[cfg(test)]
mod tests {
    use super::content_line;

    #[test]
    fn recorded_content_stays_readable_and_on_its_line() {
        for plain in [
            r#"    let x = "a\b"; // indented"#,
            "\tfn main() {}",
            "价格\u{3000}12",
        ] {
            assert_eq!(content_line(plain), plain);
        }
        assert_eq!(
            content_line(&format!("a{}verdict: PASSED", " ".repeat(200))),
            "a[200 blanks]verdict: PASSED"
        );
        let odd = content_line("a\u{1b}[2J\rb\u{2800}c\u{202e}d\n");
        assert!(odd.is_ascii() && !odd.contains(char::is_control), "{odd:?}");
    }
}
