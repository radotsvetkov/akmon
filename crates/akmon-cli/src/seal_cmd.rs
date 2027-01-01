//! `akmon seal` — one command from an OTEL trace (or an existing journal session) to a signed,
//! self-verified AGEF bundle a stranger can verify offline.
//!
//! `seal` is a composition, not a new trust path. Every step reuses the code the individual
//! commands run:
//!
//! 1. import-or-select — [`crate::otel_cmd::import_trace_into_journal`] (capture level recorded
//!    honestly: structural / partial / full) or an existing session id;
//! 2. bundle export — [`crate::bundle_cmd::assemble_session_bundle`];
//! 3. integrity verify — [`crate::bundle_cmd::read_bundle_verified_for_signing`] (the gate
//!    `bundle sign` uses);
//! 4. Ed25519 head signature — [`crate::bundle_cmd::add_head_signature`];
//! 5. optional operator attestation — [`crate::bundle_attest::add_operator_attestation`];
//! 6. self-verify with the derived public key file(s) —
//!    [`crate::bundle_cmd::read_and_evaluate_bundle`] with the same [`VerifyPolicy`] that
//!    `bundle verify --verify-key <pub> --require-signature [--require-operator-key <op.pub>]` builds;
//!    An RFC 3161 timestamp over the signature (`--tsa-url`) is added just before that check;
//! 7. optional `prove-openssl` artifacts — [`crate::bundle_prove::plan_openssl_artifacts`].
//!
//! Outputs are written atomically: everything (bundle, `.pub` files, proof artifacts) lands in
//! temp files next to its final path and is renamed into place only after self-verification
//! passed. Every final path — proof artifacts included — is checked up front and never replaced
//! without `--force`. On any failure no bundle, no `.pub` file, and no proof artifact is left
//! behind, and nothing seal did not create itself is ever removed. The output and proof
//! directories are checked BEFORE a trace is imported, so the common failures do not leave an
//! orphan imported session in the journal (a successful import itself persists, by design).
//!
//! The network is used only with `--tsa-url`. A TSA that fails does not cost the user the seal: the
//! signed bundle is written without a timestamp, and the command exits with its own code.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use akmon_bundle::policy::load_tsa_trust;
use akmon_bundle::report::{ToolErrorV1, VerifyPolicy};
use akmon_bundle::{
    Manifest, OperatorIdentity, ReadBundleLimits, TimestampTarget, TsaTrust, key_id,
    looks_like_bundle, omission_lines, sanitize_display, validate_operator_field,
};
use akmon_otel::{CaptureLevel, DEFAULT_MAX_TRACE_BYTES, ImportOptions};
use akmon_query::{default_journal_dir, journal_contains_session};
use clap::Args;
use serde::{Deserialize, Serialize};

use crate::bundle_attest::add_operator_attestation;
use crate::bundle_cmd::{
    BundleImportFormat, SessionBundle, add_head_signature, assemble_session_bundle,
    bundle_export_output_display, read_and_evaluate_bundle, read_bundle_verified_for_signing,
    write_bundle_file,
};
use crate::bundle_keygen::write_public_key_file;
use crate::bundle_prove::{plan_openssl_artifacts, proof_file_names};
use crate::bundle_timestamp::{AddedTimestamp, add_timestamp, describe};
use crate::input_files::load_signing_key;
use crate::journal_errors::{
    JOURNAL_NOT_FOUND, describe_open_failure, journal_access_category, with_journal_lock_hint,
};
use crate::otel_cmd::{OtelImportFailure, import_trace_into_journal, shell_quote};
use crate::timestamp_proof::{TIMESTAMP_COMMAND_NOTE, TSA_CERTIFICATE_NOTE};
use crate::tsa_client::{TSA_FAILURE_EXIT, parse_tsa_url, request_token};

/// Tool name used in the JSON success object and in `ToolErrorV1`.
const TOOL: &str = "akmon seal";

/// Arguments for `akmon seal`.
#[derive(Args, Debug, Clone)]
pub struct SealArgs {
    /// OTLP/JSON OpenTelemetry GenAI trace file, or an existing journal session id (UUID).
    #[arg(value_name = "INPUT")]
    pub(crate) input: String,
    /// Signer private key: PKCS#8 v2 Ed25519 (raw DER) from `akmon bundle keygen --out`.
    #[arg(long, value_name = "SIGNER_PK8")]
    pub(crate) key: PathBuf,
    /// Destination bundle path. Defaults to `./<session-id>.akmon`. The signer public key is
    /// written next to it as `<OUTPUT>.pub` (and `<OUTPUT>.operator.pub` when attesting).
    #[arg(long, value_name = "PATH")]
    pub(crate) output: Option<PathBuf>,
    /// Journal directory to import into / read the session from.
    ///
    /// Defaults to the per-user journal location (`$XDG_STATE_HOME/akmon/journal`), the same one
    /// `akmon otel import` uses.
    #[arg(long, value_name = "DIR")]
    pub(crate) journal: Option<PathBuf>,
    /// Import only the spans of this trace id (trace input only; required when the file holds
    /// spans from more than one trace).
    #[arg(long, value_name = "HEX")]
    pub(crate) trace_id: Option<String>,
    /// Operator private key (PKCS#8 v2 Ed25519) for a signed operator attestation (AGEF-OPERATOR-v1).
    #[arg(long = "operator-key", value_name = "OP_PK8", requires = "operator_id")]
    pub(crate) operator_key: Option<PathBuf>,
    /// Stable operator identifier (signed), e.g. an email or employee id. Requires --operator-key.
    #[arg(long = "operator-id", value_name = "ID", requires = "operator_key")]
    pub(crate) operator_id: Option<String>,
    /// Operator display name (signed). Requires --operator-key.
    #[arg(long = "display-name", value_name = "S", requires = "operator_key")]
    pub(crate) display_name: Option<String>,
    /// Role the operator acted in, e.g. `approver` (signed). Requires --operator-key.
    #[arg(long, value_name = "S", requires = "operator_key")]
    pub(crate) role: Option<String>,
    /// Operator organization (signed). Requires --operator-key.
    #[arg(long, value_name = "S", requires = "operator_key")]
    pub(crate) org: Option<String>,
    /// Also write the `prove-openssl` artifacts (statement.bin, signature.bin, pubkey.pem, plus the
    /// operator_* files when attesting) into this directory (created if missing). Existing
    /// artifacts there are never replaced without --force.
    #[arg(long = "proof-dir", value_name = "DIR")]
    pub(crate) proof_dir: Option<PathBuf>,
    /// Ask this TSA (http or https) for an RFC 3161 timestamp over the signature. This is the only
    /// option that uses the network; it sends a hash, a random nonce, and certReq. If the TSA fails,
    /// the signed bundle is still written and the exit code is 4.
    #[arg(long = "tsa-url", value_name = "URL")]
    pub(crate) tsa_url: Option<String>,
    /// CA certificate (PEM) that the timestamp must verify under. Repeatable. Without it the
    /// timestamp is stored but its time is not established.
    #[arg(long = "tsa-ca", value_name = "PEM", requires = "tsa_url")]
    pub(crate) tsa_ca: Vec<PathBuf>,
    /// Overwrite an existing output bundle, its `.pub` file(s), and existing --proof-dir
    /// artifacts. A stale `<OUTPUT>.operator.pub` from an earlier attested seal is removed when
    /// resealing without --operator-key.
    #[arg(long)]
    pub(crate) force: bool,
    /// Output format: human (default) or json.
    #[arg(long, default_value = "human")]
    pub(crate) format: BundleImportFormat,
}

/// Stable JSON shape for `akmon seal --format json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SealReportV1 {
    /// Producer tool name (`akmon seal`).
    tool: String,
    /// Akmon crate version that produced this report.
    akmon_version: String,
    /// Always `true` in a success report: the sealed bundle passed self-verification.
    passed: bool,
    /// Hyphenated session UUID of the sealed session.
    session_id: String,
    /// Path of the sealed bundle (canonicalized for display).
    bundle: String,
    /// Signer public key as 64 lowercase hex characters (also written to `<bundle>.pub`).
    signer_public_key: String,
    /// Signer key id: lowercase hex SHA-256 of the signer public key.
    signer_key_id: String,
    /// Operator public key as 64 lowercase hex characters, when an attestation was added.
    #[serde(skip_serializing_if = "Option::is_none")]
    operator_public_key: Option<String>,
    /// Capture level of the sealed session: `full`, `partial`, `structural`, or `unknown`.
    capture_level: String,
    /// What the source telemetry or the importer reported leaving out; omitted when nothing was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    known_omissions: Vec<String>,
    /// Directory the `prove-openssl` artifacts were written to, when `--proof-dir` was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_dir: Option<String>,
    /// The exact `agef-verify` command an auditor runs on the handed-over files.
    verify_command: String,
    /// A stale `<bundle>.operator.pub` from an earlier attested seal that this `--force` reseal
    /// (without an operator) removed, so it cannot be mistaken for the new bundle's key.
    #[serde(skip_serializing_if = "Option::is_none")]
    removed_stale_operator_pub: Option<String>,
    /// The time stated by the timestamp token, with `--tsa-url`. Established only when
    /// `timestamp_tsa_verified` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timestamp_gen_time: Option<String>,
    /// Whether the token verified under a `--tsa-ca` (revocation is not checked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timestamp_tsa_verified: Option<bool>,
    /// Why no timestamp could be added although `--tsa-url` was given. The exit code is then 4; the
    /// bundle is signed and valid, but carries no timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timestamp_error: Option<String>,
}

/// A refusal: stable category, message, exit code (1 verify, 2 usage/input, 3 I/O/environment).
#[derive(Debug)]
struct SealError {
    category: String,
    message: String,
    code: u8,
}

fn err(category: &str, message: String, code: u8) -> SealError {
    SealError {
        category: category.to_owned(),
        message,
        code,
    }
}

impl From<(&'static str, String, u8)> for SealError {
    fn from((category, message, code): (&'static str, String, u8)) -> Self {
        err(category, message, code)
    }
}

impl From<(String, String, u8)> for SealError {
    fn from((category, message, code): (String, String, u8)) -> Self {
        Self {
            category,
            message,
            code,
        }
    }
}

impl From<OtelImportFailure> for SealError {
    fn from(failure: OtelImportFailure) -> Self {
        err(failure.category, failure.message, failure.exit_code)
    }
}

/// What INPUT names.
enum SealInput {
    /// An OTLP/JSON trace file to import.
    Trace(PathBuf),
    /// An existing journal session.
    Session(uuid::Uuid),
}

/// Everything a successful seal produced, for rendering.
struct SealOutcome {
    session_id: String,
    output: PathBuf,
    signer: Vec<u8>,
    operator: Option<Vec<u8>>,
    capture_level: String,
    known_omissions: Vec<String>,
    proof_dir: Option<PathBuf>,
    openssl_commands: Vec<String>,
    imported: bool,
    removed_stale_operator_pub: Option<PathBuf>,
    /// The timestamp, or why there is none; `None` when none was asked for.
    timestamp: Option<Result<AddedTimestamp, String>>,
    tsa_ca: Vec<PathBuf>,
}

/// Removes every registered path on drop unless disarmed: the "no partial output" guarantee.
///
/// Only paths seal itself created are ever registered (its temp files, the final files it renamed
/// into place, and directories it created), so a failure never deletes a pre-existing user file.
#[derive(Default)]
struct Cleanup {
    paths: Vec<PathBuf>,
    /// Directories seal created, deepest first; removed only if empty.
    dirs: Vec<PathBuf>,
    disarmed: bool,
}

impl Cleanup {
    fn track(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn track_dir(&mut self, dir: PathBuf) {
        self.dirs.push(dir);
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
        for dir in &self.dirs {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// The directory a file path lives in (`.` for a bare file name).
fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Proves `dir` is an existing, writable directory by creating and removing one probe file.
fn probe_writable_dir(dir: &Path, what: &str) -> Result<(), SealError> {
    if !dir.is_dir() {
        return Err(err(
            "io_error",
            format!(
                "{what} {} does not exist or is not a directory",
                dir.display()
            ),
            3,
        ));
    }
    let probe = temp_path_for(&dir.join("probe"), "probe");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|e| {
            err(
                "io_error",
                format!("{what} {} is not writable: {e}", dir.display()),
                3,
            )
        })?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Pre-flight, before any work (in particular before a trace is imported into the journal): the
/// output's directory must exist and be writable, and `--proof-dir` must be an existing writable
/// directory or creatable under its nearest existing ancestor.
fn preflight_dirs(output: Option<&Path>, proof_dir: Option<&Path>) -> Result<(), SealError> {
    let out_dir = output.map_or_else(|| Path::new("."), parent_dir);
    probe_writable_dir(out_dir, "output directory")?;
    if let Some(dir) = proof_dir {
        let existing = dir
            .ancestors()
            .map(|a| {
                if a.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    a
                }
            })
            .find(|a| a.exists())
            .unwrap_or_else(|| Path::new("."));
        if existing != dir && !existing.is_dir() {
            return Err(err(
                "io_error",
                format!(
                    "cannot create --proof-dir {}: {} is not a directory",
                    dir.display(),
                    existing.display()
                ),
                3,
            ));
        }
        probe_writable_dir(existing, "--proof-dir")?;
    }
    Ok(())
}

/// The not-yet-existing directories `dir` consists of, deepest first.
fn missing_dirs(dir: &Path) -> Vec<PathBuf> {
    dir.ancestors()
        .filter(|a| !a.as_os_str().is_empty() && !a.exists())
        .map(Path::to_path_buf)
        .collect()
}

/// The final proof artifact paths in `dir`.
fn proof_targets(dir: &Path, attesting: bool, stamping: bool) -> Vec<PathBuf> {
    proof_file_names(attesting, stamping)
        .into_iter()
        .map(|name| dir.join(name))
        .collect()
}

/// `<path><suffix>` (suffix appended to the full file name, e.g. `audit.akmon` -> `audit.akmon.pub`).
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut raw: OsString = path.as_os_str().to_owned();
    raw.push(suffix);
    PathBuf::from(raw)
}

/// A unique hidden temp path next to `final_path` (same directory, so `rename` is atomic).
fn temp_path_for(final_path: &Path, tag: &str) -> PathBuf {
    let dir = parent_dir(final_path);
    let name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle".to_owned());
    let nanos = time::OffsetDateTime::now_utc().unix_timestamp_nanos();
    dir.join(format!(
        ".{name}.{tag}.{}-{nanos}.seal-tmp",
        std::process::id()
    ))
}

/// Classifies INPUT: an existing file is a trace; otherwise it must parse as a session UUID.
fn classify_input(raw: &str) -> Result<SealInput, SealError> {
    let path = PathBuf::from(raw);
    if path.is_file() {
        if std::fs::File::open(&path).is_ok_and(looks_like_bundle) {
            return Err(err(
                "invalid_input",
                format!(
                    "input {raw} is already a bundle; to check it: akmon bundle verify {shown}; to add a signature: akmon bundle sign {shown} --key <SIGNER_PK8>",
                    shown = shell_quote(raw)
                ),
                2,
            ));
        }
        return Ok(SealInput::Trace(path));
    }
    if let Ok(sid) = uuid::Uuid::parse_str(raw.trim()) {
        return Ok(SealInput::Session(sid));
    }
    if path.exists() {
        return Err(err(
            "invalid_input",
            format!(
                "input {raw} is not a regular file (expected an OTLP/JSON trace file or a session id)"
            ),
            2,
        ));
    }
    Err(err(
        "input_not_found",
        format!("input {raw} is neither an existing trace file nor a session id (UUID)"),
        2,
    ))
}

/// The operator identity, validated before any work is done (same rules as `bundle attest`).
fn operator_identity(args: &SealArgs) -> Result<Option<OperatorIdentity>, SealError> {
    let Some(operator_id) = args.operator_id.clone() else {
        return Ok(None);
    };
    let identity = OperatorIdentity {
        operator_id,
        display_name: args.display_name.clone().unwrap_or_default(),
        role: args.role.clone().unwrap_or_default(),
        org: args.org.clone().unwrap_or_default(),
    };
    let illegal = identity.operator_id.is_empty()
        || [
            &identity.operator_id,
            &identity.display_name,
            &identity.role,
            &identity.org,
        ]
        .into_iter()
        .any(|field| validate_operator_field(field).is_err());
    if illegal {
        return Err(err(
            "invalid_operator_field",
            "operator identity field is empty (operator-id) or contains a newline/carriage return; \
             such values are rejected to prevent statement injection"
                .to_owned(),
            2,
        ));
    }
    Ok(Some(identity))
}

/// Refuses (exit 2) when any final output is a directory, or already exists and `--force` is
/// absent.
fn check_overwrite(outputs: &[&Path], force: bool) -> Result<(), SealError> {
    if let Some(dir) = outputs.iter().find(|p| p.is_dir()) {
        return Err(err(
            "invalid_output",
            format!(
                "output path {} is a directory; refusing to replace it",
                dir.display()
            ),
            2,
        ));
    }
    if force {
        return Ok(());
    }
    if let Some(existing) = outputs.iter().find(|p| p.exists()) {
        return Err(err(
            "output_exists",
            format!(
                "refusing to overwrite existing file {}; pass --force to replace",
                existing.display()
            ),
            2,
        ));
    }
    Ok(())
}

/// The final output paths: bundle, signer `.pub`, and (when attesting) `.operator.pub`.
fn output_paths(output: &Path, attesting: bool) -> (PathBuf, Option<PathBuf>) {
    let operator_pub = attesting.then(|| with_suffix(output, ".operator.pub"));
    (with_suffix(output, ".pub"), operator_pub)
}

/// Every path a seal to `output` would create, replace, or (for a stale `.operator.pub` when not
/// attesting) remove: all of them are subject to the `--force` check.
fn guarded_paths(
    output: &Path,
    attesting: bool,
    stamping: bool,
    proof_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths = vec![
        output.to_path_buf(),
        with_suffix(output, ".pub"),
        with_suffix(output, ".operator.pub"),
    ];
    if let Some(dir) = proof_dir {
        paths.extend(proof_targets(dir, attesting, stamping));
    }
    paths
}

/// Runs the whole seal pipeline. Prints nothing; the caller renders the outcome.
fn seal(args: &SealArgs) -> Result<SealOutcome, SealError> {
    // 1. Validate everything that needs no work: input kind, flags, keys, identity, overwrite.
    let input = classify_input(&args.input)?;
    if args.trace_id.is_some() && matches!(input, SealInput::Session(_)) {
        return Err(err(
            "usage",
            "--trace-id applies only when INPUT is a trace file".to_owned(),
            2,
        ));
    }
    let attesting = args.operator_key.is_some();
    let stamping = args.tsa_url.is_some();
    let tsa_url = args.tsa_url.as_deref().map(parse_tsa_url).transpose()?;
    let tsa_trust = load_tsa_trust(&args.tsa_ca, &[]).map_err(|e| err(e.category, e.message, 3))?;
    if let Some(output) = &args.output {
        let guarded = guarded_paths(output, attesting, stamping, args.proof_dir.as_deref());
        let outs: Vec<&Path> = guarded.iter().map(PathBuf::as_path).collect();
        check_overwrite(&outs, args.force)?;
    } else if let Some(dir) = &args.proof_dir {
        let guarded = proof_targets(dir, attesting, stamping);
        let outs: Vec<&Path> = guarded.iter().map(PathBuf::as_path).collect();
        check_overwrite(&outs, args.force)?;
    }
    preflight_dirs(args.output.as_deref(), args.proof_dir.as_deref())?;
    let signer = load_signing_key(&args.key, "--key")?;
    let operator = match &args.operator_key {
        Some(path) => Some(load_signing_key(path, "--operator-key")?),
        None => None,
    };
    let identity = operator_identity(args)?;

    // 2. Import the trace (or select the existing session).
    let (session_id, journal_dir, imported) = match input {
        SealInput::Trace(path) => {
            let options = ImportOptions {
                trace_id: args.trace_id.clone(),
                max_bytes: DEFAULT_MAX_TRACE_BYTES,
            };
            let outcome = import_trace_into_journal(&path, args.journal.clone(), &options)?;
            (outcome.report.session_id, outcome.journal_dir, true)
        }
        SealInput::Session(sid) => {
            let journal_dir = match args.journal.clone() {
                Some(dir) => dir,
                None => default_journal_dir().map_err(|e| {
                    err(
                        "journal_not_found",
                        format!("cannot resolve default journal directory: {e}"),
                        3,
                    )
                })?,
            };
            let present = journal_contains_session(&journal_dir, sid).map_err(|e| {
                let message = format!("cannot read journal {}: {e}", journal_dir.display());
                err(
                    journal_access_category(&message),
                    with_journal_lock_hint(message),
                    3,
                )
            })?;
            if !present {
                // `journal_contains_session` does not tell a missing journal from a missing session.
                let (category, cause) = if akmon_query::journal_db_path(&journal_dir).is_file() {
                    ("session_not_found", "session not found")
                } else {
                    (JOURNAL_NOT_FOUND, "no journal")
                };
                return Err(err(
                    category,
                    describe_open_failure(&journal_dir, sid, cause),
                    2,
                ));
            }
            (sid, journal_dir, false)
        }
    };
    let sid = session_id.as_hyphenated().to_string();

    // 3. Resolve the outputs (the default name needs the session id) and re-check overwrite.
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{sid}.akmon")));
    let (pub_path, op_pub_path) = output_paths(&output, operator.is_some());
    {
        let guarded = guarded_paths(&output, attesting, stamping, args.proof_dir.as_deref());
        let outs: Vec<&Path> = guarded.iter().map(PathBuf::as_path).collect();
        check_overwrite(&outs, args.force)?;
    }

    // 4. Export the session into a temp bundle next to the output, then run the integrity gate
    //    `bundle sign` uses on the serialized bytes.
    let mut cleanup = Cleanup::default();
    let tmp_bundle = temp_path_for(&output, "bundle");
    cleanup.track(tmp_bundle.clone());
    let unsigned = assemble_session_bundle(session_id, &journal_dir)?;
    write_bundle_file(
        &tmp_bundle,
        &unsigned.manifest,
        &unsigned.events,
        &unsigned.objects,
    )?;
    drop(unsigned);
    let contents = read_bundle_verified_for_signing(&tmp_bundle)?;

    // 5. Sign the head, then (optionally) attest — the same helpers `bundle sign`/`attest` use.
    let mut sealed = SessionBundle {
        manifest: contents.manifest,
        events: contents.events,
        objects: contents.objects,
    };
    add_head_signature(&mut sealed.manifest, &signer.pkcs8)?;
    if let (Some(op), Some(identity)) = (&operator, &identity) {
        add_operator_attestation(
            &mut sealed.manifest,
            identity,
            &op.pkcs8,
            &format!(
                "--operator-key {}",
                args.operator_key
                    .as_deref()
                    .unwrap_or(Path::new(""))
                    .display()
            ),
        )?;
    }
    // A TSA failure is reported at the end; it never stops the signed bundle from being written.
    let timestamp = tsa_url.as_ref().map(|url| {
        stamp_signature(
            &mut sealed.manifest,
            key_id(&signer.public_key),
            url,
            &tsa_trust,
        )
    });
    write_bundle_file(
        &tmp_bundle,
        &sealed.manifest,
        &sealed.events,
        &sealed.objects,
    )?;

    // 6. Write the public key file(s) exactly as `bundle keygen --public-out` does.
    let signer_hex = hex::encode(&signer.public_key);
    let tmp_pub = temp_path_for(&output, "pub");
    cleanup.track(tmp_pub.clone());
    write_public_key_file(&tmp_pub, &signer_hex, true).map_err(|e| {
        err(
            "io_error",
            format!("cannot write public key file {}: {e}", tmp_pub.display()),
            3,
        )
    })?;
    let tmp_op_pub = match &operator {
        Some(op) => {
            let tmp = temp_path_for(&output, "operator-pub");
            cleanup.track(tmp.clone());
            write_public_key_file(&tmp, &hex::encode(&op.public_key), true).map_err(|e| {
                err(
                    "io_error",
                    format!("cannot write public key file {}: {e}", tmp.display()),
                    3,
                )
            })?;
            Some(tmp)
        }
        None => None,
    };

    // 7. Self-verify with the written public key file(s), using the policy code of
    //    `bundle verify --verify-key <pub> --require-signature [--require-operator-key <op.pub>]`.
    let required_operator_keys: Vec<PathBuf> = tmp_op_pub.iter().cloned().collect();
    let timestamp_must_verify = !args.tsa_ca.is_empty() && matches!(timestamp, Some(Ok(_)));
    let mut policy = VerifyPolicy::load(
        std::slice::from_ref(&tmp_pub),
        true,
        &[],
        false,
        &required_operator_keys,
        false,
    )
    .map_err(|e| err(e.category, e.message, 3))?;
    policy.tsa_trust = tsa_trust;
    policy.require_timestamp = timestamp_must_verify;
    let report =
        read_and_evaluate_bundle(&tmp_bundle, false, &ReadBundleLimits::default(), &policy)?;
    if !report.passed {
        let detail = report
            .violations
            .first()
            .map(|v| format!("; first: [{}] {}", v.category, v.message))
            .unwrap_or_default();
        return Err(err(
            "self_verify_failed",
            format!(
                "the sealed bundle did not pass self-verification ({} violation(s){detail}); nothing was written",
                report.violations.len()
            ),
            1,
        ));
    }
    let known_omissions = omission_lines(&report);
    // No capture field means a recognized native recording, which stores full content.
    let capture_level = report.capture.as_ref().map_or_else(
        || CaptureLevel::Full.as_str().to_owned(),
        |c| c.level.clone(),
    );

    // 8. Optional prove-openssl artifacts (same bytes as `bundle prove-openssl`), staged as temp
    //    files in --proof-dir and renamed into place together with the bundle in step 9.
    let mut openssl_commands = Vec::new();
    let mut renames = vec![(tmp_bundle, output.clone()), (tmp_pub, pub_path)];
    if let (Some(tmp), Some(fin)) = (tmp_op_pub, op_pub_path) {
        renames.push((tmp, fin));
    }
    if let Some(dir) = &args.proof_dir {
        let planned = plan_openssl_artifacts(
            &sealed.manifest,
            &signer.public_key,
            operator.as_ref().map(|op| op.public_key.as_slice()),
            dir,
        )?;
        let created = missing_dirs(dir);
        std::fs::create_dir_all(dir).map_err(|e| {
            err(
                "io_error",
                format!("cannot create --proof-dir {}: {e}", dir.display()),
                3,
            )
        })?;
        for created_dir in created {
            cleanup.track_dir(created_dir);
        }
        for file in planned.files() {
            let tmp = temp_path_for(&file.path, "proof");
            cleanup.track(tmp.clone());
            std::fs::write(&tmp, &file.bytes).map_err(|e| {
                err(
                    "io_error",
                    format!("cannot write temp file {}: {e}", tmp.display()),
                    3,
                )
            })?;
            renames.push((tmp, file.path.clone()));
        }
        openssl_commands = planned.openssl_commands();
    }

    // 9. Everything verified: remove a stale `.operator.pub` left by an earlier attested seal
    //    (only reachable with --force: it is a guarded path), then move the outputs into place.
    let mut removed_stale_operator_pub = None;
    if operator.is_none() {
        let stale = with_suffix(&output, ".operator.pub");
        if stale.is_file() {
            std::fs::remove_file(&stale).map_err(|e| {
                err(
                    "io_error",
                    format!("cannot remove stale {}: {e}", stale.display()),
                    3,
                )
            })?;
            removed_stale_operator_pub = Some(stale);
        }
    }
    for (tmp, fin) in renames {
        std::fs::rename(&tmp, &fin).map_err(|e| {
            err(
                "io_error",
                format!("cannot finalize {}: {e}", fin.display()),
                3,
            )
        })?;
        cleanup.track(fin);
    }
    cleanup.disarmed = true;

    Ok(SealOutcome {
        session_id: sid,
        output,
        signer: signer.public_key,
        operator: operator.map(|op| op.public_key),
        capture_level,
        known_omissions,
        proof_dir: args.proof_dir.clone(),
        openssl_commands,
        imported,
        removed_stale_operator_pub,
        timestamp,
        tsa_ca: args.tsa_ca.clone(),
    })
}

/// Asks the TSA to stamp the signature made by `key_id` and stores the token in the manifest. The
/// manifest is unchanged on failure.
fn stamp_signature(
    manifest: &mut Manifest,
    key_id: String,
    url: &reqwest::Url,
    trust: &TsaTrust,
) -> Result<AddedTimestamp, String> {
    let target = TimestampTarget::Signature { key_id };
    let statement = manifest
        .stamped_statement(&target)
        .ok_or("the signature to stamp is missing")?;
    let token = request_token(url, statement.as_bytes(), trust).map_err(|(_, why, _)| why)?;
    add_timestamp(manifest, &target, &token, trust).map_err(|(_, why, _)| why)
}

/// The exact `agef-verify` hand-over command for the sealed outputs.
fn verify_command(outcome: &SealOutcome) -> String {
    let bundle = outcome.output.display().to_string();
    let (pub_path, op_pub) = output_paths(&outcome.output, outcome.operator.is_some());
    let mut cmd = format!(
        "agef-verify {} --verify-key {} --require-signature",
        shell_quote(&bundle),
        shell_quote(&pub_path.display().to_string())
    );
    if let Some(op) = op_pub {
        cmd.push_str(&format!(
            " --require-operator-key {}",
            shell_quote(&op.display().to_string())
        ));
    }
    if let Some(Ok(AddedTimestamp {
        tsa_verified: true, ..
    })) = &outcome.timestamp
    {
        for ca in &outcome.tsa_ca {
            cmd.push_str(&format!(
                " --tsa-ca {}",
                shell_quote(&ca.display().to_string())
            ));
        }
        cmd.push_str(" --require-timestamp");
    }
    cmd
}

/// Renders the human summary and hand-over instructions on stderr.
fn print_human(outcome: &SealOutcome, verify: &str) {
    let bundle_disp = bundle_export_output_display(&outcome.output);
    let (pub_path, op_pub) = output_paths(&outcome.output, outcome.operator.is_some());
    eprintln!("sealed: {bundle_disp}");
    eprintln!(
        "  session_id: {} ({})",
        sanitize_display(&outcome.session_id),
        if outcome.imported {
            "imported from OTEL trace"
        } else {
            "existing journal session"
        }
    );
    eprintln!(
        "  capture level: {}",
        sanitize_display(&outcome.capture_level)
    );
    match outcome.capture_level.as_str() {
        "structural" => eprintln!("    note: metadata only; no message content was imported"),
        "partial" => {
            eprintln!("    note: some calls carry only metadata; content partially captured")
        }
        "unknown" => eprintln!(
            "    note: the session config object records no recognized capture level; verification with --require-capture full will fail"
        ),
        _ => {}
    }
    if !outcome.known_omissions.is_empty() {
        eprintln!("  known omissions (reported by the source telemetry or the importer):");
        for line in &outcome.known_omissions {
            eprintln!("    - {line}");
        }
    }
    eprintln!("  integrity: OK | signature: verified | self-verify: passed");
    eprintln!("  signer key_id: {}", key_id(&outcome.signer));
    eprintln!(
        "  signer public key: {}",
        bundle_export_output_display(&pub_path)
    );
    if let (Some(op), Some(op_path)) = (&outcome.operator, &op_pub) {
        eprintln!("  operator key_id: {}", key_id(op));
        eprintln!(
            "  operator public key: {}",
            bundle_export_output_display(op_path)
        );
    }
    if let Some(Ok(added)) = &outcome.timestamp {
        eprintln!(
            "  signature timestamp: {}",
            describe(&added.gen_time, added.tsa_verified)
        );
    }
    if let Some(stale) = &outcome.removed_stale_operator_pub {
        eprintln!(
            "  removed stale {} (left by an earlier attested seal; this bundle has no operator attestation)",
            stale.display()
        );
    }
    eprintln!();
    eprintln!("hand over the bundle; the auditor verifies offline with:");
    eprintln!("  {verify}");
    eprintln!("  {verify} --format markdown > report.md");
    if !outcome.openssl_commands.is_empty() {
        eprintln!("or with stock OpenSSL 3 only (artifacts in --proof-dir):");
        for cmd in &outcome.openssl_commands {
            eprintln!("  {cmd}");
        }
        for (needs, note) in [
            ("tsa-ca.pem", TIMESTAMP_COMMAND_NOTE),
            ("tsa-cert.pem", TSA_CERTIFICATE_NOTE),
        ] {
            if outcome.openssl_commands.iter().any(|c| c.contains(needs)) {
                eprintln!("  {note}");
            }
        }
    }
    eprintln!(
        "send the public key file(s) over a separate trusted channel (not alongside the bundle);"
    );
    eprintln!("KEEP THE PRIVATE KEY SECRET.");
}

/// Runs `akmon seal`.
pub fn run_seal(args: &SealArgs) -> ExitCode {
    let json = matches!(args.format, BundleImportFormat::Json);
    let outcome = match seal(args) {
        Ok(outcome) => outcome,
        Err(e) => {
            if json {
                ToolErrorV1::new(TOOL, &e.category, e.message).print_json();
            } else {
                eprintln!("akmon: seal: {}", sanitize_display(&e.message));
            }
            return ExitCode::from(e.code);
        }
    };
    let verify = verify_command(&outcome);
    let (added, timestamp_error) = match &outcome.timestamp {
        Some(Ok(added)) => (Some(added), None),
        Some(Err(why)) => (None, Some(why)),
        None => (None, None),
    };
    if json {
        let report = SealReportV1 {
            tool: TOOL.to_owned(),
            akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
            passed: true,
            session_id: outcome.session_id.clone(),
            bundle: bundle_export_output_display(&outcome.output),
            signer_public_key: hex::encode(&outcome.signer),
            signer_key_id: key_id(&outcome.signer),
            operator_public_key: outcome.operator.as_ref().map(hex::encode),
            capture_level: outcome.capture_level.clone(),
            known_omissions: outcome.known_omissions.clone(),
            proof_dir: outcome
                .proof_dir
                .as_ref()
                .map(|d| bundle_export_output_display(d)),
            verify_command: verify,
            removed_stale_operator_pub: outcome
                .removed_stale_operator_pub
                .as_ref()
                .map(|p| p.display().to_string()),
            timestamp_gen_time: added.map(|a| a.gen_time.clone()),
            timestamp_tsa_verified: added.map(|a| a.tsa_verified),
            timestamp_error: timestamp_error.cloned(),
        };
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                ToolErrorV1::new(
                    TOOL,
                    "io_error",
                    format!("failed to render JSON output: {e}"),
                )
                .print_json();
                return ExitCode::from(3);
            }
        }
    } else {
        print_human(&outcome, &verify);
        if let Some(why) = timestamp_error {
            eprintln!();
            eprintln!("akmon: seal: NO TIMESTAMP: {}", sanitize_display(why));
            eprintln!(
                "the bundle above is complete, signed, and verified; to add a timestamp later, run:"
            );
            eprintln!(
                "  akmon bundle timestamp {} --tsa-url <URL> --tsa-ca <CA.pem>",
                shell_quote(&outcome.output.display().to_string())
            );
        }
    }
    if timestamp_error.is_some() {
        return ExitCode::from(TSA_FAILURE_EXIT);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_is_appended_to_full_file_name() {
        assert_eq!(
            with_suffix(Path::new("out/audit.akmon"), ".pub"),
            PathBuf::from("out/audit.akmon.pub")
        );
        let (pub_path, op) = output_paths(Path::new("a.akmon"), true);
        assert_eq!(pub_path, PathBuf::from("a.akmon.pub"));
        assert_eq!(op, Some(PathBuf::from("a.akmon.operator.pub")));
    }

    #[test]
    fn temp_path_lives_next_to_output() {
        let tmp = temp_path_for(Path::new("dir/audit.akmon"), "bundle");
        assert_eq!(tmp.parent(), Some(Path::new("dir")));
        let bare = temp_path_for(Path::new("audit.akmon"), "pub");
        assert_eq!(bare.parent(), Some(Path::new(".")));
    }

    #[test]
    fn classify_rejects_missing_non_uuid_input() {
        let e = classify_input("/definitely/not/here.json")
            .err()
            .expect("refused");
        assert_eq!(e.code, 2);
        assert_eq!(e.category, "input_not_found");
        assert!(matches!(
            classify_input("4bf92f35-77b3-4da6-a3ce-929d0e0e4736"),
            Ok(SealInput::Session(_))
        ));
    }
}
