//! `akmon bundle timestamp` — add an RFC 3161 token to `manifest.timestamps[]` (AGEF v0.1.4).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use akmon_bundle::policy::load_tsa_trust;
use akmon_bundle::report::ToolErrorV1;
use akmon_bundle::timestamp::{TimestampContext, TimestampReport, verify_timestamps};
use akmon_bundle::{
    MAX_TOKEN_BYTES, Manifest, ManifestTimestamp, SignatureVerificationReport, TimestampRequest,
    TimestampTarget, TsaTrust, check_new_token, escape_json_text, plain_or_quoted, sanitize_line,
    token_from_response,
};
use clap::{ArgGroup, Args, ValueEnum};
use serde::Serialize;

use crate::bundle_cmd::{
    BundleImportFormat, bundle_export_output_display, read_bundle_verified_for_signing,
    replace_bundle_file, shown,
};
use crate::otel_cmd::shell_quote;
use crate::tsa_client::{parse_tsa_url, request_token};

/// What `--target` stamps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum TargetArg {
    /// One head signature (through an AGEF-TIMESTAMP-v1 statement).
    #[default]
    Signature,
    /// The AGEF-SIG-v1 statement over the session head; needs no signature.
    HeadStatement,
}

/// Arguments for `akmon bundle timestamp`.
#[derive(Args, Debug, Clone)]
#[command(group(ArgGroup::new("source").required(true).args(["token", "tsa_url", "query_out"])))]
pub struct BundleTimestampArgs {
    /// Path to the `.akmon` bundle file.
    bundle: PathBuf,
    /// Store this answer: a DER TimeStampResp (`.tsr`) or a bare DER TimeStampToken.
    #[arg(long, value_name = "TSR_OR_DER")]
    token: Option<PathBuf>,
    /// Ask this TSA for a timestamp (http or https). Sends only a hash, a nonce, and certReq.
    #[arg(long, value_name = "URL")]
    tsa_url: Option<String>,
    /// Write the request to this new file instead of sending it. The bundle is not changed.
    #[arg(long, value_name = "TSQ", conflicts_with_all = ["output", "tsa_ca"])]
    query_out: Option<PathBuf>,
    /// What to stamp.
    #[arg(long, value_enum, default_value = "signature")]
    target: TargetArg,
    /// The key_id of the signature to stamp. Needed only when several keys signed the bundle.
    #[arg(long, value_name = "HEX")]
    key_id: Option<String>,
    /// Destination for the timestamped bundle. Defaults to changing the input bundle in place.
    #[arg(long)]
    output: Option<PathBuf>,
    /// CA certificate (PEM) of the TSA. Repeatable. With it, the token must verify before it is
    /// stored. Without it, the token is only checked to cover this bundle.
    #[arg(long = "tsa-ca", value_name = "PEM")]
    tsa_ca: Vec<PathBuf>,
    /// Output format for status messages: human (default) or json.
    #[arg(long, default_value = "human")]
    format: BundleImportFormat,
}

/// Stable JSON shape for `akmon bundle timestamp --format json`.
#[derive(Debug, Serialize)]
struct BundleTimestampReportV1 {
    tool: String,
    akmon_version: String,
    /// Path the timestamped bundle was written to; the unchanged input with `--query-out`.
    bundle_path: String,
    session_id: String,
    /// `signature` or `head-statement`.
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    /// Path of the request file, with `--query-out`.
    #[serde(skip_serializing_if = "Option::is_none")]
    query_path: Option<String>,
    /// The time the token states.
    #[serde(skip_serializing_if = "Option::is_none")]
    gen_time: Option<String>,
    /// `true` when the token verified under a supplied `--tsa-ca`.
    tsa_verified: bool,
    /// For target `signature`: always `false`, because this command has no public key to check the
    /// stamped signature with. The timestamp counts only for a verifier who verifies that signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_checked: Option<bool>,
    /// Always `not_checked`.
    revocation: String,
    /// Timestamps in the bundle now.
    timestamp_count: usize,
}

/// A refusal: `(category, message, exit_code)`.
type Failure = (String, String, u8);

fn failure(category: &str, message: impl Into<String>, code: u8) -> Failure {
    (category.to_owned(), message.into(), code)
}

/// A timestamp added to a manifest in memory.
pub(crate) struct AddedTimestamp {
    /// The time the token states.
    pub(crate) gen_time: String,
    /// Whether it verified under a supplied CA.
    pub(crate) tsa_verified: bool,
}

/// Appends `token` to the manifest after checking it. With a trusted CA in `trust` the token must
/// verify under it; otherwise it must at least cover the target. On failure nothing changes.
pub(crate) fn add_timestamp(
    manifest: &mut Manifest,
    target: &TimestampTarget,
    token: &[u8],
    trust: &TsaTrust,
) -> Result<AddedTimestamp, Failure> {
    let rejected = |why: String| failure("timestamp_rejected", why, 1);
    let statement = manifest.stamped_statement(target).ok_or_else(|| {
        failure(
            "no_matching_signature",
            "the bundle does not hold exactly one well-formed signature with that key_id",
            2,
        )
    })?;
    check_new_token(token, statement.as_bytes(), trust).map_err(|err| rejected(err.to_string()))?;

    let entry = ManifestTimestamp::new(target, token);
    let mut stamped = manifest.clone();
    stamped
        .push_timestamp(&entry)
        .map_err(|why| failure("too_many_timestamps", why, 1))?;
    let report = last_report(&stamped, trust)
        .ok_or_else(|| rejected("the stored timestamp could not be read back".to_owned()))?;
    let tsa_verified = report.token_verified();
    if trust.has_anchor() && !tsa_verified {
        return Err(rejected(format!(
            "the token does not verify under the supplied --tsa-ca: {} ({}); nothing was stored. To store it unverified, leave out --tsa-ca",
            report.outcome,
            report.detail.unwrap_or_default()
        )));
    }
    *manifest = stamped;
    Ok(AddedTimestamp {
        gen_time: report
            .gen_time
            .or(report.claimed_gen_time)
            .unwrap_or_default(),
        tsa_verified,
    })
}

/// Checks the newest timestamp exactly as a verifier will. The head signatures do not matter here.
fn last_report(manifest: &Manifest, trust: &TsaTrust) -> Option<TimestampReport> {
    let context = TimestampContext {
        signatures: &SignatureVerificationReport::default(),
        integrity_ok: true,
        last_event: None,
        now: time::OffsetDateTime::now_utc(),
    };
    verify_timestamps(manifest, trust, &context).reports.pop()
}

/// Resolves `--target` and `--key-id` against the signatures in the manifest.
fn resolve_target(
    manifest: &Manifest,
    target: TargetArg,
    key_id: Option<&str>,
) -> Result<TimestampTarget, Failure> {
    let usage = |why: String| Err(failure("usage", why, 2));
    if target == TargetArg::HeadStatement {
        return match key_id {
            None => Ok(TimestampTarget::HeadStatement),
            Some(_) => usage("--key-id applies only to --target signature".to_owned()),
        };
    }
    let mut signers: Vec<&str> = manifest
        .signatures
        .iter()
        .flatten()
        .map(|s| s.key_id.as_str())
        .collect();
    signers.sort_unstable();
    signers.dedup();
    let chosen = match (key_id, signers.as_slice()) {
        (Some(wanted), all) if all.contains(&wanted) => wanted,
        (None, [only]) => only,
        (_, []) => {
            return usage(
                "the bundle is unsigned; sign it first, or use --target head-statement".to_owned(),
            );
        }
        (Some(wanted), _) => return usage(format!("no signature has key_id {}", shown(wanted))),
        (None, several) => {
            let shown: Vec<String> = several
                .iter()
                .take(5)
                .map(|id| plain_or_quoted(id, 80))
                .collect();
            return usage(format!(
                "{} keys signed this bundle; choose one with --key-id ({})",
                several.len(),
                shown.join(", ")
            ));
        }
    };
    Ok(TimestampTarget::Signature {
        key_id: chosen.to_owned(),
    })
}

/// Reads a token file, refusing to load more than a token can be.
fn read_token_file(path: &Path) -> Result<Vec<u8>, Failure> {
    let limit = MAX_TOKEN_BYTES + 4096;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|err| {
            failure(
                "io_error",
                format!("cannot read --token {}: {err}", path.display()),
                3,
            )
        })?;
    if bytes.len() > limit {
        return Err(failure(
            "timestamp_rejected",
            format!("--token {} is too large to be a timestamp", path.display()),
            1,
        ));
    }
    Ok(bytes)
}

/// Writes the request for `statement` to a new file.
fn write_query(path: &Path, statement: &str) -> Result<(), Failure> {
    let request =
        TimestampRequest::new(statement.as_bytes()).map_err(|why| failure("io_error", why, 3))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| {
            let (category, code) = match err.kind() {
                std::io::ErrorKind::AlreadyExists => ("output_exists", 2),
                _ => ("io_error", 3),
            };
            failure(
                category,
                format!("cannot create --query-out {}: {err}", path.display()),
                code,
            )
        })?;
    file.write_all(request.der()).map_err(|err| {
        failure(
            "io_error",
            format!("cannot write --query-out {}: {err}", path.display()),
            3,
        )
    })
}

fn timestamp(args: &BundleTimestampArgs) -> Result<BundleTimestampReportV1, Failure> {
    let url = args
        .tsa_url
        .as_deref()
        .map(parse_tsa_url)
        .transpose()
        .map_err(|(category, why, code)| failure(category, why, code))?;
    let trust =
        load_tsa_trust(&args.tsa_ca, &[]).map_err(|err| failure(err.category, err.message, 3))?;
    let mut contents = read_bundle_verified_for_signing(&args.bundle)?;
    let target = resolve_target(&contents.manifest, args.target, args.key_id.as_deref())?;
    let statement = contents
        .manifest
        .stamped_statement(&target)
        .ok_or_else(|| {
            failure(
                "no_matching_signature",
                "the bundle does not hold exactly one well-formed signature with that key_id",
                2,
            )
        })?;
    let out_path = args.output.as_ref().unwrap_or(&args.bundle);
    let (target_name, key_id) = match &target {
        TimestampTarget::HeadStatement => ("head-statement", None),
        TimestampTarget::Signature { key_id } => ("signature", Some(key_id.clone())),
    };
    let mut report = BundleTimestampReportV1 {
        tool: "akmon".to_owned(),
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        bundle_path: String::new(),
        session_id: contents.manifest.session.id.clone(),
        target: target_name.to_owned(),
        signature_checked: key_id.is_some().then_some(false),
        key_id,
        query_path: None,
        gen_time: None,
        tsa_verified: false,
        revocation: "not_checked".to_owned(),
        timestamp_count: 0,
    };

    if let Some(path) = &args.query_out {
        write_query(path, &statement)?;
        report.query_path = Some(bundle_export_output_display(path));
    } else {
        let token = match (&url, &args.token) {
            (Some(url), _) => request_token(url, statement.as_bytes(), &trust)
                .map_err(|(category, why, code)| failure(category, why, code))?,
            (None, Some(path)) => token_from_response(&read_token_file(path)?)
                .map_err(|err| {
                    failure(
                        "timestamp_rejected",
                        format!("--token {}: {err}", path.display()),
                        1,
                    )
                })?
                .to_vec(),
            (None, None) => return Err(failure("usage", "no timestamp source given", 2)),
        };
        let added = add_timestamp(&mut contents.manifest, &target, &token, &trust)?;
        replace_bundle_file(
            &out_path.with_extension("akmon-timestamp-tmp"),
            out_path,
            &contents,
        )?;
        report.gen_time = Some(added.gen_time);
        report.tsa_verified = added.tsa_verified;
    }
    report.bundle_path = bundle_export_output_display(out_path);
    report.timestamp_count = contents.manifest.timestamp_entries().map_or(0, <[_]>::len);
    Ok(report)
}

/// One sentence on what a freshly stored token is worth.
pub(crate) fn describe(gen_time: &str, tsa_verified: bool) -> String {
    if tsa_verified {
        format!(
            "existed no later than {gen_time}, according to the TSA at the supplied CA; revocation not checked"
        )
    } else {
        format!(
            "the token claims {gen_time}, which is not established: no --tsa-ca was given to check the TSA"
        )
    }
}

fn print_human(args: &BundleTimestampArgs, report: &BundleTimestampReportV1) {
    let bundle = shell_quote(&args.bundle.display().to_string());
    if let Some(query) = &report.query_path {
        eprintln!("timestamp request: {query}");
        eprintln!("  the bundle was not changed and nothing was sent");
        eprintln!("  send it from any machine, for example:");
        eprintln!(
            "    curl -sS -H 'Content-Type: application/timestamp-query' --data-binary @{} -o response.tsr <TSA-URL>",
            shell_quote(query)
        );
        let target = match &report.key_id {
            Some(key_id) => format!("--key-id {}", shell_quote(&sanitize_line(key_id))),
            None => "--target head-statement".to_owned(),
        };
        eprintln!("  then store the answer:");
        eprintln!(
            "    akmon bundle timestamp {bundle} {target} --token response.tsr --tsa-ca <CA.pem>"
        );
        return;
    }
    eprintln!("timestamped bundle: {}", report.bundle_path);
    eprintln!("  session_id: {}", shown(&report.session_id));
    eprintln!(
        "  stamped: {}",
        report.key_id.as_ref().map_or_else(
            || "session head".to_owned(),
            |id| format!("signature by key_id={}", shown(id))
        )
    );
    let time = report.gen_time.as_deref().unwrap_or_default();
    eprintln!("  {}", describe(time, report.tsa_verified));
    if report.signature_checked == Some(false) {
        eprintln!(
            "  the signature itself was not checked here; the timestamp counts only if that signature verifies with --verify-key"
        );
    }
    eprintln!("  timestamps: {}", report.timestamp_count);
    eprintln!("  verifiers check it with their own copy of the TSA's CA certificate:");
    eprintln!(
        "    agef-verify {} --verify-key <signer.pub> --tsa-ca <CA.pem> --require-timestamp",
        shell_quote(&report.bundle_path)
    );
}

/// Runs `akmon bundle timestamp`.
pub(crate) fn run_bundle_timestamp(args: &BundleTimestampArgs) -> ExitCode {
    let json = matches!(args.format, BundleImportFormat::Json);
    let outcome = timestamp(args).and_then(|report| {
        if json {
            let text = serde_json::to_string_pretty(&report).map_err(|err| {
                failure(
                    "io_error",
                    format!("failed to render JSON output: {err}"),
                    3,
                )
            })?;
            println!("{}", escape_json_text(&text));
        } else {
            print_human(args, &report);
        }
        Ok(())
    });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err((category, message, code)) => {
            if json {
                ToolErrorV1::new("akmon", &category, message).print_json();
            } else {
                eprintln!("akmon: bundle timestamp: {}", sanitize_line(&message));
            }
            ExitCode::from(code)
        }
    }
}
