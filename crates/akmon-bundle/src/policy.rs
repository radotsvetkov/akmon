//! Trusted keys, `--require-*` requirements, and the pass/fail decision they add to integrity.
//!
//! Every unmet requirement becomes a violation that says what was required and what was found, so a
//! failing run always explains itself in every output format.

use std::path::{Path, PathBuf};

use crate::capture::{CaptureOrigin, UnknownCapture};
use crate::redaction::RedactionSummary;
use crate::report::{ContentFacts, ReportViolation};
use crate::sanitize::{plain_or_quoted, quote_untrusted};
use crate::signing::{
    OperatorVerificationReport, SignatureVerificationReport, key_id, parse_public_key_hex,
    public_key_from_pkcs8,
};
use crate::timestamp::TsaTrust;

/// Category of the violation emitted when `--require-capture full` is not satisfied.
pub const CAPTURE_REQUIREMENT_CATEGORY: &str = "capture_requirement_unmet";

/// Category of the violation emitted when `--require-signature` is not satisfied.
pub const SIGNATURE_REQUIREMENT_CATEGORY: &str = "signature_requirement_unmet";

/// Category of the violation emitted when `--require-operator` or `--require-operator-key` is not
/// satisfied.
pub const OPERATOR_REQUIREMENT_CATEGORY: &str = "operator_requirement_unmet";

/// Category of the violation emitted when a signature names a trusted key but does not validate.
pub const SIGNATURE_INVALID_CATEGORY: &str = "signature_invalid";

/// Category of the violation emitted when an operator attestation names a trusted key but does not
/// validate.
pub const OPERATOR_INVALID_CATEGORY: &str = "operator_attestation_invalid";

/// Category of the warning emitted when `--verify-key` was given, `--require-signature` was not, and no
/// signature in the bundle verifies with a supplied key.
pub const VERIFY_KEY_UNMATCHED_CATEGORY: &str = "verify_key_did_not_sign";

/// Category of the warning emitted when `--operator-key` was given, no `--require-operator*` was, and no
/// operator attestation in the bundle verifies with a supplied key.
pub const OPERATOR_KEY_UNMATCHED_CATEGORY: &str = "operator_key_did_not_sign";

/// Most key ids listed in one message.
const MAX_LISTED_KEY_IDS: usize = 5;

/// Trusted keys and `--require-*` requirements for one verification run, shared by both binaries.
#[derive(Debug, Clone, Default)]
pub struct VerifyPolicy {
    /// Trusted signer public keys (raw 32-byte Ed25519) from `--verify-key`.
    pub trusted_keys: Vec<Vec<u8>>,
    /// `--require-signature`.
    pub require_signature: bool,
    /// Trusted operator keys: the union of `--operator-key` and `--require-operator-key`.
    pub operator_trusted_keys: Vec<Vec<u8>>,
    /// `--require-operator`.
    pub require_operator: bool,
    /// `key_id`s from `--require-operator-key` that MUST have a verified attestation.
    pub required_operator_key_ids: Vec<String>,
    /// `--require-capture full`.
    pub require_capture_full: bool,
    /// Trusted TSA CAs (`--tsa-ca`) and extra TSA certificates (`--tsa-cert`).
    pub tsa_trust: TsaTrust,
    /// `--require-timestamp`.
    pub require_timestamp: bool,
}

/// A key file that could not be loaded while building a [`VerifyPolicy`].
#[derive(Debug, Clone)]
pub struct PolicyKeyError {
    /// Stable category: `verify_key_error`, `operator_key_error`, or `tsa_certificate_error`.
    pub category: &'static str,
    /// Human-readable description.
    pub message: String,
}

impl VerifyPolicy {
    /// Loads every key file named on the command line and records the requirements.
    ///
    /// # Errors
    ///
    /// Returns the first key file that cannot be read or parsed, with its stable category.
    pub fn load(
        verify_keys: &[PathBuf],
        require_signature: bool,
        operator_keys: &[PathBuf],
        require_operator: bool,
        require_operator_keys: &[PathBuf],
        require_capture_full: bool,
    ) -> Result<Self, PolicyKeyError> {
        let verify_err = |message| PolicyKeyError {
            category: "verify_key_error",
            message,
        };
        let operator_err = |message| PolicyKeyError {
            category: "operator_key_error",
            message,
        };
        let mut policy = Self {
            require_signature,
            require_operator,
            require_capture_full,
            ..Self::default()
        };
        for path in verify_keys {
            policy
                .trusted_keys
                .push(load_verify_key(path).map_err(verify_err)?);
        }
        for path in operator_keys {
            policy
                .operator_trusted_keys
                .push(load_operator_key(path).map_err(operator_err)?);
        }
        // Each --require-operator-key is ALSO trusted for verification, and its key_id is recorded
        // so we can demand that THAT specific key produced a verified attestation.
        for path in require_operator_keys {
            let key = load_operator_key(path).map_err(operator_err)?;
            policy.required_operator_key_ids.push(key_id(&key));
            policy.operator_trusted_keys.push(key);
        }
        Ok(policy)
    }

    /// Adds the timestamp options: CA files to trust (`--tsa-ca`), certificate files that only help
    /// to find the signer (`--tsa-cert`), and `--require-timestamp`.
    ///
    /// # Errors
    ///
    /// Returns the first file that cannot be read or holds no usable certificate.
    pub fn with_timestamps(
        mut self,
        tsa_ca: &[PathBuf],
        tsa_certs: &[PathBuf],
        require_timestamp: bool,
    ) -> Result<Self, PolicyKeyError> {
        self.tsa_trust = load_tsa_trust(tsa_ca, tsa_certs)?;
        self.require_timestamp = require_timestamp;
        Ok(self)
    }
}

/// Loads `--tsa-ca` files (trusted) and `--tsa-cert` files (not trusted).
///
/// # Errors
///
/// Returns the first file that cannot be read or holds no usable certificate.
pub fn load_tsa_trust(
    tsa_ca: &[PathBuf],
    tsa_certs: &[PathBuf],
) -> Result<TsaTrust, PolicyKeyError> {
    let mut trust = TsaTrust::default();
    let fail = |flag: &str, path: &Path, why: String| PolicyKeyError {
        category: "tsa_certificate_error",
        message: format!("{flag} {}: {why}", path.display()),
    };
    let read = |flag: &str, path: &Path| {
        std::fs::read(path).map_err(|err| fail(flag, path, format!("cannot read: {err}")))
    };
    for path in tsa_ca {
        trust
            .add_anchors(&read("--tsa-ca", path)?)
            .map_err(|why| fail("--tsa-ca", path, why))?;
    }
    for path in tsa_certs {
        trust
            .add_certificates(&read("--tsa-cert", path)?)
            .map_err(|why| fail("--tsa-cert", path, why))?;
    }
    Ok(trust)
}

/// Loads a trusted public key (hex file -> raw 32 bytes). `flag` names the CLI flag in errors.
///
/// # Errors
///
/// Says that the file cannot be read, that it holds a private key, or that it is no public key.
pub fn load_public_key_file(key_path: &Path, flag: &str) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(key_path)
        .map_err(|err| format!("cannot read {flag} {}: {err}", key_path.display()))?;
    let fail = |why: String| Err(format!("{flag} {}: {why}", key_path.display()));
    if is_private_key(&bytes) {
        return fail(format!(
            "this is a private key; {flag} takes the public key file (64 hex characters, for example the .pub file next to a sealed bundle). Keep the private key to yourself"
        ));
    }
    match std::str::from_utf8(&bytes).map(parse_public_key_hex) {
        Ok(Ok(key)) => Ok(key),
        Ok(Err(err)) => fail(format!(
            "{err}; {flag} takes a file with the public key as 64 hex characters"
        )),
        Err(_) => fail(format!(
            "this is not a public key; {flag} takes a file with the public key as 64 hex characters"
        )),
    }
}

/// Whether `bytes` are a private key file: PKCS#8 as `akmon bundle keygen` writes it, or PEM.
fn is_private_key(bytes: &[u8]) -> bool {
    public_key_from_pkcs8(bytes).is_ok()
        || bytes.starts_with(b"-----BEGIN")
            && String::from_utf8_lossy(bytes).contains("PRIVATE KEY-----")
}

/// Loads a trusted signer public key (hex file -> raw 32 bytes) for `--verify-key`.
pub fn load_verify_key(key_path: &Path) -> Result<Vec<u8>, String> {
    load_public_key_file(key_path, "--verify-key")
}

/// Loads a trusted operator public key (hex file -> raw 32 bytes) for `--operator-key` /
/// `--require-operator-key`. Mirrors the `--verify-key` loader's error contract.
pub fn load_operator_key(key_path: &Path) -> Result<Vec<u8>, String> {
    load_public_key_file(key_path, "--operator-key")
}

/// Why `--require-capture full` is not satisfied, or `None` when it is (or was not asked for).
///
/// Satisfied only by a recognized native recording or an OTEL import whose `capture_level` is exactly
/// `"full"`, and only if no content object was replaced by a redaction sentinel. Anything that cannot
/// be established fails.
#[must_use]
pub fn capture_requirement_unmet(
    require_capture_full: bool,
    origin: &CaptureOrigin,
    redactions: &RedactionSummary,
) -> Option<String> {
    if !require_capture_full {
        return None;
    }
    let (level, why) = match origin {
        CaptureOrigin::Native => ("full", ""),
        CaptureOrigin::OtelImport(info) => (
            info.capture_level.as_str(),
            match info.capture_level.as_str() {
                "structural" => "metadata-only OTEL import; no message content was imported",
                "partial" => {
                    "partial OTEL import; the source telemetry captured message content for only some provider calls"
                }
                _ => "unrecognized OTEL capture level; message content capture is not established",
            },
        ),
        CaptureOrigin::Unknown(UnknownCapture::Redacted) => (
            "unknown (redacted)",
            "the object that recorded how the session was captured was redacted",
        ),
        CaptureOrigin::Unknown(UnknownCapture::Missing) => (
            "unknown",
            "the bundle holds no session config object to establish it",
        ),
        CaptureOrigin::Unknown(UnknownCapture::Unrecognized) => (
            "unknown",
            "the session config object is neither a native Akmon recording nor an OTEL import",
        ),
    };
    if level != "full" {
        return Some(format!(
            "--require-capture full: session capture level is {}, not \"full\" ({why})",
            quote_untrusted(level, 80)
        ));
    }
    (redactions.content_count > 0).then(|| {
        format!(
            "--require-capture full: {} content object(s) were replaced by redaction sentinels, so the original content is not in the bundle",
            redactions.content_count
        )
    })
}

/// Up to [`MAX_LISTED_KEY_IDS`] key ids, quoted unless plain, for an error message.
fn key_id_list<'a>(ids: impl ExactSizeIterator<Item = &'a str>) -> String {
    let more = ids.len().saturating_sub(MAX_LISTED_KEY_IDS);
    let mut out = ids
        .take(MAX_LISTED_KEY_IDS)
        .map(|id| plain_or_quoted(id, 80))
        .collect::<Vec<_>>()
        .join(", ");
    if more > 0 {
        out.push_str(&format!(" and {more} more"));
    }
    out
}

/// Explains why none of `claimed` entries verified: nothing to check, no key supplied, or no match.
fn unverified_reason<'a>(
    claimed: impl ExactSizeIterator<Item = &'a str>,
    trusted_keys: &[Vec<u8>],
    nothing: &str,
    entry: &str,
    flag: &str,
) -> String {
    let count = claimed.len();
    if count == 0 {
        return nothing.to_owned();
    }
    let claimed = key_id_list(claimed);
    if trusted_keys.is_empty() {
        return format!(
            "the bundle carries {count} {entry}(s) (claimed key_id {claimed}), but no {flag} was given, so none could be checked"
        );
    }
    let supplied: Vec<String> = trusted_keys.iter().map(|k| key_id(k)).collect();
    format!(
        "none of the {count} {entry}(s) was verified by a supplied key (claimed key_id {claimed}; supplied key_id {})",
        key_id_list(supplied.iter().map(String::as_str))
    )
}

/// Warnings that a key was supplied but signed nothing in this bundle.
///
/// Without the matching `--require-*` flag this does not fail the run, so it has to be said where
/// nobody can miss it: the headline of every rendering is built from these warnings. With the flag,
/// [`policy_violations`] reports it instead.
#[must_use]
pub fn unmatched_key_warnings(
    policy: &VerifyPolicy,
    signatures: &SignatureVerificationReport,
    operators: &OperatorVerificationReport,
) -> Vec<ReportViolation> {
    let mut out = Vec::new();
    if !policy.trusted_keys.is_empty() && !policy.require_signature && !signatures.any_verified() {
        let reason = unverified_reason(
            signatures.checks.iter().map(|c| c.claimed_key_id.as_str()),
            &policy.trusted_keys,
            "the bundle is unsigned",
            "signature",
            "--verify-key",
        );
        out.push(ReportViolation::general(
            VERIFY_KEY_UNMATCHED_CATEGORY,
            format!("the supplied --verify-key did NOT sign this bundle: {reason}"),
        ));
    }
    let operator_required = policy.require_operator || !policy.required_operator_key_ids.is_empty();
    if !policy.operator_trusted_keys.is_empty() && !operator_required && !operators.any_verified() {
        let reason = unverified_reason(
            operators.checks.iter().map(|c| c.claimed_key_id.as_str()),
            &policy.operator_trusted_keys,
            "the bundle carries no operator attestation",
            "operator attestation",
            "--operator-key",
        );
        out.push(ReportViolation::general(
            OPERATOR_KEY_UNMATCHED_CATEGORY,
            format!("the supplied --operator-key did NOT sign this bundle: {reason}"),
        ));
    }
    out
}

/// Every reason, other than integrity, for which the bundle does not pass under `policy`.
///
/// An invalid signature or attestation under a trusted key always fails; the rest applies only when
/// the matching `--require-*` flag was given. Together with the integrity result this is the trust
/// decision itself: a bundle passes when integrity is clean and this list is empty.
#[must_use]
pub fn policy_violations(
    policy: &VerifyPolicy,
    signatures: &SignatureVerificationReport,
    operators: &OperatorVerificationReport,
    facts: &ContentFacts,
) -> Vec<ReportViolation> {
    let mut out = Vec::new();
    if signatures.any_invalid() {
        out.push(ReportViolation::general(
            SIGNATURE_INVALID_CATEGORY,
            "a head signature names a trusted --verify-key but does not validate (tampered head or corrupt signature)".to_owned(),
        ));
    }
    if policy.require_signature && !signatures.any_verified() {
        let reason = unverified_reason(
            signatures.checks.iter().map(|c| c.claimed_key_id.as_str()),
            &policy.trusted_keys,
            "the bundle is unsigned",
            "signature",
            "--verify-key",
        );
        out.push(ReportViolation::general(
            SIGNATURE_REQUIREMENT_CATEGORY,
            format!("--require-signature: {reason}"),
        ));
    }

    if operators.any_invalid() {
        out.push(ReportViolation::general(
            OPERATOR_INVALID_CATEGORY,
            "an operator attestation names a trusted operator key but does not validate (tampered identity or head, or corrupt signature)".to_owned(),
        ));
    }
    let operator_reason = || {
        unverified_reason(
            operators.checks.iter().map(|c| c.claimed_key_id.as_str()),
            &policy.operator_trusted_keys,
            "the bundle carries no operator attestation",
            "operator attestation",
            "--operator-key",
        )
    };
    if policy.require_operator && !operators.any_verified() {
        out.push(ReportViolation::general(
            OPERATOR_REQUIREMENT_CATEGORY,
            format!("--require-operator: {}", operator_reason()),
        ));
    }
    for required in &policy.required_operator_key_ids {
        if !operators.verified_by(required) {
            out.push(ReportViolation::general(
                OPERATOR_REQUIREMENT_CATEGORY,
                format!(
                    "--require-operator-key: no attestation was verified by the required key_id {}",
                    plain_or_quoted(required, 80)
                ),
            ));
        }
    }

    if let Some(reason) = capture_requirement_unmet(
        policy.require_capture_full,
        &facts.origin,
        &facts.redactions,
    ) {
        out.push(ReportViolation::general(
            CAPTURE_REQUIREMENT_CATEGORY,
            reason,
        ));
    }
    out
}
