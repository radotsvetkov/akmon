//! Shared bundle-verification report shape and pass/fail policy.
//!
//! `akmon bundle verify` and `agef-verify` are two independent binaries that both decide whether
//! a bundle is trustworthy, and their JSON/human/Markdown output is what an auditor actually reads.
//! Before this module existed, each binary carried its own copy of the report struct and the
//! pass/fail policy (integrity + signature + operator-attestation + capture requirements); a fix
//! to one copy could silently miss the other, so the same bundle could verify differently
//! depending on which binary ran it. This module is the single implementation both binaries call
//! into ([`VerifyPolicy::load`] + [`evaluate_bundle`]), so that cannot happen. The pass/fail
//! requirements live in [`crate::policy`]; rendering lives in [`crate::render`] and
//! [`mod@crate::markdown`].

use akmon_journal::EventKind;
use serde::Serialize;

use crate::archive::BundleContents;
use crate::capture::{CaptureOrigin, UnknownCapture, capture_origin};
use crate::error::BundleError;
use crate::import_facts::ImportFacts;
use crate::redaction::{RedactionSummary, scan_redactions};
use crate::sanitize::{escape_json_text, plain_or_quoted, quote_untrusted, sanitize_display};
use crate::signing::{
    OperatorOutcome, OperatorVerificationReport, SignatureOutcome, SignatureVerificationReport,
    verify_manifest_signatures, verify_operator_attestations,
};
use crate::timestamp::{
    TimestampContext, TimestampReport, timestamp_violations, verify_timestamps,
};
use crate::verify::{BundleVerificationReport, verify_bundle};

pub use crate::policy::{
    CAPTURE_REQUIREMENT_CATEGORY, OPERATOR_INVALID_CATEGORY, OPERATOR_REQUIREMENT_CATEGORY,
    PolicyKeyError, SIGNATURE_INVALID_CATEGORY, SIGNATURE_REQUIREMENT_CATEGORY, VerifyPolicy,
    capture_requirement_unmet, load_operator_key, load_verify_key, policy_violations,
    unmatched_key_warnings,
};
pub use crate::render::{capture_human_line, capture_human_suffix, print_operator_human_block};

/// Said in every report, whatever the outcome: recording is not provable from the record itself.
pub const COMPLETENESS_NOTE: &str = "No tool can prove that everything the agent did was recorded. This report covers only what the bundle contains; any omissions listed are the ones the source telemetry or the importer reported.";

/// Machine-readable bundle verification result, shared by `akmon bundle verify`
/// (`akmon bundle import --verify-only`) and `agef-verify`.
///
/// Fields after `capture` were added in v3.0.0 and later; they are additive, so V1 consumers keep
/// working.
#[derive(Debug, Serialize)]
pub struct BundleVerifyReportV1 {
    /// Verifier crate version.
    pub akmon_version: String,
    /// AGEF specification version declared by the bundle manifest.
    pub agef_version: String,
    /// Path to the bundle file that was verified.
    pub bundle_path: String,
    /// Session UUID from the bundle manifest.
    pub session_id: String,
    /// Number of events decoded from `events.bin`.
    pub events_in_bundle: u64,
    /// Number of objects decoded from `objects/`.
    pub objects_in_bundle: u64,
    /// Holistic verdict: integrity clean, no invalid signatures, no invalid operator
    /// attestations, and (with the relevant `--require-*` flags) at least one signature and/or
    /// operator attestation verified, and any `--require-capture` satisfied.
    ///
    /// Without `--require-signature`, `passed == true` means INTEGRITY ONLY: read
    /// [`Self::signature_verified`] to learn whether a trusted key authenticated the head.
    pub passed: bool,
    /// Why the bundle did not pass: integrity violations first, then unmet requirements and invalid
    /// signatures (empty when `passed`). At most [`crate::verify::MAX_STORED_VIOLATIONS`] integrity
    /// violations are listed; see [`Self::violations_total`].
    pub violations: Vec<ReportViolation>,
    /// Per-signature verification results (empty when the bundle is unsigned).
    #[serde(default)]
    pub signatures: Vec<SignatureReport>,
    /// Per-operator-attestation verification results (empty when the bundle is unattributed). NOT
    /// skipped when empty, so an absent operator attestation is observable as `[]`.
    #[serde(default)]
    pub operators: Vec<OperatorReport>,
    /// Capture level, or `null` for bundles recognized as native Akmon recordings, which store full
    /// content. An OTEL import reports the level its importer recorded: `structural` carries metadata
    /// only, `partial` carries message content for only some calls. A bundle whose capture cannot be
    /// established reports `unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureField>,
    /// `true` when the AGEF integrity checks (hash chain, objects, head, counts) found nothing.
    pub integrity_ok: bool,
    /// `true` ONLY when integrity is OK AND at least one head signature verified against a trusted
    /// `--verify-key`. Always `false` when [`Self::integrity_ok`] is `false` (a signature over a head
    /// the contents do not hash to authenticates nothing); see `signatures` for per-entry outcomes.
    pub signature_verified: bool,
    /// `true` ONLY when integrity is OK AND at least one operator attestation verified against a
    /// trusted operator key. Always `false` when [`Self::integrity_ok`] is `false`. The operator
    /// identity strings stay self-asserted; it is the KEY that is verified.
    pub operator_key_verified: bool,
    /// Manifest hash algorithm (`sha256` or `blake3`).
    pub hash_algorithm: String,
    /// Manifest session head (the digest every signature and attestation covers).
    pub head: String,
    /// First and last event timestamps (inside the hash chain, as recorded by the producer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_window: Option<SessionWindow>,
    /// Manifest metadata that NO signature covers: anyone holding the file can edit it.
    pub unsigned_metadata: UnsignedMetadata,
    /// Non-fatal findings (for example manifest timestamps that disagree with the events).
    pub warnings: Vec<ReportViolation>,
    /// Number of violations found, including integrity violations not listed in
    /// [`Self::violations`].
    pub violations_total: u64,
    /// `true` when [`Self::violations`] does not list every violation found.
    pub violations_truncated: bool,
    /// Who recorded the session: `native`, `otel_import`, or `unknown`.
    pub capture_origin: String,
    /// When the agent was active according to the source telemetry (OTEL imports only; there,
    /// [`Self::session_window`] is the time of the import). Producer claim, not a trusted time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity_window: Option<ActivityWindow>,
    /// Objects replaced by redaction sentinels before the session head was computed.
    pub redacted_objects: RedactionSummary,
    /// Fixed statement that recording completeness cannot be proven.
    pub completeness_note: String,
    /// Results for each `manifest.timestamps[]` entry (empty when there is none). They never affect
    /// [`Self::integrity_ok`].
    pub timestamps: Vec<TimestampReport>,
    /// `true` ONLY when at least one timestamp was accepted: a TSA under a supplied `--tsa-ca` signed
    /// it, integrity is OK, and the signature it covers (if that is its target) was verified.
    pub timestamp_verified: bool,
}

impl BundleVerifyReportV1 {
    /// `true` when the bundle is recognized as an OTEL import.
    #[must_use]
    pub fn is_otel_import(&self) -> bool {
        self.capture_origin == "otel_import"
    }
}

/// Earliest start and latest end of the imported calls, RFC 3339 UTC, as the source reported them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActivityWindow {
    /// Earliest call start.
    pub start: String,
    /// Latest call end.
    pub end: String,
    /// Where the window comes from: `import_record` (written by the importer, covers provider and
    /// tool calls) or `provider_attempts` (derived from the provider-call events; older imports
    /// recorded no tool-call times).
    pub source: String,
}

/// First/last event timestamps, RFC 3339 UTC. These come from the events themselves, so they are
/// covered by integrity (and by any signature over the head) — but they are the producer's own
/// clock readings, not a trusted timestamp.
#[derive(Debug, Clone, Serialize)]
pub struct SessionWindow {
    /// `emitted_at` of the first event.
    pub first_event_at: String,
    /// `emitted_at` of the last event.
    pub last_event_at: String,
}

/// Manifest fields that are not part of any signed statement (AGEF-SIG-v1 covers only
/// `agef_version`, `hash_algorithm`, `session_id`, and `head`).
#[derive(Debug, Clone, Serialize)]
pub struct UnsignedMetadata {
    /// `manifest.session.created_at`.
    pub created_at: String,
    /// `manifest.session.ended_at`.
    pub ended_at: String,
    /// `manifest.producer.name`.
    pub producer_name: String,
    /// `manifest.producer.version`.
    pub producer_version: String,
}

/// Capture metadata for JSON output (F1); absent for native bundles.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CaptureField {
    /// Capture level: `full` (message content captured for every provider call), `partial`
    /// (content captured for some provider calls only), `structural` (metadata only), or `unknown`.
    pub level: String,
    /// Source OpenTelemetry semantic-conventions version (for example `1.37.0`).
    pub source_semconv: String,
    /// `true` when the object that recorded the capture level was redacted.
    pub config_redacted: bool,
    /// Omissions and call records written by the importer. Every field is optional, and each is
    /// omitted when nothing was reported.
    #[serde(flatten)]
    pub facts: ImportFacts,
}

impl CaptureField {
    /// The JSON/render view of a capture origin; `None` for native bundles.
    #[must_use]
    pub fn from_origin(origin: &CaptureOrigin) -> Option<Self> {
        match origin {
            CaptureOrigin::Native => None,
            CaptureOrigin::OtelImport(info) => Some(Self {
                level: info.capture_level.clone(),
                source_semconv: info.source_semconv.clone(),
                config_redacted: false,
                facts: info.facts.clone(),
            }),
            CaptureOrigin::Unknown(why) => Some(Self {
                level: "unknown".to_owned(),
                config_redacted: *why == UnknownCapture::Redacted,
                ..Self::default()
            }),
        }
    }
}

/// One signature-verification result for JSON output.
#[derive(Debug, Serialize)]
pub struct SignatureReport {
    /// Hex SHA-256 of the public key that verified the signature when `outcome` is `verified`;
    /// otherwise the unauthenticated value from the manifest entry.
    pub key_id: String,
    /// The `key_id` written in the manifest entry. Not covered by any signature.
    pub claimed_key_id: String,
    /// Signature scheme (`ed25519`).
    pub scheme: String,
    /// Outcome: `verified`, `invalid`, `unverified_no_key`, `unsupported_scheme`, or `malformed`.
    pub outcome: String,
}

/// Stable lowercase outcome string for [`SignatureReport::outcome`].
#[must_use]
pub fn signature_outcome_str(outcome: &SignatureOutcome) -> &'static str {
    match outcome {
        SignatureOutcome::Verified => "verified",
        SignatureOutcome::Invalid => "invalid",
        SignatureOutcome::UnverifiedNoKey => "unverified_no_key",
        SignatureOutcome::UnsupportedScheme => "unsupported_scheme",
        SignatureOutcome::Malformed => "malformed",
    }
}

/// Maps the library signature report into report-compatible JSON entries.
#[must_use]
pub fn signature_reports(report: &SignatureVerificationReport) -> Vec<SignatureReport> {
    report
        .checks
        .iter()
        .map(|c| SignatureReport {
            key_id: c.key_id.clone(),
            claimed_key_id: c.claimed_key_id.clone(),
            scheme: c.scheme.clone(),
            outcome: signature_outcome_str(&c.outcome).to_owned(),
        })
        .collect()
}

/// One operator-attestation verification result for JSON output (D-20).
///
/// Honesty contract (O8): `operator_key_verified` is the only field that attests trust — `true`
/// ONLY when a trusted operator key validated the signed `AGEF-OPERATOR-v1` statement. The
/// identity fields are self-asserted and attacker-controlled; their truth is gated by
/// `operator_key_verified`.
#[derive(Debug, Serialize)]
pub struct OperatorReport {
    /// Hex SHA-256 of the public key that verified the attestation when `outcome` is `verified`;
    /// otherwise the unauthenticated value from the manifest entry.
    pub key_id: String,
    /// The `key_id` written in the manifest entry. Not covered by any signature.
    pub claimed_key_id: String,
    /// Signature scheme (`ed25519`).
    pub scheme: String,
    /// Self-asserted operator identifier (signed but attacker-controlled until verified).
    pub operator_id: String,
    /// Self-asserted operator display name.
    pub display_name: String,
    /// Self-asserted operator role.
    pub role: String,
    /// Self-asserted operator organization.
    pub org: String,
    /// RFC3339 timestamp the attestation was produced (unsigned metadata).
    pub created_at: String,
    /// Outcome: `verified`, `invalid`, `unverified_no_key`, `unsupported_scheme`, or `malformed`.
    pub outcome: String,
    /// `true` ONLY when `outcome == verified` (a trusted operator key validated the attestation).
    pub operator_key_verified: bool,
}

/// Stable lowercase outcome string for [`OperatorReport::outcome`].
#[must_use]
pub fn operator_outcome_str(outcome: &OperatorOutcome) -> &'static str {
    match outcome {
        OperatorOutcome::Verified => "verified",
        OperatorOutcome::Invalid => "invalid",
        OperatorOutcome::UnverifiedNoKey => "unverified_no_key",
        OperatorOutcome::UnsupportedScheme => "unsupported_scheme",
        OperatorOutcome::Malformed => "malformed",
    }
}

/// Maps the library operator report into report-compatible JSON entries (parallels
/// [`signature_reports`]).
#[must_use]
pub fn operator_reports(report: &OperatorVerificationReport) -> Vec<OperatorReport> {
    report
        .checks
        .iter()
        .map(|c| OperatorReport {
            key_id: c.key_id.clone(),
            claimed_key_id: c.claimed_key_id.clone(),
            scheme: c.scheme.clone(),
            operator_id: c.operator_id.clone(),
            display_name: c.display_name.clone(),
            role: c.role.clone(),
            org: c.org.clone(),
            created_at: c.created_at.clone(),
            outcome: operator_outcome_str(&c.outcome).to_owned(),
            operator_key_verified: c.outcome == OperatorOutcome::Verified,
        })
        .collect()
}

/// Escapes an attacker-controlled manifest string for terminal display (O8). Kept for API
/// compatibility; delegates to the one shared escaper, [`sanitize_display`].
#[must_use]
pub fn sanitize_operator_field(value: &str) -> String {
    sanitize_display(value)
}

/// Maps a [`BundleError`] from [`crate::read_bundle`] to a stable category string.
#[must_use]
pub fn bundle_read_error_category(err: &BundleError) -> &'static str {
    match err {
        BundleError::Io(_) => "io_error",
        BundleError::InvalidArchive(_) => "invalid_archive",
        BundleError::InvalidCompression(_) => "invalid_compression",
        BundleError::InvalidManifest(_) => "invalid_manifest",
        BundleError::UnsupportedAgefVersion(_) => "unsupported_agef_version",
        BundleError::UnsupportedHashAlgorithm(_) => "unsupported_hash_algorithm",
        BundleError::MalformedFraming(_) => "malformed_framing",
        BundleError::FrameTooLarge(_) => "frame_too_large",
        BundleError::NonCanonicalCbor => "non_canonical_cbor",
        BundleError::UnknownEventKind(_) => "unknown_event_kind",
        BundleError::UnknownAttemptStatus(_) => "unknown_attempt_status",
        BundleError::MissingObject(_) => "missing_object",
        BundleError::ObjectHashMismatch(_) => "object_hash_mismatch",
        BundleError::HeadMismatch { .. } => "head_mismatch",
        BundleError::UnknownBundleFile(_) => "unknown_bundle_file",
        BundleError::BundleTooLarge(_) => "bundle_too_large",
        BundleError::TooManyEvents(_) => "too_many_events",
    }
}

/// Exit code for a [`BundleError`] encountered while reading a bundle: 3 for an I/O failure, 1 for
/// everything else (a malformed, corrupt, truncated, or oversized archive is a failed verification).
#[must_use]
pub fn bundle_read_exit_code(err: &BundleError) -> u8 {
    match err {
        BundleError::Io(_) => 3,
        _ => 1,
    }
}

/// One shared JSON error shape for every bundle command and both verifier binaries (TC-13).
///
/// Emitted on stdout whenever a command cannot produce its normal report (unreadable file,
/// malformed archive, bad key, refused operation). `passed` is always `false`, so a consumer can
/// read one field on every path, success report or error.
#[derive(Debug, Serialize)]
pub struct ToolErrorV1 {
    /// Producer tool name (`akmon` or `agef-verify`).
    pub tool: String,
    /// Producer crate version.
    pub akmon_version: String,
    /// Always `false`.
    pub passed: bool,
    /// Human-readable error description.
    pub error: String,
    /// Stable error category for automation.
    pub category: String,
    /// Target session UUID when `category` is `session_id_collision` (import only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub colliding_session_id: Option<String>,
}

impl ToolErrorV1 {
    /// Builds an error body for `tool` with the given category and message.
    #[must_use]
    pub fn new(tool: &str, category: &str, error: String) -> Self {
        Self {
            tool: tool.to_owned(),
            akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
            passed: false,
            error,
            category: category.to_owned(),
            colliding_session_id: None,
        }
    }

    /// Prints the error as pretty JSON on stdout (best effort; serialization cannot fail for this
    /// plain-string shape, and a failure is silently dropped rather than panicking).
    pub fn print_json(&self) {
        if let Ok(json) = serde_json::to_string_pretty(self) {
            println!("{}", escape_json_text(&json));
        }
    }
}

/// One bundle verification violation (or warning) for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct ReportViolation {
    /// Stable category identifier.
    pub category: String,
    /// Event content hash in hex when applicable.
    pub event_hash: Option<String>,
    /// Object hash in hex when applicable.
    pub object_hash: Option<String>,
    /// Human-readable explanation. Text from the bundle is quoted and escaped in it.
    pub message: String,
}

impl ReportViolation {
    /// A violation or warning that refers to no particular event or object.
    #[must_use]
    pub fn general(category: &str, message: String) -> Self {
        Self {
            category: category.to_owned(),
            event_hash: None,
            object_hash: None,
            message,
        }
    }
}

/// Converts a fail-soft [`BundleVerificationReport`] into JSON report violations.
#[must_use]
pub fn report_violations(report: &BundleVerificationReport) -> Vec<ReportViolation> {
    report
        .violations
        .iter()
        .map(|v| ReportViolation {
            category: v.category().to_owned(),
            event_hash: v.event_hash_hex(),
            object_hash: v.object_hash_hex(),
            message: v.message(),
        })
        .collect()
}

/// Warning category: `manifest.session.created_at` disagrees with the first event timestamp.
pub const CREATED_AT_MISMATCH_CATEGORY: &str = "manifest_created_at_mismatch";

/// Warning category: `manifest.session.ended_at` disagrees with the last event timestamp.
pub const ENDED_AT_MISMATCH_CATEGORY: &str = "manifest_ended_at_mismatch";

/// Warning category: a verified entry names a different key than the one that verified it.
pub const KEY_ID_MISMATCH_CATEGORY: &str = "key_id_mismatch";

/// Warning category: an entry's `key_id` is not 64 lowercase hex characters.
pub const KEY_ID_MALFORMED_CATEGORY: &str = "key_id_malformed";

/// Warning category: the importer's record holds fields of an unexpected type, which were ignored.
pub const IMPORT_RECORD_IGNORED_CATEGORY: &str = "import_record_field_ignored";

/// Warning category: a provider call lies outside the activity window the importer recorded.
pub const ACTIVITY_WINDOW_MISMATCH_CATEGORY: &str = "activity_window_mismatch";

/// Warning category: an object looks like a redaction sentinel but is malformed.
pub const MALFORMED_SENTINEL_CATEGORY: &str = "malformed_redaction_sentinel";

/// Warning category: the manifest holds fields that this version does not know.
pub const UNKNOWN_MANIFEST_FIELD_CATEGORY: &str = "unknown_manifest_field";

/// Most key-id warnings listed; a manifest can hold any number of entries.
const MAX_KEY_ID_WARNINGS: usize = 20;

/// Formats an event timestamp as RFC 3339 UTC (whole seconds, as stored on the wire).
fn rfc3339(ts: time::OffsetDateTime) -> String {
    ts.to_offset(time::UtcOffset::UTC)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| ts.unix_timestamp().to_string())
}

/// Compares the manifest's (unsigned) session time window with the first/last event timestamps at
/// second precision. Disagreement is a WARNING, never a failure: the manifest fields are not
/// signed, and the authoritative times are the event timestamps inside the hash chain.
#[must_use]
pub fn metadata_warnings(contents: &BundleContents) -> Vec<ReportViolation> {
    let (Some(first), Some(last)) = (contents.events.first(), contents.events.last()) else {
        return Vec::new();
    };
    let session = &contents.manifest.session;
    let checks = [
        (
            CREATED_AT_MISMATCH_CATEGORY,
            "created_at",
            &session.created_at,
            "first",
            first.emitted_at,
        ),
        (
            ENDED_AT_MISMATCH_CATEGORY,
            "ended_at",
            &session.ended_at,
            "last",
            last.emitted_at,
        ),
    ];
    let mut warnings = Vec::new();
    for (category, field, declared, which, event_ts) in checks {
        let parsed =
            time::OffsetDateTime::parse(declared, &time::format_description::well_known::Rfc3339);
        let agrees = parsed.is_ok_and(|ts| ts.unix_timestamp() == event_ts.unix_timestamp());
        if !agrees {
            warnings.push(ReportViolation {
                category: category.to_owned(),
                event_hash: None,
                object_hash: None,
                message: format!(
                    "unsigned manifest session.{field} ({}) disagrees with the {which} event timestamp ({}); the event timestamp is the one covered by integrity",
                    plain_or_quoted(declared, 80),
                    rfc3339(event_ts)
                ),
            });
        }
    }
    warnings
}

/// Warnings about `key_id` values that do not describe the key that verified the entry, or that
/// cannot be a key id at all. `key_id` is covered by no signature, so such a value may be an attempt
/// to credit a signature to someone else.
fn key_id_warnings(
    signatures: &SignatureVerificationReport,
    operators: &OperatorVerificationReport,
) -> Vec<ReportViolation> {
    let entries = signatures
        .checks
        .iter()
        .map(|c| ("signature", &c.claimed_key_id, &c.verified_key_id))
        .chain(operators.checks.iter().map(|c| {
            (
                "operator attestation",
                &c.claimed_key_id,
                &c.verified_key_id,
            )
        }));
    let mut warnings = Vec::new();
    for (what, claimed, verified) in entries {
        if warnings.len() == MAX_KEY_ID_WARNINGS {
            break;
        }
        let shown = quote_untrusted(claimed, 80);
        match verified {
            Some(kid) if kid != claimed => warnings.push(ReportViolation::general(
                KEY_ID_MISMATCH_CATEGORY,
                format!(
                    "one {what} entry claims key_id {shown} but was verified by key_id {kid}; the claimed value is unsigned and was disregarded"
                ),
            )),
            None if !is_key_id(claimed) => warnings.push(ReportViolation::general(
                KEY_ID_MALFORMED_CATEGORY,
                format!("one {what} entry has a key_id that is not 64 lowercase hex characters: {shown}"),
            )),
            _ => {}
        }
    }
    warnings
}

/// A warning naming the manifest fields that this version does not know. They are accepted so that
/// later AGEF versions can add fields, but nothing checks them, and someone who reads the manifest
/// next to a passing report could take them for verified.
fn unknown_fields_warning(contents: &BundleContents) -> Option<ReportViolation> {
    let unknown = &contents.unknown_manifest_fields;
    if unknown.total == 0 {
        return None;
    }
    let mut names = unknown
        .names
        .iter()
        .map(|name| quote_untrusted(name, 120))
        .collect::<Vec<_>>()
        .join(", ");
    let more = unknown.total.saturating_sub(unknown.names.len() as u64);
    if more > 0 {
        names.push_str(&format!(" and {more} more"));
    }
    Some(ReportViolation::general(
        UNKNOWN_MANIFEST_FIELD_CATEGORY,
        format!(
            "the manifest holds {} field(s) that this version does not know; no signature covers them and nothing here checked them: {names}",
            unknown.total
        ),
    ))
}

/// Whether `value` has the form [`crate::signing::key_id`] produces.
fn is_key_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Earliest start and latest end over every provider-call attempt.
fn attempts_window(
    contents: &BundleContents,
) -> Option<(time::OffsetDateTime, time::OffsetDateTime)> {
    let attempts = contents.events.iter().flat_map(|e| match &e.kind {
        EventKind::ProviderCall { attempts, .. } => attempts.as_slice(),
        _ => &[],
    });
    attempts.fold(None, |window, a| match window {
        None => Some((a.started_at, a.ended_at)),
        Some((start, end)) => Some((start.min(a.started_at), end.max(a.ended_at))),
    })
}

/// The source-reported activity window of an OTEL import, plus a warning when the importer's record
/// contradicts the provider-call events.
fn activity_window(
    contents: &BundleContents,
    facts: &ImportFacts,
) -> (Option<ActivityWindow>, Option<ReportViolation>) {
    let attempts = attempts_window(contents);
    let Some((start, end)) = facts.activity_window else {
        let window = attempts.map(|(start, end)| ActivityWindow {
            start: rfc3339(start),
            end: rfc3339(end),
            source: "provider_attempts".to_owned(),
        });
        return (window, None);
    };
    // Event timestamps carry whole seconds only.
    let outside = attempts.is_some_and(|(first, last)| {
        first.unix_timestamp() < start.unix_timestamp()
            || last.unix_timestamp() > end.unix_timestamp()
    });
    let window = ActivityWindow {
        start: rfc3339(start),
        end: rfc3339(end),
        source: "import_record".to_owned(),
    };
    let warning = outside.then(|| {
        ReportViolation::general(
            ACTIVITY_WINDOW_MISMATCH_CATEGORY,
            "a provider call lies outside the activity window recorded by the importer".to_owned(),
        )
    });
    (Some(window), warning)
}

/// What a bundle's own objects say about how it was captured and whether content was redacted.
#[derive(Debug, Clone)]
pub struct ContentFacts {
    /// Who recorded the session, and at which capture level.
    pub origin: CaptureOrigin,
    /// Redaction sentinels found among the objects.
    pub redactions: RedactionSummary,
}

impl ContentFacts {
    /// Reads the facts from a parsed bundle.
    #[must_use]
    pub fn from_bundle(contents: &BundleContents) -> Self {
        Self {
            origin: capture_origin(contents),
            redactions: scan_redactions(contents),
        }
    }
}

/// Results of the individual checks, from which [`build_verify_report`] assembles the report.
#[derive(Debug)]
pub struct CheckResults {
    /// The holistic verdict.
    pub passed: bool,
    /// The integrity result alone.
    pub integrity_ok: bool,
    /// Violations to list.
    pub violations: Vec<ReportViolation>,
    /// Violations found, listed or not.
    pub violations_total: u64,
    /// Head-signature results.
    pub signatures: Vec<SignatureReport>,
    /// Operator-attestation results.
    pub operators: Vec<OperatorReport>,
    /// Timestamp results.
    pub timestamps: Vec<TimestampReport>,
}

/// Assembles the final [`BundleVerifyReportV1`] from already-computed check results.
#[must_use]
pub fn build_verify_report(
    bundle_path_display: String,
    contents: &BundleContents,
    facts: ContentFacts,
    checks: CheckResults,
) -> BundleVerifyReportV1 {
    let manifest = &contents.manifest;
    let CheckResults {
        passed,
        integrity_ok,
        violations,
        violations_total,
        signatures,
        operators,
        timestamps,
    } = checks;
    // A signature or attestation over a head the contents do not hash to authenticates nothing:
    // the top-level flags are gated on integrity so a JSON consumer reading only them cannot
    // mistake a tampered bundle for an authenticated one. The per-entry outcomes in
    // `signatures`/`operators` still show what each signature check found.
    let signature_verified = integrity_ok && signatures.iter().any(|s| s.outcome == "verified");
    let operator_key_verified = integrity_ok && operators.iter().any(|o| o.operator_key_verified);
    let session_window = match (contents.events.first(), contents.events.last()) {
        (Some(first), Some(last)) => Some(SessionWindow {
            first_event_at: rfc3339(first.emitted_at),
            last_event_at: rfc3339(last.emitted_at),
        }),
        _ => None,
    };

    let mut warnings = metadata_warnings(contents);
    let mut window = None;
    if let CaptureOrigin::OtelImport(info) = &facts.origin {
        let (found, warning) = activity_window(contents, &info.facts);
        window = found;
        warnings.extend(warning);
        if !info.facts.ignored_fields.is_empty() {
            warnings.push(ReportViolation::general(
                IMPORT_RECORD_IGNORED_CATEGORY,
                format!(
                    "the importer's record holds values of an unexpected type; ignored: {}",
                    info.facts.ignored_fields.join(", ")
                ),
            ));
        }
    }
    warnings.extend(unknown_fields_warning(contents));
    if facts.redactions.malformed_count > 0 {
        warnings.push(ReportViolation::general(
            MALFORMED_SENTINEL_CATEGORY,
            format!(
                "{} object(s) look like redaction sentinels but are malformed; treat them as neither content nor a trustworthy redaction record",
                facts.redactions.malformed_count
            ),
        ));
    }

    BundleVerifyReportV1 {
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        agef_version: manifest.agef_version.clone(),
        bundle_path: bundle_path_display,
        session_id: manifest.session.id.clone(),
        events_in_bundle: contents.events.len() as u64,
        objects_in_bundle: contents.objects.len() as u64,
        passed,
        violations_truncated: violations_total > violations.len() as u64,
        violations_total,
        violations,
        signatures,
        operators,
        capture: CaptureField::from_origin(&facts.origin),
        integrity_ok,
        signature_verified,
        operator_key_verified,
        hash_algorithm: manifest.hash_algorithm.clone(),
        head: manifest.session.head.clone(),
        session_window,
        unsigned_metadata: UnsignedMetadata {
            created_at: manifest.session.created_at.clone(),
            ended_at: manifest.session.ended_at.clone(),
            producer_name: manifest.producer.name.clone(),
            producer_version: manifest.producer.version.clone(),
        },
        warnings,
        capture_origin: facts.origin.as_str().to_owned(),
        activity_window: window,
        redacted_objects: facts.redactions,
        completeness_note: COMPLETENESS_NOTE.to_owned(),
        timestamp_verified: timestamps.iter().any(|t| t.accepted),
        timestamps,
    }
}

/// The report for a bundle refused on integrity grounds alone, with no signature or operator checks
/// run (`akmon bundle import`).
#[must_use]
pub fn integrity_failure_report(
    bundle_path_display: String,
    contents: &BundleContents,
    verification: &BundleVerificationReport,
) -> BundleVerifyReportV1 {
    let checks = CheckResults {
        passed: false,
        integrity_ok: verification.is_clean(),
        violations: report_violations(verification),
        violations_total: verification.violations_total,
        signatures: Vec::new(),
        operators: Vec::new(),
        timestamps: Vec::new(),
    };
    build_verify_report(
        bundle_path_display,
        contents,
        ContentFacts::from_bundle(contents),
        checks,
    )
}

/// Runs integrity, signature, operator-attestation, and capture checks on a parsed bundle and
/// returns the complete report. This is the whole verification decision, shared by both binaries.
#[must_use]
pub fn evaluate_bundle(
    bundle_path_display: String,
    contents: &BundleContents,
    policy: &VerifyPolicy,
) -> BundleVerifyReportV1 {
    let verification = verify_bundle(contents);
    let sig_report = verify_manifest_signatures(&contents.manifest, &policy.trusted_keys);
    let op_report = verify_operator_attestations(&contents.manifest, &policy.operator_trusted_keys);
    let facts = ContentFacts::from_bundle(contents);

    let integrity_ok = verification.is_clean();
    let timestamps = verify_timestamps(
        &contents.manifest,
        &policy.tsa_trust,
        &TimestampContext {
            signatures: &sig_report,
            integrity_ok,
            last_event: contents.events.last().map(|e| e.emitted_at),
            now: time::OffsetDateTime::now_utc(),
        },
    );

    let mut unmet = policy_violations(policy, &sig_report, &op_report, &facts);
    unmet.extend(timestamp_violations(
        &timestamps.reports,
        &policy.tsa_trust,
        policy.require_timestamp,
    ));
    let checks = CheckResults {
        passed: integrity_ok && unmet.is_empty(),
        integrity_ok,
        violations_total: verification.violations_total + unmet.len() as u64,
        violations: report_violations(&verification)
            .into_iter()
            .chain(unmet)
            .collect(),
        signatures: signature_reports(&sig_report),
        operators: operator_reports(&op_report),
        timestamps: timestamps.reports,
    };
    let mut report = build_verify_report(bundle_path_display, contents, facts, checks);
    report
        .warnings
        .extend(unmatched_key_warnings(policy, &sig_report, &op_report));
    report
        .warnings
        .extend(key_id_warnings(&sig_report, &op_report));
    report.warnings.extend(timestamps.warnings);
    report
}
