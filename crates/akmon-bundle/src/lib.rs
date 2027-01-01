//! AGEF bundle primitives for Akmon.
//!
//! This crate provides:
//! - `manifest.json` parsing and canonical JSON serialization.
//! - `events.bin` length-delimited canonical-CBOR framing.
//! - `objects/<hex>` naming helper.
//! - `tar.zst` bundle read/write helpers.
//! - store-independent bundle integrity verification (see [`verify`]).
//! - optional Ed25519 detached session signatures (see [`signing`]; AGEF v0.1.2).
//! - the shared verification report (see [`report`]), its pass/fail requirements (see [`policy`]),
//!   and its human and Markdown renderings (see [`render`] and [`mod@markdown`]), with terminal-safe escaping of manifest strings (see [`sanitize`]).

pub mod archive;
mod base64;
pub mod capture;
pub mod error;
pub mod events;
pub mod import_facts;
mod json_bounds;
pub mod manifest;
pub mod markdown;
pub mod objects;
pub mod policy;
pub mod redaction;
pub mod render;
pub mod report;
pub mod sanitize;
pub mod sentinel;
pub mod signing;
pub mod spki;
mod tar_header;
pub mod timestamp;
pub mod unknown_fields;
pub mod verify;

pub use archive::{
    BundleContents, DEFAULT_MAX_BUNDLE_DECODED_BYTES, DEFAULT_MAX_BUNDLE_EVENTS, ReadBundleLimits,
    ReadBundleOptions, WriteBundleOptions, looks_like_bundle, parse_algorithm, read_bundle,
    read_bundle_limited, read_bundle_with_limits, read_verified_bundle, write_bundle,
};
pub use capture::{
    CaptureOrigin, NATIVE_CONFIG_MARKER, OtelCaptureInfo, UnknownCapture, capture_origin,
    is_native_config, otel_capture_info,
};
pub use error::BundleError;
pub use events::{DEFAULT_MAX_EVENT_FRAME_LEN, EventsReader, EventsWriter};
pub use import_facts::{DroppedCounts, ImportFacts, RecordedCall, SkippedOperation};
pub use manifest::{Manifest, ManifestSignature, OperatorAttestation, Producer, SessionMetadata};
pub use markdown::{markdown, markdown_escape};
pub use objects::object_filename;
pub use policy::{
    CAPTURE_REQUIREMENT_CATEGORY, OPERATOR_INVALID_CATEGORY, OPERATOR_KEY_UNMATCHED_CATEGORY,
    OPERATOR_REQUIREMENT_CATEGORY, PolicyKeyError, SIGNATURE_INVALID_CATEGORY,
    SIGNATURE_REQUIREMENT_CATEGORY, VERIFY_KEY_UNMATCHED_CATEGORY, VerifyPolicy,
    capture_requirement_unmet, load_operator_key, load_public_key_file, load_verify_key,
    policy_violations, unmatched_key_warnings,
};
pub use redaction::{
    RedactedObject, RedactedRole, RedactionSummary, SentinelStatus, scan_redactions,
    sentinel_status,
};
pub use render::{
    capture_human_line, capture_human_suffix, content_variants_line, headline, human_lines,
    omission_lines, print_operator_human_block,
};
pub use report::{
    ActivityWindow, BundleVerifyReportV1, COMPLETENESS_NOTE, CREATED_AT_MISMATCH_CATEGORY,
    CaptureField, CheckResults, ContentFacts, ENDED_AT_MISMATCH_CATEGORY, OperatorReport,
    ReportViolation, SessionWindow, SignatureReport, ToolErrorV1, UNKNOWN_MANIFEST_FIELD_CATEGORY,
    UnsignedMetadata, build_verify_report, bundle_read_error_category, bundle_read_exit_code,
    evaluate_bundle, integrity_failure_report, metadata_warnings, operator_outcome_str,
    operator_reports, report_violations, sanitize_operator_field, signature_outcome_str,
    signature_reports,
};
pub use sanitize::{
    MAX_SHOWN_CHARS, escape_json_text, plain_or_quoted, quote_untrusted, sanitize_bounded,
    sanitize_display, sanitize_line,
};
pub use sentinel::{
    SentinelMarker, SentinelParseError, is_sentinel, sentinel_from_original,
    sentinel_to_canonical_cbor, try_parse_sentinel,
};
pub use signing::{
    OPERATOR_STATEMENT_VERSION, OperatorCheck, OperatorIdentity, OperatorOutcome,
    OperatorVerificationReport, SCHEME_ED25519, SIG_STATEMENT_VERSION, SignatureCheck,
    SignatureOutcome, SignatureVerificationReport, SigningError, build_operator_attestation,
    generate_pkcs8, key_id, operator_statement, parse_public_key_hex, public_key_from_pkcs8,
    sign_statement, signing_statement, validate_operator_field, verify_manifest_signatures,
    verify_operator_attestations, verify_statement,
};
pub use spki::{ED25519_SPKI_DER_LEN, ed25519_spki_der, ed25519_spki_pem};
pub use timestamp::{
    MAX_TIMESTAMPS, MAX_TOKEN_BYTES, ManifestTimestamp, TimestampOutcome, TimestampReport,
    TimestampRequest, TimestampTarget, TokenError, TsaTrust, check_new_token, token_carries_signer,
    token_from_response, token_gen_time,
};
pub use unknown_fields::UnknownManifestFields;
pub use verify::{
    BundleVerificationReport, BundleViolation, MAX_STORED_VIOLATIONS, verify_bundle,
    verify_bundle_strict,
};
