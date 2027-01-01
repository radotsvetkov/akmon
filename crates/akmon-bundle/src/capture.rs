//! How a bundle's content was captured, read from its `SessionStart` config object.
//!
//! `akmon otel import` records, inside the `SessionStart` *config object*, whether
//! the source telemetry carried real message content (`capture_level = "full"`) or
//! only structural metadata (`capture_level = "structural"`). Because that config
//! object is referenced by `SessionStart`, its bytes are committed into the session
//! head — tampering with the recorded capture level changes the head and breaks both
//! integrity and signature verification.
//!
//! A bundle whose content was never captured still verifies and signature-checks
//! perfectly: integrity proves the *evidence* is intact, not that *message content*
//! was attested. A verifier that prints a bare "VERIFIED" would mislead an auditor.
//!
//! Native Akmon sessions record their own content and store an agent config object
//! instead ([`is_native_config`]). [`capture_origin`] tells the two apart and fails
//! closed: a config object that is missing, redacted, or in any other shape is
//! [`CaptureOrigin::Unknown`], never "full".

use crate::archive::BundleContents;
use crate::import_facts::{ImportFacts, parse_otel_config};
use crate::redaction::{SentinelStatus, sentinel_status};
use akmon_journal::EventKind;
use ciborium::Value;

/// Key that marks a config object as written by native Akmon capture.
///
/// A native producer stores a canonical-CBOR map holding this key with the value `true`. Sessions
/// recorded before the marker existed are recognized by the exact shape of their config map.
pub const NATIVE_CONFIG_MARKER: &str = "akmon_native_config";

/// Longest recorded capture level believed. Every defined level is at most ten characters; a longer
/// value is treated like one of the wrong type, so it cannot flood a report.
pub(crate) const MAX_CAPTURE_LEVEL_CHARS: usize = 64;

/// Longest recorded semantic-conventions version kept, in characters; the rest is cut.
const MAX_SEMCONV_CHARS: usize = 200;

/// Largest native config object considered. Real ones are well under a kilobyte; the cap bounds what
/// decoding an attacker-supplied object can allocate.
const MAX_NATIVE_CONFIG_BYTES: usize = 1 << 20;

/// OTEL-import capture metadata extracted from a parsed bundle's `SessionStart` config object.
///
/// Present only when the bundle is an `akmon otel import` (the config object carries
/// `akmon_otel_config == true`). See [`otel_capture_info`].
#[derive(Debug, Clone, PartialEq)]
pub struct OtelCaptureInfo {
    /// Recorded capture level: `"full"` (real message content present for every provider call),
    /// `"partial"` (content present for some provider calls only), or `"structural"` (metadata
    /// only — content was not captured by the source telemetry). `"unknown"` if the config object
    /// omits the field.
    pub capture_level: String,
    /// Pinned OpenTelemetry semantic-conventions version the importer targeted (for example
    /// `"1.37.0"`). Empty string if the config object omits the field.
    pub source_semconv: String,
    /// What else the importer recorded: known omissions, source call times.
    pub facts: ImportFacts,
}

/// Why a bundle's capture is [`CaptureOrigin::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownCapture {
    /// There is no `SessionStart` event, or its config object is not in the bundle.
    Missing,
    /// The config object was replaced by a redaction sentinel (or something shaped like one), so the
    /// capture level it recorded is gone.
    Redacted,
    /// The config object is neither an OTEL import config nor a native agent config.
    Unrecognized,
}

/// Who recorded the session, as far as its config object tells.
#[derive(Debug, Clone, PartialEq)]
pub enum CaptureOrigin {
    /// Recorded by Akmon's own agent runtime, which stores full message content.
    Native,
    /// Imported from OpenTelemetry; the capture level is whatever the importer recorded.
    OtelImport(Box<OtelCaptureInfo>),
    /// Not established. Never counts as full capture.
    Unknown(UnknownCapture),
}

impl CaptureOrigin {
    /// Stable identifier used in JSON reports.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::OtelImport(_) => "otel_import",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// The bytes of the `SessionStart` config object, when present in the bundle.
fn config_object(contents: &BundleContents) -> Option<&[u8]> {
    let config_hash = contents.events.iter().find_map(|event| match &event.kind {
        EventKind::SessionStart { config_hash, .. } => Some(config_hash),
        _ => None,
    })?;
    contents.objects.get(config_hash).map(Vec::as_slice)
}

/// Classifies how the bundle's content was captured, failing closed to [`CaptureOrigin::Unknown`].
#[must_use]
pub fn capture_origin(contents: &BundleContents) -> CaptureOrigin {
    let Some(bytes) = config_object(contents) else {
        return CaptureOrigin::Unknown(UnknownCapture::Missing);
    };
    if let Some(info) = parse_capture_info(bytes) {
        return CaptureOrigin::OtelImport(Box::new(info));
    }
    if !matches!(sentinel_status(bytes), SentinelStatus::NotSentinel) {
        return CaptureOrigin::Unknown(UnknownCapture::Redacted);
    }
    if is_native_config(bytes) {
        return CaptureOrigin::Native;
    }
    CaptureOrigin::Unknown(UnknownCapture::Unrecognized)
}

/// Extracts OTEL-import capture info from a parsed bundle, or `None` if it is not an OTEL import.
///
/// Locates the `SessionStart` event, looks up its `config_hash` object bytes in
/// [`BundleContents::objects`], and parses them as JSON. When the object is an OTEL config
/// object (`akmon_otel_config == true`), returns its `capture_level` (default `"unknown"`),
/// `source_semconv` (default `""`), and the optional import facts.
///
/// `None` does NOT mean full capture: it covers native sessions, missing or redacted config objects,
/// and unknown producers alike. Use [`capture_origin`] to tell those apart.
#[must_use]
pub fn otel_capture_info(contents: &BundleContents) -> Option<OtelCaptureInfo> {
    parse_capture_info(config_object(contents)?)
}

fn parse_capture_info(bytes: &[u8]) -> Option<OtelCaptureInfo> {
    let config = parse_otel_config(bytes)?;
    Some(OtelCaptureInfo {
        capture_level: config.capture_level.unwrap_or_else(|| "unknown".to_owned()),
        source_semconv: config.source_semconv.map_or_else(String::new, |v| {
            match v.char_indices().nth(MAX_SEMCONV_CHARS) {
                Some((cut, _)) => format!("{}...", &v[..cut]),
                None => v,
            }
        }),
        facts: config.facts,
    })
}

/// Whether `bytes` are a native Akmon agent config object: a canonical-CBOR map that either carries
/// [`NATIVE_CONFIG_MARKER`]` = true`, or has exactly the fields and types of the agent config every
/// Akmon release from v2.0.0 to v3.0.0 stored (those carry no marker).
#[must_use]
pub fn is_native_config(bytes: &[u8]) -> bool {
    // CBOR major type 5 (map): cheap rejection before decoding anything.
    if bytes.len() > MAX_NATIVE_CONFIG_BYTES || bytes.first().is_none_or(|b| b >> 5 != 5) {
        return false;
    }
    let Ok(value) = ciborium::de::from_reader::<Value, _>(bytes) else {
        return false;
    };
    let mut canonical = Vec::with_capacity(bytes.len());
    if ciborium::ser::into_writer(&value, &mut canonical).is_err() || canonical != bytes {
        return false;
    }
    let Some(entries) = value.as_map() else {
        return false;
    };
    let marked = entries
        .iter()
        .any(|(k, v)| k.as_text() == Some(NATIVE_CONFIG_MARKER) && v.as_bool() == Some(true));
    marked || is_legacy_native_shape(entries)
}

/// The unmarked agent config map of v2.0.0 to v3.0.0: these nine fields, in this order.
fn is_legacy_native_shape(entries: &[(Value, Value)]) -> bool {
    type Check = fn(&Value) -> bool;
    let fields: [(&str, Check); 9] = [
        ("max_iterations", Value::is_integer),
        ("confirmation_timeout_secs", Value::is_integer),
        ("session_id", |v| {
            v.as_bytes().is_some_and(|b| b.len() == 16)
        }),
        ("auto_commit", Value::is_bool),
        ("max_completion_tokens", |v| v.is_null() || v.is_integer()),
        ("subagent_style", Value::is_bool),
        ("max_budget_usd", |v| v.is_null() || v.is_float()),
        ("fallback_model", |v| v.is_null() || v.is_text()),
        ("model_estimates", |v| {
            v.as_array()
                .is_some_and(|rows| rows.iter().all(Value::is_map))
        }),
    ];
    entries.len() == fields.len()
        && entries
            .iter()
            .zip(fields)
            .all(|((key, value), (name, check))| key.as_text() == Some(name) && check(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Manifest, Producer, SessionMetadata};
    use akmon_journal::{AGEF_SPEC_VERSION, Event, HashAlgorithm, digest_bytes};
    use std::collections::{BTreeMap, HashMap};

    fn algo() -> HashAlgorithm {
        HashAlgorithm::Sha256
    }

    fn ts(seconds: i64) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp(seconds).expect("ts")
    }

    /// Builds a minimal two-event bundle whose `SessionStart` config object is `config_bytes`.
    fn bundle_with_config(config_bytes: Vec<u8>) -> BundleContents {
        let cwd_bytes = b"/work".to_vec();
        let cwd_hash = digest_bytes(algo(), &cwd_bytes);
        let config_hash = digest_bytes(algo(), &config_bytes);

        let start = Event {
            parents: vec![],
            kind: EventKind::SessionStart {
                cwd_hash: cwd_hash.clone(),
                config_hash: config_hash.clone(),
            },
            emitted_at: ts(1_700_000_000),
            sequence: 0,
        };
        let start_hash = start.content_hash(algo()).expect("start hash");
        let end = Event {
            parents: vec![start_hash],
            kind: EventKind::SessionEnd { summary_hash: None },
            emitted_at: ts(1_700_000_001),
            sequence: 1,
        };
        let end_hash = end.content_hash(algo()).expect("end hash");

        let objects = HashMap::from([(cwd_hash, cwd_bytes), (config_hash, config_bytes)]);
        let manifest = Manifest {
            agef_version: AGEF_SPEC_VERSION.to_owned(),
            producer: Producer {
                name: "akmon".to_owned(),
                version: "test".to_owned(),
            },
            session: SessionMetadata {
                id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
                head: end_hash.to_hex(),
                created_at: "2026-05-04T14:00:00Z".to_owned(),
                ended_at: "2026-05-04T14:01:00Z".to_owned(),
            },
            hash_algorithm: "sha256".to_owned(),
            object_count: 2,
            event_count: 2,
            signatures: None,
            operator_attestations: None,
            extra: BTreeMap::new(),
        };
        BundleContents {
            unknown_manifest_fields: Default::default(),
            manifest,
            events: vec![start, end],
            objects,
        }
    }

    #[test]
    fn t_otel_config_structural_is_surfaced() {
        let config = serde_json::json!({
            "akmon_otel_config": true,
            "schema": "akmon-otel-config-v1",
            "capture_level": "structural",
            "source_semconv": "1.37.0",
            "provider": "openai",
            "model": "gpt-4o",
            "conversation_id": serde_json::Value::Null,
            "agent": serde_json::Value::Null,
        });
        let contents = bundle_with_config(serde_json::to_vec(&config).expect("config bytes"));
        let info = otel_capture_info(&contents).expect("otel config present");
        assert_eq!(info.capture_level, "structural");
        assert_eq!(info.source_semconv, "1.37.0");
    }

    #[test]
    fn t_otel_config_full_is_surfaced() {
        let config = serde_json::json!({
            "akmon_otel_config": true,
            "capture_level": "full",
            "source_semconv": "1.37.0",
        });
        let contents = bundle_with_config(serde_json::to_vec(&config).expect("config bytes"));
        let info = otel_capture_info(&contents).expect("otel config present");
        assert_eq!(info.capture_level, "full");
    }

    #[test]
    fn t_overlong_strings_do_not_reach_the_report() {
        let config = serde_json::json!({
            "akmon_otel_config": true,
            "capture_level": "A".repeat(100_000),
            "source_semconv": "B".repeat(100_000),
        });
        let contents = bundle_with_config(serde_json::to_vec(&config).expect("config bytes"));
        let info = otel_capture_info(&contents).expect("otel config present");
        assert_eq!(info.capture_level, "unknown");
        assert!(info.source_semconv.len() < 300);
        let report =
            crate::evaluate_bundle("b".to_owned(), &contents, &crate::VerifyPolicy::default());
        assert!(crate::markdown(&report).len() < 20_000);
        assert!(crate::human_lines(&report).concat().len() < 20_000);
    }

    #[test]
    fn t_structural_wording_does_not_blame_the_source() {
        let config = serde_json::json!({"akmon_otel_config": true, "capture_level": "structural"});
        let contents = bundle_with_config(serde_json::to_vec(&config).expect("config bytes"));
        let policy = crate::VerifyPolicy {
            require_capture_full: true,
            ..Default::default()
        };
        let report = crate::evaluate_bundle("b".to_owned(), &contents, &policy);
        let json = serde_json::to_string(&report).expect("json");
        for text in [
            crate::markdown(&report),
            crate::human_lines(&report).join("\n"),
            json,
        ] {
            let text = text.to_lowercase();
            assert!(text.contains("no message content was imported"), "{text}");
            assert!(!text.contains("source telemetry did not"), "{text}");
        }
    }

    #[test]
    fn t_native_config_returns_none() {
        // A native Akmon SessionStart config object has no `akmon_otel_config` marker.
        let config = serde_json::json!({"some_native_config": true, "model": "claude"});
        let contents = bundle_with_config(serde_json::to_vec(&config).expect("config bytes"));
        assert!(otel_capture_info(&contents).is_none());
    }

    #[test]
    fn t_non_json_config_returns_none() {
        // CBOR / arbitrary bytes (native sessions encode config as CBOR) must not panic.
        let contents = bundle_with_config(vec![0xFF, 0x00, 0x42, 0x99]);
        assert!(otel_capture_info(&contents).is_none());
    }

    /// The config map native sessions stored up to v3.0.0 (same field order and types as
    /// `akmon_core::AgentConfig`; `akmon-cli`'s export test checks the real one).
    fn legacy_native_entries() -> Vec<(Value, Value)> {
        let text = |s: &str| Value::Text(s.to_owned());
        vec![
            (text("max_iterations"), Value::from(25)),
            (text("confirmation_timeout_secs"), Value::from(30)),
            (text("session_id"), Value::Bytes(vec![7; 16])),
            (text("auto_commit"), Value::Bool(false)),
            (text("max_completion_tokens"), Value::Null),
            (text("subagent_style"), Value::Bool(false)),
            (text("max_budget_usd"), Value::Float(1.5)),
            (text("fallback_model"), Value::Null),
            (text("model_estimates"), Value::Array(vec![])),
        ]
    }

    fn cbor(entries: Vec<(Value, Value)>) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut out).expect("cbor");
        out
    }

    #[test]
    fn t_native_config_is_recognized_by_legacy_shape_or_marker() {
        let legacy = bundle_with_config(cbor(legacy_native_entries()));
        assert_eq!(capture_origin(&legacy), CaptureOrigin::Native);

        let marked = vec![
            (
                Value::Text(NATIVE_CONFIG_MARKER.to_owned()),
                Value::Bool(true),
            ),
            (Value::Text("future_field".to_owned()), Value::from(1)),
        ];
        assert!(is_native_config(&cbor(marked)));
        let unmarked = vec![(
            Value::Text(NATIVE_CONFIG_MARKER.to_owned()),
            Value::Bool(false),
        )];
        assert!(!is_native_config(&cbor(unmarked)));
    }

    #[test]
    fn t_near_miss_native_configs_are_unknown() {
        let mut missing_field = legacy_native_entries();
        missing_field.pop();
        let mut wrong_type = legacy_native_entries();
        wrong_type[0].1 = Value::Text("25".to_owned());
        let mut trailing = cbor(legacy_native_entries());
        trailing.push(0);
        for bytes in [
            cbor(missing_field),
            cbor(wrong_type),
            trailing,
            b"{\"model\":\"x\"}".to_vec(),
            vec![0x12; 8],
            Vec::new(),
        ] {
            assert_eq!(
                capture_origin(&bundle_with_config(bytes)),
                CaptureOrigin::Unknown(UnknownCapture::Unrecognized)
            );
        }
    }

    #[test]
    fn t_redacted_or_missing_config_is_unknown() {
        let marker = crate::sentinel::sentinel_from_original(
            &digest_bytes(algo(), b"config"),
            6,
            "r",
            ts(1_700_000_000),
        );
        let sentinel = crate::sentinel::sentinel_to_canonical_cbor(&marker).expect("sentinel");
        assert_eq!(
            capture_origin(&bundle_with_config(sentinel)),
            CaptureOrigin::Unknown(UnknownCapture::Redacted)
        );
        let mut missing = bundle_with_config(cbor(legacy_native_entries()));
        missing.objects.clear();
        assert_eq!(
            capture_origin(&missing),
            CaptureOrigin::Unknown(UnknownCapture::Missing)
        );
    }

    #[test]
    fn t_missing_capture_level_defaults_unknown() {
        let config = serde_json::json!({"akmon_otel_config": true});
        let contents = bundle_with_config(serde_json::to_vec(&config).expect("config bytes"));
        let info = otel_capture_info(&contents).expect("otel config present");
        assert_eq!(info.capture_level, "unknown");
        assert_eq!(info.source_semconv, "");
    }
}
