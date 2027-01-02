//! Finding redaction sentinels in a parsed bundle.
//!
//! `akmon redact` replaces an object with a small sentinel and recomputes the session head, so the
//! derivative verifies like any other bundle. A report that did not mention the sentinels would let
//! a reader believe the original content is present. [`scan_redactions`] finds them.

use std::collections::HashMap;

use akmon_journal::{EventKind, Hash, referenced_object_hashes_for_kind};
use serde::Serialize;

use crate::archive::BundleContents;
use crate::sanitize::sanitize_bounded;
use crate::sentinel::{SentinelMarker, try_parse_sentinel};

/// Most redacted objects described individually in a report; the counts always cover all of them.
pub const MAX_LISTED_REDACTIONS: usize = 1000;

/// Longest redaction reason shown (in characters, before escaping).
const MAX_REASON_CHARS: usize = 500;

/// Objects larger than this are not decoded as CBOR when looking for sentinels: decoding expands a
/// crafted object many times over, and a real sentinel is a few hundred bytes plus its reason.
const MAX_SENTINEL_BYTES: usize = 64 << 10;

/// The key that makes a CBOR map a sentinel candidate.
const MARKER_KEY: &[u8] = b"akmon_redacted";

/// What an object's bytes say about redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentinelStatus {
    /// Ordinary content.
    NotSentinel,
    /// A well-formed redaction sentinel.
    Redacted(SentinelMarker),
    /// Shaped like a sentinel but malformed: neither content nor a trustworthy redaction record.
    Malformed(String),
}

/// Classifies one object's bytes.
#[must_use]
pub fn sentinel_status(bytes: &[u8]) -> SentinelStatus {
    // A sentinel is a CBOR map (major type 5); almost every other object is rejected right here.
    if bytes.first().is_none_or(|b| b >> 5 != 5) {
        return SentinelStatus::NotSentinel;
    }
    if bytes.len() > MAX_SENTINEL_BYTES {
        // Akmon writes the marker as the first key, right after the one-byte map header and the
        // one-byte text header. Anything else this large is content that may mention the marker.
        return if bytes
            .get(2..)
            .is_some_and(|rest| rest.starts_with(MARKER_KEY))
        {
            SentinelStatus::Malformed("sentinel is implausibly large".to_owned())
        } else {
            SentinelStatus::NotSentinel
        };
    }
    if !bytes.windows(MARKER_KEY.len()).any(|w| w == MARKER_KEY) {
        return SentinelStatus::NotSentinel;
    }
    match try_parse_sentinel(bytes) {
        Ok(None) => SentinelStatus::NotSentinel,
        Ok(Some(marker)) => SentinelStatus::Redacted(marker),
        Err(err) => SentinelStatus::Malformed(err.to_string()),
    }
}

/// What a redacted object stood for in the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactedRole {
    /// Prompt, provider request/response/stream, tool input/output, or other session content.
    Content,
    /// The `SessionStart` config object, which records how the session was captured.
    Config,
    /// The `SessionStart` working-directory object.
    WorkingDirectory,
    /// Not referenced by any event (an integrity violation in itself).
    Unreferenced,
}

/// One redacted object as shown in reports. Strings come from the bundle and are already escaped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedObject {
    /// Hash of the sentinel, i.e. the object name in this bundle.
    pub object_hash: String,
    /// What the object stood for.
    pub role: RedactedRole,
    /// `false` when the object only looks like a sentinel; the fields below are then absent.
    pub well_formed: bool,
    /// Hash of the original object, as recorded by whoever redacted it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_hash: Option<String>,
    /// Size of the original object in bytes, as recorded by whoever redacted it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_size: Option<u64>,
    /// Recorded reason (bounded and escaped).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Recorded redaction time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_at: Option<String>,
}

/// All redaction sentinels found in a bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RedactionSummary {
    /// Objects that are (or look like) redaction sentinels.
    pub count: u64,
    /// How many of them stand in for session content.
    pub content_count: u64,
    /// How many of them are malformed.
    pub malformed_count: u64,
    /// Details, ordered by object hash (at most [`MAX_LISTED_REDACTIONS`]).
    pub objects: Vec<RedactedObject>,
}

/// Scans every object of a bundle for redaction sentinels.
#[must_use]
pub fn scan_redactions(contents: &BundleContents) -> RedactionSummary {
    // Only the verdict is kept: a hostile bundle can hold many sentinels with a huge reason.
    let mut found: Vec<(&Hash, bool)> = contents
        .objects
        .iter()
        .filter_map(|(hash, bytes)| match sentinel_status(bytes) {
            SentinelStatus::NotSentinel => None,
            SentinelStatus::Redacted(_) => Some((hash, true)),
            SentinelStatus::Malformed(_) => Some((hash, false)),
        })
        .collect();
    if found.is_empty() {
        return RedactionSummary::default();
    }
    found.sort_by(|a, b| a.0.bytes.cmp(&b.0.bytes));

    let mut roles: HashMap<&Hash, RedactedRole> = found
        .iter()
        .map(|(hash, _)| (*hash, RedactedRole::Unreferenced))
        .collect();
    for event in &contents.events {
        if let EventKind::SessionStart {
            cwd_hash,
            config_hash,
        } = &event.kind
        {
            for (hash, role) in [
                (cwd_hash, RedactedRole::WorkingDirectory),
                (config_hash, RedactedRole::Config),
            ] {
                if let Some(slot) = roles.get_mut(hash)
                    && *slot != RedactedRole::Content
                {
                    *slot = role;
                }
            }
            continue;
        }
        for hash in referenced_object_hashes_for_kind(&event.kind) {
            if let Some(slot) = roles.get_mut(&hash) {
                *slot = RedactedRole::Content;
            }
        }
    }

    let mut summary = RedactionSummary::default();
    for (hash, well_formed) in found {
        let role = roles
            .get(hash)
            .copied()
            .unwrap_or(RedactedRole::Unreferenced);
        summary.count += 1;
        summary.content_count += u64::from(role == RedactedRole::Content);
        summary.malformed_count += u64::from(!well_formed);
        if summary.objects.len() < MAX_LISTED_REDACTIONS {
            let marker = match contents.objects.get(hash).map(|b| sentinel_status(b)) {
                Some(SentinelStatus::Redacted(marker)) => Some(marker),
                _ => None,
            };
            summary.objects.push(RedactedObject {
                object_hash: hash.to_hex(),
                role,
                well_formed,
                original_hash: marker
                    .as_ref()
                    .map(|m| sanitize_bounded(&m.original_hash, 64)),
                original_size: marker.as_ref().map(|m| m.original_size),
                reason: marker
                    .as_ref()
                    .map(|m| sanitize_bounded(&m.reason, MAX_REASON_CHARS)),
                redacted_at: marker
                    .as_ref()
                    .map(|m| sanitize_bounded(&m.redacted_at, 64)),
            });
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sentinel::{sentinel_from_original, sentinel_to_canonical_cbor};
    use akmon_journal::{HashAlgorithm, digest_bytes};
    use ciborium::Value;

    fn sentinel(reason: &str) -> Vec<u8> {
        let marker = sentinel_from_original(
            &digest_bytes(HashAlgorithm::Sha256, b"secret"),
            6,
            reason,
            time::OffsetDateTime::UNIX_EPOCH,
        );
        sentinel_to_canonical_cbor(&marker).expect("sentinel")
    }

    #[test]
    fn t_status_distinguishes_content_sentinel_and_malformed() {
        assert_eq!(
            sentinel_status(b"akmon_redacted"),
            SentinelStatus::NotSentinel
        );
        assert_eq!(sentinel_status(b""), SentinelStatus::NotSentinel);
        assert!(matches!(
            sentinel_status(&sentinel("r")),
            SentinelStatus::Redacted(_)
        ));
        let mut partial = Vec::new();
        ciborium::ser::into_writer(
            &Value::Map(vec![(
                Value::Text("akmon_redacted".to_owned()),
                Value::Bool(true),
            )]),
            &mut partial,
        )
        .expect("cbor");
        assert!(matches!(
            sentinel_status(&partial),
            SentinelStatus::Malformed(_)
        ));
        assert!(matches!(
            sentinel_status(&sentinel(&"x".repeat(MAX_SENTINEL_BYTES))),
            SentinelStatus::Malformed(_)
        ));
    }

    #[test]
    fn t_content_that_mentions_the_marker_is_not_a_sentinel() {
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(
            &Value::Map(vec![(
                Value::Text("text".to_owned()),
                Value::Text("grep akmon_redacted".to_owned()),
            )]),
            &mut bytes,
        )
        .expect("cbor");
        assert_eq!(sentinel_status(&bytes), SentinelStatus::NotSentinel);
    }
}
