//! Error types for AGEF bundle parsing and validation.

use crate::sanitize::{MAX_SHOWN_CHARS, plain_or_quoted, quote_untrusted};

/// Errors emitted when reading, validating, or writing AGEF bundles.
///
/// Text from the bundle is quoted in the messages. Print them with [`crate::sanitize_line`].
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// Underlying filesystem or stream I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Archive container is malformed or missing required entries.
    #[error("invalid archive: {0}")]
    InvalidArchive(String),

    /// zstd stream cannot be decoded/encoded correctly.
    #[error("invalid compression stream: {0}")]
    InvalidCompression(String),

    /// `manifest.json` is invalid or violates semantic requirements.
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),

    /// Bundle declares unsupported AGEF version.
    #[error("unsupported AGEF version: {}", plain_or_quoted(.0, 80))]
    UnsupportedAgefVersion(String),

    /// Bundle declares unsupported hash algorithm.
    #[error("unsupported hash algorithm: {}", plain_or_quoted(.0, 80))]
    UnsupportedHashAlgorithm(String),

    /// `events.bin` framing is malformed.
    #[error("malformed framing: {0}")]
    MalformedFraming(String),

    /// One event frame exceeds configured safety limit.
    #[error("event frame exceeds max length: {0}")]
    FrameTooLarge(u32),

    /// Event CBOR bytes are valid but not canonical.
    #[error("non-canonical CBOR event frame")]
    NonCanonicalCbor,

    /// Event CBOR payload uses unknown EventKind variant.
    #[error("unknown EventKind: {}", quote_untrusted(.0, MAX_SHOWN_CHARS))]
    UnknownEventKind(String),

    /// Event CBOR payload uses unknown AttemptStatus variant.
    #[error("unknown AttemptStatus: {}", quote_untrusted(.0, MAX_SHOWN_CHARS))]
    UnknownAttemptStatus(String),

    /// Bundle references an object that is not present.
    #[error("missing object: {0}")]
    MissingObject(String),

    /// Object bytes do not hash to expected digest.
    #[error("object hash mismatch: {0}")]
    ObjectHashMismatch(String),

    /// Manifest head does not match computed terminal event hash.
    #[error("head mismatch: expected {expected}, found {found}")]
    HeadMismatch { expected: String, found: String },

    /// Bundle contains unknown non-normative files while strict mode is active.
    #[error("unknown file in bundle: {}", plain_or_quoted(.0, MAX_SHOWN_CHARS))]
    UnknownBundleFile(String),

    /// The bundle's decompressed size exceeded the safety limit before it could be read.
    ///
    /// This guards against decompression bombs: a small `tar.zst` that expands to many
    /// gigabytes and exhausts memory on the machine reading it (for example an auditor
    /// running `agef-verify`). Raise the limit deliberately for legitimately large bundles.
    #[error(
        "bundle decompressed size exceeds the {0}-byte safety limit (possible decompression bomb); for a legitimately large bundle raise it with --max-decoded-bytes"
    )]
    BundleTooLarge(u64),

    /// `events.bin` holds more events than the configured safety limit.
    #[error(
        "bundle holds more than {0} events (safety limit); for a legitimately large bundle raise it with --max-events"
    )]
    TooManyEvents(u64),
}
