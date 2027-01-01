//! The `manifest.timestamps[]` field and the statements its tokens cover.
//!
//! The field is kept as raw JSON (in [`Manifest::extra`], like any field a reader does not know) and
//! each entry is read on its own, so a damaged entry never makes a bundle unreadable.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{MAX_TIMESTAMPS, MAX_TOKEN_BYTES, TokenError};
use crate::manifest::Manifest;
use crate::signing::signing_statement;

/// Name of the manifest field.
pub const TIMESTAMPS_FIELD: &str = "timestamps";

/// The only timestamp scheme defined so far.
pub const SCHEME_RFC3161: &str = "rfc3161";

/// First line of the statement that a timestamp over a head signature covers.
pub const TIMESTAMP_STATEMENT_VERSION: &str = "AGEF-TIMESTAMP-v1";

/// One `manifest.timestamps[]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestTimestamp {
    /// Timestamp scheme: [`SCHEME_RFC3161`].
    pub scheme: String,
    /// What was stamped: `head-statement` or `signature`.
    pub target: String,
    /// The `key_id` of the stamped signature. Present exactly when `target` is `signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// The DER `TimeStampToken` in standard base64.
    pub token: String,
}

/// What a timestamp covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimestampTarget {
    /// The `AGEF-SIG-v1` statement: the session head, whoever signed it.
    HeadStatement,
    /// One head signature, through an `AGEF-TIMESTAMP-v1` statement.
    Signature {
        /// The `key_id` of the signature entry.
        key_id: String,
    },
}

impl TimestampTarget {
    pub(super) const HEAD_STATEMENT: &'static str = "head-statement";
    const SIGNATURE: &'static str = "signature";
}

impl ManifestTimestamp {
    /// Builds the entry for `token` (DER) over `target`.
    #[must_use]
    pub fn new(target: &TimestampTarget, token: &[u8]) -> Self {
        let (target, key_id) = match target {
            TimestampTarget::HeadStatement => (TimestampTarget::HEAD_STATEMENT, None),
            TimestampTarget::Signature { key_id } => {
                (TimestampTarget::SIGNATURE, Some(key_id.clone()))
            }
        };
        Self {
            scheme: SCHEME_RFC3161.to_owned(),
            target: target.to_owned(),
            key_id,
            token: crate::base64::encode(token),
        }
    }

    /// Reads one raw entry of the field.
    ///
    /// # Errors
    ///
    /// Fails when the entry is not an object with the expected string fields.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        // serde would also fill the struct from an array.
        if !value.is_object() {
            return Err("the entry is not a JSON object".to_owned());
        }
        Self::deserialize(value).map_err(|_| {
            "the entry lacks a scheme, target, or token, or one is mistyped".to_owned()
        })
    }

    /// Reads the target and the DER token.
    ///
    /// # Errors
    ///
    /// Fails on an unknown scheme or target, a `key_id` that does not fit the target, and a token
    /// that is too large or not canonical base64.
    pub fn decode(&self) -> Result<(TimestampTarget, Vec<u8>), TokenError> {
        let malformed = |why: String| Err(TokenError::Malformed(why));
        if self.scheme != SCHEME_RFC3161 {
            return Err(TokenError::Unsupported(
                "the timestamp scheme is not rfc3161".to_owned(),
            ));
        }
        let target = match (self.target.as_str(), &self.key_id) {
            (TimestampTarget::HEAD_STATEMENT, None) => TimestampTarget::HeadStatement,
            (TimestampTarget::SIGNATURE, Some(key_id)) => TimestampTarget::Signature {
                key_id: key_id.clone(),
            },
            (TimestampTarget::HEAD_STATEMENT | TimestampTarget::SIGNATURE, _) => {
                return malformed(
                    "key_id must be present exactly when the target is a signature".to_owned(),
                );
            }
            _ => {
                return Err(TokenError::Unsupported(
                    "the timestamp target is neither head-statement nor signature".to_owned(),
                ));
            }
        };
        if self.token.len() > MAX_TOKEN_BYTES.div_ceil(3) * 4 {
            return malformed(format!("the token exceeds {MAX_TOKEN_BYTES} bytes"));
        }
        match crate::base64::decode(&self.token) {
            Some(token) if token.len() <= MAX_TOKEN_BYTES => Ok((target, token)),
            Some(_) => malformed(format!("the token exceeds {MAX_TOKEN_BYTES} bytes")),
            None => malformed("the token is not standard base64".to_owned()),
        }
    }
}

/// Whether `value` is `length` lowercase hex characters.
pub(super) fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Manifest {
    /// The raw `timestamps` entries; empty when the field is absent.
    ///
    /// # Errors
    ///
    /// Fails when the field is not an array.
    pub fn timestamp_entries(&self) -> Result<&[Value], String> {
        match self.extra.get(TIMESTAMPS_FIELD) {
            None => Ok(&[]),
            Some(Value::Array(entries)) => Ok(entries),
            Some(_) => Err("manifest.timestamps is not an array".to_owned()),
        }
    }

    /// Whether the manifest holds anything in its `timestamps` field.
    #[must_use]
    pub fn has_timestamps(&self) -> bool {
        self.timestamp_entries().map_or(true, |e| !e.is_empty())
    }

    /// Appends a timestamp. Nothing else changes, so every signature stays valid.
    ///
    /// # Errors
    ///
    /// Fails when the field is not an array or already holds [`MAX_TIMESTAMPS`] entries.
    pub fn push_timestamp(&mut self, entry: &ManifestTimestamp) -> Result<(), String> {
        if self.timestamp_entries()?.len() >= MAX_TIMESTAMPS {
            return Err(format!(
                "the bundle already holds {MAX_TIMESTAMPS} timestamps"
            ));
        }
        let value = serde_json::to_value(entry).map_err(|err| err.to_string())?;
        let field = self
            .extra
            .entry(TIMESTAMPS_FIELD.to_owned())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(entries) = field {
            entries.push(value);
        }
        Ok(())
    }

    /// The exact text a timestamp over `target` covers.
    ///
    /// `None` when the target is a signature and the manifest does not hold exactly one signature
    /// value under that `key_id`, or when the id or the signature is not lowercase hex (either could
    /// otherwise add lines to the statement).
    #[must_use]
    pub fn stamped_statement(&self, target: &TimestampTarget) -> Option<String> {
        let (version, hash, session) = (&self.agef_version, &self.hash_algorithm, &self.session);
        let TimestampTarget::Signature { key_id } = target else {
            return Some(signing_statement(version, hash, &session.id, &session.head));
        };
        let mut values = self
            .signatures
            .iter()
            .flatten()
            .filter(|s| s.key_id == *key_id)
            .map(|s| s.signature.as_str());
        let signature = values.next()?;
        if values.any(|other| other != signature)
            || !is_lower_hex(key_id, 64)
            || !is_lower_hex(signature, 128)
        {
            return None;
        }
        Some(format!(
            "{TIMESTAMP_STATEMENT_VERSION}\n\
             agef_version:{version}\n\
             hash_algorithm:{hash}\n\
             session_id:{}\n\
             head:{}\n\
             key_id:{key_id}\n\
             signature:{signature}\n",
            session.id, session.head
        ))
    }
}
