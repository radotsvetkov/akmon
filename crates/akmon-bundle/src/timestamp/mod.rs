//! RFC 3161 trusted timestamps over a session head or a head signature (AGEF v0.1.4).
//!
//! A time-stamping authority (TSA) signs a hash together with its own clock reading. A token stored
//! in `manifest.timestamps[]` therefore shows that the stamped statement existed no later than the
//! token's time, to anyone who trusts that TSA's CA. Everything here works offline.
//!
//! What a token does not show is stated wherever a result is printed: certificate revocation is not
//! checked, and a token says nothing about when the recorded events happened. Timestamps never
//! affect the integrity result.

mod certificate;
mod chain;
mod check;
mod der;
mod manifest;
mod request;
mod token;

#[cfg(test)]
mod tests;

use serde::Serialize;
use time::{Duration, OffsetDateTime};

pub use chain::TsaTrust;
pub use manifest::{
    ManifestTimestamp, SCHEME_RFC3161, TIMESTAMP_STATEMENT_VERSION, TIMESTAMPS_FIELD,
    TimestampTarget,
};
pub use request::{TimestampRequest, check_new_token, token_from_response};

use crate::manifest::Manifest;
use crate::report::ReportViolation;
use crate::sanitize::{plain_or_quoted, quote_sanitized, sanitize_bounded};
use crate::signing::SignatureVerificationReport;

/// Largest token accepted, in bytes of DER.
pub const MAX_TOKEN_BYTES: usize = 64 << 10;

/// Most `manifest.timestamps[]` entries checked.
pub const MAX_TIMESTAMPS: usize = 16;

/// Category of the violation for a token from a trusted TSA that fails a check.
pub const TIMESTAMP_INVALID_CATEGORY: &str = "timestamp_invalid";

/// Category of the violation emitted when `--require-timestamp` is not satisfied.
pub const TIMESTAMP_REQUIREMENT_CATEGORY: &str = "timestamp_requirement_unmet";

/// Warning category: an accepted timestamp is earlier than the last event.
pub const TIMESTAMP_BEFORE_LAST_EVENT_CATEGORY: &str = "timestamp_before_last_event";

/// Warning category: an accepted timestamp is later than this machine's clock.
pub const TIMESTAMP_IN_FUTURE_CATEGORY: &str = "timestamp_in_future";

/// How far ahead of the local clock a timestamp may be before it is reported.
const CLOCK_TOLERANCE: Duration = Duration::minutes(1);

/// Why a token could not be accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Not a well-formed RFC 3161 token in DER.
    #[error("not a well-formed timestamp token: {0}")]
    Malformed(String),
    /// Uses an algorithm or feature this build cannot check.
    #[error("unsupported timestamp token: {0}")]
    Unsupported(String),
    /// Readable, but does not prove what it should.
    #[error("invalid timestamp token: {0}")]
    Invalid(String),
}

/// The result of checking one `manifest.timestamps[]` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampOutcome {
    /// Signed by a TSA under a trusted CA, over exactly the bytes the entry names.
    Verified,
    /// Comes from a TSA under a trusted CA but fails a check.
    Invalid,
    /// No trusted CA vouches for the signer, so its time establishes nothing.
    UntrustedNoAnchor,
    /// Uses an algorithm or feature this build cannot check.
    Unsupported,
    /// The entry or its token is not well formed.
    Malformed,
}

impl TimestampOutcome {
    /// Stable lowercase string for reports.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Invalid => "invalid",
            Self::UntrustedNoAnchor => "untrusted_no_anchor",
            Self::Unsupported => "unsupported",
            Self::Malformed => "malformed",
        }
    }
}

/// One timestamp-verification result for JSON output.
#[derive(Debug, Clone, Serialize)]
pub struct TimestampReport {
    /// Timestamp scheme (`rfc3161`).
    pub scheme: String,
    /// What the entry says was stamped: `head-statement` or `signature`.
    pub target: String,
    /// For target `signature`: the `key_id` of the stamped signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// `verified`, `invalid`, `untrusted_no_anchor`, `unsupported`, or `malformed`.
    pub outcome: String,
    /// `true` only when the outcome is `verified`, integrity is OK, and, for target `signature`, that
    /// signature was itself verified against a trusted key. Only then does the time mean anything.
    pub accepted: bool,
    /// Why the timestamp was not accepted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The stamped bytes existed no later than this time, according to the TSA. Present only when
    /// [`Self::accepted`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gen_time: Option<String>,
    /// The time an entry that was NOT accepted claims. It establishes nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_gen_time: Option<String>,
    /// The accuracy the TSA states, in seconds either way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accuracy_seconds: Option<f64>,
    /// The token's serial number in hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    /// SHA-256 of the certificate that the token names as its signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsa_certificate_sha256: Option<String>,
    /// Always `not_checked`: whether the TSA certificate was revoked is not looked up.
    pub revocation: String,
}

impl TimestampReport {
    /// Whether the token itself is good: signed by a TSA under a trusted CA over the named bytes.
    /// [`Self::accepted`] asks for more.
    #[must_use]
    pub fn token_verified(&self) -> bool {
        self.outcome == TimestampOutcome::Verified.as_str()
    }

    fn new(scheme: &str, target: &str, outcome: TimestampOutcome, detail: Option<String>) -> Self {
        Self {
            scheme: sanitize_bounded(scheme, 80),
            target: sanitize_bounded(target, 80),
            key_id: None,
            outcome: outcome.as_str().to_owned(),
            accepted: false,
            detail,
            gen_time: None,
            claimed_gen_time: None,
            accuracy_seconds: None,
            serial_number: None,
            tsa_certificate_sha256: None,
            revocation: "not_checked".to_owned(),
        }
    }

    /// What was stamped, in words. Before the entry is accepted, this is only its own claim.
    fn subject(&self) -> String {
        match &self.key_id {
            Some(kid) if self.accepted => {
                format!("signature by key_id={}", plain_or_quoted(kid, 80))
            }
            Some(kid) => {
                let kid = if manifest::is_lower_hex(kid, 64) {
                    kid.clone()
                } else {
                    quote_sanitized(kid, 80)
                };
                format!("signature by claimed key_id={kid}")
            }
            None if self.target == TimestampTarget::HEAD_STATEMENT => "session head".to_owned(),
            None => format!("target {}", quote_sanitized(&self.target, 80)),
        }
    }

    /// One line of plain text saying what this entry establishes, the result first. Text from the
    /// bundle is quoted in it.
    #[must_use]
    pub fn line(&self) -> String {
        let accuracy = self
            .accuracy_seconds
            .map_or_else(String::new, |s| format!(" (+/- {s} s)"));
        match (&self.gen_time, &self.claimed_gen_time) {
            (Some(time), _) => format!(
                "{}: existed no later than {time}{accuracy}, according to the TSA at the supplied CA; revocation not checked",
                self.subject()
            ),
            (None, claimed) => format!(
                "{}, establishes no time: {} ({}{}); revocation not checked",
                self.outcome.to_uppercase(),
                self.subject(),
                self.detail.as_deref().unwrap_or("no reason recorded"),
                claimed.as_ref().map_or_else(String::new, |time| format!(
                    "; the token claims {time}, unconfirmed"
                ))
            ),
        }
    }
}

/// Everything found out about `manifest.timestamps[]`.
#[derive(Debug, Default)]
pub struct TimestampVerification {
    /// One result per entry, in manifest order.
    pub reports: Vec<TimestampReport>,
    /// Non-fatal findings about accepted timestamps.
    pub warnings: Vec<ReportViolation>,
}

/// The time a DER token claims. Reading it establishes nothing.
///
/// # Errors
///
/// Fails when the token cannot be read.
pub fn token_gen_time(token: &[u8]) -> Result<OffsetDateTime, TokenError> {
    token::parse(token).map(|t| t.info.gen_time)
}

/// Whether a DER token carries the certificate that it names as its signer. If not, a verifier has to
/// get that certificate from the TSA.
///
/// # Errors
///
/// Fails when the token cannot be read.
pub fn token_carries_signer(token: &[u8]) -> Result<bool, TokenError> {
    token::parse(token).map(|t| check::carries_signer(&t))
}

fn rfc3339(time: OffsetDateTime) -> String {
    time.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| time.unix_timestamp().to_string())
}

/// What the rest of the verification run established, which decides whether a verified token counts.
#[derive(Debug, Clone, Copy)]
pub struct TimestampContext<'a> {
    /// The head-signature results for the same manifest.
    pub signatures: &'a SignatureVerificationReport,
    /// Whether the integrity checks passed.
    pub integrity_ok: bool,
    /// Time of the last recorded event.
    pub last_event: Option<OffsetDateTime>,
    /// The current time.
    pub now: OffsetDateTime,
}

/// Checks every `manifest.timestamps[]` entry against the supplied trust.
#[must_use]
pub fn verify_timestamps(
    manifest: &Manifest,
    trust: &TsaTrust,
    context: &TimestampContext<'_>,
) -> TimestampVerification {
    let mut out = TimestampVerification::default();
    let entries = match manifest.timestamp_entries() {
        Ok(entries) => entries,
        Err(why) => {
            out.reports.push(TimestampReport::new(
                "",
                "",
                TimestampOutcome::Malformed,
                Some(why),
            ));
            return out;
        }
    };
    for entry in entries.iter().take(MAX_TIMESTAMPS) {
        let report = match ManifestTimestamp::from_value(entry) {
            Ok(entry) => verify_entry(manifest, &entry, trust, context, &mut out.warnings),
            Err(why) => TimestampReport::new("", "", TimestampOutcome::Malformed, Some(why)),
        };
        out.reports.push(report);
    }
    if entries.len() > MAX_TIMESTAMPS {
        out.reports.push(TimestampReport::new(
            "",
            "",
            TimestampOutcome::Malformed,
            Some(format!(
                "the manifest holds {} timestamps; those after the first {MAX_TIMESTAMPS} were not checked",
                entries.len()
            )),
        ));
    }
    out
}

fn verify_entry(
    manifest: &Manifest,
    entry: &ManifestTimestamp,
    trust: &TsaTrust,
    context: &TimestampContext<'_>,
    warnings: &mut Vec<ReportViolation>,
) -> TimestampReport {
    let with = |outcome, detail| {
        let mut report = TimestampReport::new(&entry.scheme, &entry.target, outcome, detail);
        report.key_id = entry.key_id.as_deref().map(|k| sanitize_bounded(k, 80));
        report
    };
    let failed = |err| match err {
        TokenError::Malformed(why) => with(TimestampOutcome::Malformed, Some(why)),
        TokenError::Unsupported(why) => with(TimestampOutcome::Unsupported, Some(why)),
        TokenError::Invalid(why) => with(TimestampOutcome::Invalid, Some(why)),
    };
    let (target, bytes) = match entry.decode() {
        Ok(decoded) => decoded,
        Err(err) => return failed(err),
    };
    let token = match token::parse(&bytes) {
        Ok(token) => token,
        Err(err) => return failed(err),
    };
    let stamped = manifest.stamped_statement(&target);
    let checked = check::check(&token, stamped.as_deref().map(str::as_bytes), trust);

    let mut report = with(checked.outcome, checked.detail);
    let gen_time = token.info.gen_time;
    report.serial_number = Some(hex::encode(token.info.serial));
    report.tsa_certificate_sha256 = checked.signer_sha256;
    report.accuracy_seconds = token.info.accuracy.map(Duration::as_seconds_f64);
    if checked.outcome == TimestampOutcome::Verified {
        let signature_ok = match &target {
            TimestampTarget::HeadStatement => true,
            // Both ids must match: an entry relabelled with another key's id does not count.
            TimestampTarget::Signature { key_id } => context.signatures.checks.iter().any(|c| {
                c.verified_key_id.as_deref() == Some(key_id) && c.claimed_key_id == *key_id
            }),
        };
        if !context.integrity_ok {
            report.detail = Some(
                "the token is valid, but the bundle's contents do not match the stamped head"
                    .to_owned(),
            );
        } else if !signature_ok {
            report.detail = Some(
                "the token is valid, but the signature it covers was not verified against a trusted --verify-key"
                    .to_owned(),
            );
        } else {
            report.accepted = true;
        }
    }
    if !report.accepted {
        report.claimed_gen_time = Some(rfc3339(gen_time));
        return report;
    }
    report.gen_time = Some(rfc3339(gen_time));
    let accuracy = token.info.accuracy.unwrap_or_default();
    if let Some(last) = context.last_event
        && gen_time.saturating_add(accuracy) < last
    {
        warnings.push(ReportViolation::general(
            TIMESTAMP_BEFORE_LAST_EVENT_CATEGORY,
            format!(
                "a trusted timestamp ({}) is earlier than the last event ({}), which it covers; the producer's clock was wrong or the event times were made up",
                rfc3339(gen_time),
                rfc3339(last)
            ),
        ));
    }
    if gen_time.saturating_sub(accuracy) > context.now.saturating_add(CLOCK_TOLERANCE) {
        warnings.push(ReportViolation::general(
            TIMESTAMP_IN_FUTURE_CATEGORY,
            format!(
                "a trusted timestamp ({}) is later than this machine's clock ({})",
                rfc3339(gen_time),
                rfc3339(context.now)
            ),
        ));
    }
    report
}

/// The requirements that timestamps add to the verdict: a token from a trusted TSA that fails a
/// check always fails the run, and `require` (`--require-timestamp`) demands an accepted one.
pub(crate) fn timestamp_violations(
    reports: &[TimestampReport],
    trust: &TsaTrust,
    require: bool,
) -> Vec<ReportViolation> {
    let mut out: Vec<_> = reports
        .iter()
        .filter(|r| r.outcome == TimestampOutcome::Invalid.as_str())
        .map(|r| {
            ReportViolation::general(
                TIMESTAMP_INVALID_CATEGORY,
                format!(
                    "a timestamp from a TSA at the supplied CA is not valid for this bundle ({})",
                    r.detail.as_deref().unwrap_or_default()
                ),
            )
        })
        .collect();
    if require && !reports.iter().any(|r| r.accepted) {
        let reason = match reports.first() {
            None => "the bundle carries no timestamp".to_owned(),
            Some(_) if !trust.has_anchor() => format!(
                "the bundle carries {} timestamp(s), but no --tsa-ca was given, so none could be trusted",
                reports.len()
            ),
            Some(first) => format!(
                "none of the {} timestamp(s) was accepted; the first is {} ({})",
                reports.len(),
                first.outcome,
                first.detail.as_deref().unwrap_or_default()
            ),
        };
        out.push(ReportViolation::general(
            TIMESTAMP_REQUIREMENT_CATEGORY,
            format!("--require-timestamp: {reason}"),
        ));
    }
    out
}
