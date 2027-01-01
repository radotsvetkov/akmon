//! Human-readable rendering of a [`BundleVerifyReportV1`] (see [`mod@crate::markdown`] for Markdown).
//!
//! Rendered ONCE here so `akmon bundle verify` and `agef-verify` print identical wording. Every
//! manifest-sourced string (signature `scheme`/`key_id`, operator identity, `created_at`, producer)
//! is attacker-controlled and is shown through [`quote_untrusted`] or [`plain_or_quoted`] (plus
//! Markdown escaping for the Markdown report), so that it cannot pass for the report's own words. In
//! every line, the result comes before the text that someone merely claims.
//!
//! The headline states only what was actually established: integrity alone, a signature verified
//! by a named trusted key, a signature present but not checked, or no signature at all.

use crate::policy::{OPERATOR_KEY_UNMATCHED_CATEGORY, VERIFY_KEY_UNMATCHED_CATEGORY};
use crate::redaction::{RedactedObject, RedactedRole};
use crate::report::{BundleVerifyReportV1, CaptureField, OperatorReport};
use crate::sanitize::{
    MAX_SHOWN_CHARS, plain_or_quoted, quote_sanitized, quote_untrusted, sanitize_line,
};

/// Most entries of one kind (skipped operations, redacted objects) spelled out in the human and
/// Markdown reports; the JSON report lists more.
pub(crate) const MAX_RENDERED_ITEMS: usize = 20;

/// Longest key id, scheme, version, or time shown (in characters).
const MAX_TOKEN_CHARS: usize = 80;

/// Longest identity text shown when no trusted key signed it: shorter than [`MAX_SHOWN_CHARS`], so
/// that it cannot fill terminal lines of its own.
const MAX_UNVERIFIED_CHARS: usize = 80;

/// Longest bundle path shown. A file name is whatever the sender chose.
const MAX_PATH_CHARS: usize = 1024;

/// Longest violation message repeated in the headline.
const MAX_HEADLINE_REASON_CHARS: usize = 400;

/// A key id, scheme, version, hash, or time from the bundle.
pub(crate) fn token(value: &str) -> String {
    plain_or_quoted(value, MAX_TOKEN_CHARS)
}

/// A self-asserted identity field of an operator attestation.
pub(crate) fn identity(value: &str, verified: bool) -> String {
    let limit = if verified {
        MAX_SHOWN_CHARS
    } else {
        MAX_UNVERIFIED_CHARS
    };
    quote_untrusted(value, limit)
}

/// Key ids of the trusted keys that verified a head signature (computed from the keys themselves,
/// never copied from the manifest).
fn verified_signer_key_ids(report: &BundleVerifyReportV1) -> Vec<String> {
    report
        .signatures
        .iter()
        .filter(|s| s.outcome == "verified")
        .map(|s| token(&s.key_id))
        .collect()
}

/// States for which supplied key flags no signature was found, for example "the supplied
/// --verify-key did NOT sign this bundle"; `None` when every supplied kind of key matched.
pub(crate) fn key_mismatch(report: &BundleVerifyReportV1) -> Option<String> {
    let flags: Vec<&str> = [
        (VERIFY_KEY_UNMATCHED_CATEGORY, "--verify-key"),
        (OPERATOR_KEY_UNMATCHED_CATEGORY, "--operator-key"),
    ]
    .into_iter()
    .filter(|(category, _)| report.warnings.iter().any(|w| w.category == *category))
    .map(|(_, flag)| flag)
    .collect();
    (!flags.is_empty()).then(|| {
        format!(
            "the supplied {} did NOT sign this bundle",
            flags.join(" and the supplied ")
        )
    })
}

/// One-line verdict built from what was actually established (TC-03).
#[must_use]
pub fn headline(report: &BundleVerifyReportV1) -> String {
    let suffix = format!(
        "{}{}",
        redaction_suffix(report),
        capture_human_suffix(report.capture.as_ref())
    );
    let mismatch = key_mismatch(report);
    if !report.passed {
        let reason = report.violations.first().map_or_else(String::new, |v| {
            format!(" ({})", headline_reason(&v.message))
        });
        let mismatch = mismatch.map_or_else(String::new, |m| format!("; {m}"));
        return format!("bundle verification FAILED{reason}{mismatch}{suffix}");
    }
    let signature_part = if report.signature_verified {
        format!(
            "signature verified by key_id={}",
            verified_signer_key_ids(report).join(", key_id=")
        )
    } else if report.signatures.is_empty() {
        "UNSIGNED (integrity only)".to_owned()
    } else {
        "signature present but NOT verified (no trusted --verify-key matched; integrity only)"
            .to_owned()
    };
    match mismatch {
        Some(mismatch) => {
            format!("KEY MISMATCH: {mismatch}; integrity OK; {signature_part}{suffix}")
        }
        None => format!("verified bundle: integrity OK; {signature_part}{suffix}"),
    }
}

/// A violation message, cut if it is long. The cut never leaves a quotation open.
fn headline_reason(message: &str) -> String {
    let message = sanitize_line(message);
    let Some((cut, _)) = message.char_indices().nth(MAX_HEADLINE_REASON_CHARS) else {
        return message;
    };
    let (mut end, mut quoted, mut escaped) = (cut, false, false);
    for (at, ch) in message[..cut].char_indices() {
        match ch {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => {
                quoted = !quoted;
                end = if quoted { at } else { cut };
            }
            _ => {}
        }
    }
    format!("{}...", message[..end].trim_end())
}

/// Headline suffix saying that the bundle holds redaction sentinels instead of some content.
fn redaction_suffix(report: &BundleVerifyReportV1) -> String {
    match report.redacted_objects.count {
        0 => String::new(),
        n => format!(" — {n} object(s) REDACTED"),
    }
}

/// Short suffix appended to the headline so a structural or partial import never reads as a bare
/// "verified bundle". Native bundles (`None`) add nothing, and neither do full OTEL imports without
/// reported omissions; any other (unrecognized) level is flagged too.
#[must_use]
pub fn capture_human_suffix(capture: Option<&CaptureField>) -> String {
    match capture {
        None => String::new(),
        Some(c) if c.level == "full" && c.facts.has_omissions() => {
            " — known omissions reported by the source or importer".to_owned()
        }
        Some(c) if c.level == "full" => String::new(),
        Some(c) if c.config_redacted => {
            " — capture: UNKNOWN (redacted: the record of how the session was captured was removed)"
                .to_owned()
        }
        Some(c) if c.level == "unknown" => " — capture: UNKNOWN (not established)".to_owned(),
        Some(c) if c.level == "structural" => " — capture: STRUCTURAL (metadata only)".to_owned(),
        Some(c) if c.level == "partial" => {
            " — capture: PARTIAL (message content for some provider calls only)".to_owned()
        }
        Some(c) => format!(
            " — capture: NOT RECOGNIZED (the importer recorded {})",
            quote_untrusted(&c.level, MAX_TOKEN_CHARS)
        ),
    }
}

/// Prominent capture line for the human report body of a bundle that has a capture record, or `None`
/// for native bundles; [`human_lines`] says for those that they are native recordings.
#[must_use]
pub fn capture_human_line(capture: Option<&CaptureField>) -> Option<String> {
    let c = capture?;
    let semconv = token(&c.source_semconv);
    match c.level.as_str() {
        "structural" => Some(format!(
            "capture: STRUCTURAL (metadata only — no message content was imported; source semconv {semconv})"
        )),
        "partial" => Some(format!(
            "capture: PARTIAL (OTEL import; message content was captured for only some provider calls — this is NOT full capture and not a full replay; source semconv {semconv})"
        )),
        "full" => Some("capture: FULL (OTEL import; message content captured)".to_owned()),
        "unknown" if c.config_redacted => Some(
            "capture: UNKNOWN (redacted — the object recording how the session was captured was replaced by a redaction sentinel)".to_owned(),
        ),
        "unknown" => Some(
            "capture: UNKNOWN (not established — the session config object records no recognized capture level)".to_owned(),
        ),
        other => Some(format!(
            "capture: NOT RECOGNIZED (OTEL import; the importer recorded {}; source semconv {semconv})",
            quote_untrusted(other, MAX_TOKEN_CHARS)
        )),
    }
}

/// Emits the human-readable operator-attestation block (decision D-20, honesty contract O8).
///
/// "verified" attaches to the KEY, never the self-asserted identity string. Every manifest-sourced
/// field is quoted so it cannot spoof the surrounding report, and the result comes first. Each line
/// is written via `emit` so both binaries share the same wording and route it to their own output
/// stream.
pub fn print_operator_human_block(operators: &[OperatorReport], mut emit: impl FnMut(String)) {
    if operators.is_empty() {
        emit("operator: none (unattributed)".to_owned());
        return;
    }
    emit("operators:".to_owned());
    for op in operators {
        let verified = op.outcome == "verified";
        let oid = identity(&op.operator_id, verified);
        let role = identity(&op.role, verified);
        let org = identity(&op.org, verified);
        let key_id = token(&op.key_id);
        let scheme = token(&op.scheme);
        let line = match op.outcome.as_str() {
            "verified" => format!(
                "  - verified by operator key key_id={key_id} -- self-asserted operator_id={oid} role={role} org={org}"
            ),
            "unverified_no_key" => format!(
                "  - present but UNVERIFIED (no trusted operator key) -- self-asserted operator_id={oid} (do not trust this name)"
            ),
            "invalid" => format!(
                "  - INVALID signature for trusted operator key key_id={key_id} (tampered identity/head or corrupt signature; HARD FAIL)"
            ),
            other => format!(
                "  - {other} [{scheme}] claimed key_id={key_id} -- self-asserted operator_id={oid} (do not trust this name)"
            ),
        };
        emit(line);
    }
}

/// The full human report as lines: the headline first, then indented detail lines.
#[must_use]
pub fn human_lines(report: &BundleVerifyReportV1) -> Vec<String> {
    let mut lines = vec![format!(
        "{}: {}",
        headline(report),
        plain_or_quoted(&report.bundle_path, MAX_PATH_CHARS)
    )];
    let mut push = |line: String| lines.push(format!("  {line}"));
    push(format!("session_id: {}", token(&report.session_id)));
    push(format!(
        "head ({}): {}",
        token(&report.hash_algorithm),
        token(&report.head)
    ));
    push(format!("events: {}", report.events_in_bundle));
    if let Some(window) = &report.session_window {
        let label = if report.is_otel_import() {
            "import window (when the trace was imported, not when the agent ran)"
        } else {
            "session window (event timestamps, producer clock)"
        };
        push(format!(
            "{label}: {} .. {}",
            window.first_event_at, window.last_event_at
        ));
    }
    if let Some(window) = &report.activity_window {
        push(format!(
            "activity window ({}): {} .. {}",
            activity_source(&window.source),
            window.start,
            window.end
        ));
    }
    push(format!("objects: {}", report.objects_in_bundle));
    push(
        capture_human_line(report.capture.as_ref())
            .unwrap_or_else(|| "capture: FULL (native Akmon capture)".to_owned()),
    );
    let omissions = omission_lines(report);
    if !omissions.is_empty() {
        push("known omissions (reported by the source telemetry or the importer):".to_owned());
        for line in omissions {
            push(format!("  - {line}"));
        }
    }
    if let Some(line) = content_variants_line(report) {
        push(format!("content variants: {line}"));
    }
    push(format!("completeness: {}", report.completeness_note));
    push_redactions(report, &mut push);
    push(format!(
        "integrity: {}",
        if report.integrity_ok { "OK" } else { "FAILED" }
    ));
    let (unmet, integrity): (Vec<_>, Vec<_>) = report
        .violations
        .iter()
        .partition(|v| is_policy_category(&v.category));
    for (title, violations) in [
        ("integrity violations:", integrity),
        ("why verification failed:", unmet),
    ] {
        if violations.is_empty() {
            continue;
        }
        push(title.to_owned());
        for v in violations {
            push(format!(
                "  - [{}] {}",
                v.category,
                sanitize_line(&v.message)
            ));
        }
    }
    if report.violations_truncated {
        push(format!(
            "  ({} violations found; only {} are listed)",
            report.violations_total,
            report.violations.len()
        ));
    }
    if report.signatures.is_empty() {
        push("signatures: none".to_owned());
    } else {
        push("signatures:".to_owned());
        for s in &report.signatures {
            let verified = s.outcome == "verified";
            push(format!(
                "  - {} [{}] {}={}{}",
                s.outcome,
                token(&s.scheme),
                if verified { "key_id" } else { "claimed key_id" },
                token(&s.key_id),
                if verified && !report.integrity_ok {
                    " -- matches the declared head only; the contents do not match that head"
                } else {
                    ""
                }
            ));
        }
    }
    print_operator_human_block(&report.operators, &mut push);
    if !report.integrity_ok && report.operators.iter().any(|o| o.operator_key_verified) {
        push(
            "  (the attestation covers the declared head only; the contents do not match that head)"
                .to_owned(),
        );
    }
    if report.timestamps.is_empty() {
        push("trusted timestamps: none".to_owned());
    } else {
        push("trusted timestamps:".to_owned());
        for timestamp in &report.timestamps {
            push(format!("  - {}", sanitize_line(&timestamp.line())));
        }
    }
    let meta = &report.unsigned_metadata;
    push(format!(
        "unsigned metadata (not covered by any signature): producer={} {} created_at={} ended_at={}",
        token(&meta.producer_name),
        token(&meta.producer_version),
        token(&meta.created_at),
        token(&meta.ended_at)
    ));
    if !report.warnings.is_empty() {
        push("warnings:".to_owned());
        for w in &report.warnings {
            push(format!(
                "  - [{}] {}",
                w.category,
                sanitize_line(&w.message)
            ));
        }
    }
    lines
}

/// Whether a violation category comes from a requirement or key check rather than from integrity.
fn is_policy_category(category: &str) -> bool {
    use crate::policy::{
        CAPTURE_REQUIREMENT_CATEGORY, OPERATOR_INVALID_CATEGORY, OPERATOR_REQUIREMENT_CATEGORY,
        SIGNATURE_INVALID_CATEGORY, SIGNATURE_REQUIREMENT_CATEGORY,
    };
    use crate::timestamp::{TIMESTAMP_INVALID_CATEGORY, TIMESTAMP_REQUIREMENT_CATEGORY};
    [
        CAPTURE_REQUIREMENT_CATEGORY,
        OPERATOR_INVALID_CATEGORY,
        OPERATOR_REQUIREMENT_CATEGORY,
        SIGNATURE_INVALID_CATEGORY,
        SIGNATURE_REQUIREMENT_CATEGORY,
        TIMESTAMP_INVALID_CATEGORY,
        TIMESTAMP_REQUIREMENT_CATEGORY,
    ]
    .contains(&category)
}

/// Explains where an activity window comes from.
pub(crate) fn activity_source(source: &str) -> &'static str {
    match source {
        "import_record" => "provider and tool calls, as reported by the source telemetry",
        _ => "provider calls only, as reported by the source telemetry",
    }
}

/// What the source telemetry or the importer reported leaving out, one plain-text line each (empty
/// when nothing was reported, and for native bundles). Operation names are quoted and escaped, so
/// the lines can be printed as they are.
#[must_use]
pub fn omission_lines(report: &BundleVerifyReportV1) -> Vec<String> {
    let Some(facts) = report.capture.as_ref().map(|c| &c.facts) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    if facts.skipped_operations_total > 0 {
        let mut ops: Vec<String> = facts
            .skipped_operations
            .iter()
            .take(MAX_RENDERED_ITEMS)
            .map(|op| {
                format!(
                    "{} ({} span(s), {} with message content)",
                    quote_sanitized(&op.operation, MAX_TOKEN_CHARS),
                    op.spans,
                    op.with_content
                )
            })
            .collect();
        let more = facts.skipped_operations_total - ops.len() as u64;
        if more > 0 {
            ops.push(format!("{more} more"));
        }
        lines.push(format!(
            "skipped operations, present in the trace but not imported: {}",
            ops.join(", ")
        ));
    }
    let counts = [
        (
            facts.unresolved_parent_spans,
            "span(s) with an unresolved parent: the parent span is not in the trace, so part of the activity may be missing",
        ),
        (
            facts.dropped.attributes,
            "attribute(s) dropped by the source before export",
        ),
        (
            facts.dropped.events,
            "span event(s) dropped by the source before export",
        ),
        (
            facts.unparseable_content_slots,
            "content slot(s) present in the trace but not parseable",
        ),
        (
            facts.referenced_content_slots,
            "content slot(s) only referenced by URI; that content is not in the bundle",
        ),
        (
            facts.unjoined_log_records,
            "log record(s) that could not be matched to a span",
        ),
        (
            facts.other_trace_log_records,
            "log record(s) of another trace, whose spans were not in the input; they were not imported",
        ),
        (
            facts.content_variants_omitted,
            "content value(s) that differ from the content of their call, left out because of the importer's limits",
        ),
        (
            facts.oversized_values_omitted,
            "metadata value(s) over the importer's size limit; only their size was recorded",
        ),
        (
            facts.unrecorded_items,
            "attribute(s) or event(s) of the imported calls outside the GenAI conventions or malformed; they were not recorded",
        ),
        (
            facts.metadata_entries_omitted(),
            "metadata record(s) left out of the import record because they exceeded the importer's limits",
        ),
    ];
    lines.extend(
        counts
            .into_iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, what)| format!("{n} {what}")),
    );
    lines
}

/// Says that the source telemetry contradicted itself, when the importer recorded content that differs
/// from the content of its call. Nothing is missing then, so this is not one of [`omission_lines`].
#[must_use]
pub fn content_variants_line(report: &BundleVerifyReportV1) -> Option<String> {
    let count = report.capture.as_ref()?.facts.content_variants_total;
    (count > 0).then(|| {
        format!(
            "{count} content value(s) in the source telemetry differ from the content recorded for their call, or belong to no call; they are kept in the session config object (content_variants)"
        )
    })
}

/// One redacted object as plain text, with the recorded fields quoted.
pub(crate) fn redacted_object_line(object: &RedactedObject) -> String {
    let role = match object.role {
        RedactedRole::Content => "session content",
        RedactedRole::Config => "session config (capture record)",
        RedactedRole::WorkingDirectory => "working directory",
        RedactedRole::Unreferenced => "unreferenced object",
    };
    if !object.well_formed {
        return format!("{role}: MALFORMED sentinel {}", object.object_hash);
    }
    format!(
        "{role}: reason {}, original {} ({} bytes), redacted at {}",
        quote_sanitized(
            object.reason.as_deref().unwrap_or_default(),
            MAX_SHOWN_CHARS
        ),
        token(object.original_hash.as_deref().unwrap_or_default()),
        object.original_size.unwrap_or_default(),
        token(object.redacted_at.as_deref().unwrap_or_default())
    )
}

/// The redaction block of the human report; nothing when no object was redacted.
fn push_redactions(report: &BundleVerifyReportV1, push: &mut impl FnMut(String)) {
    let redacted = &report.redacted_objects;
    if redacted.count == 0 {
        return;
    }
    push(format!(
        "redacted objects: {} ({} of them session content; the originals are not in this bundle)",
        redacted.count, redacted.content_count
    ));
    for object in redacted.objects.iter().take(MAX_RENDERED_ITEMS) {
        push(format!("  - {}", redacted_object_line(object)));
    }
    let more = redacted.count.saturating_sub(MAX_RENDERED_ITEMS as u64);
    if more > 0 {
        push(format!("  ({more} more; see --format json)"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markdown::{markdown, markdown_escape};
    use crate::redaction::RedactionSummary;
    use crate::report::{ActivityWindow, SessionWindow, SignatureReport, UnsignedMetadata};

    fn report(passed: bool, signatures: Vec<SignatureReport>) -> BundleVerifyReportV1 {
        let signature_verified = signatures.iter().any(|s| s.outcome == "verified");
        BundleVerifyReportV1 {
            akmon_version: "t".to_owned(),
            agef_version: "0.1.3".to_owned(),
            bundle_path: "b.akmon".to_owned(),
            session_id: "s".to_owned(),
            events_in_bundle: 2,
            objects_in_bundle: 2,
            passed,
            violations: Vec::new(),
            signatures,
            operators: Vec::new(),
            capture: None,
            integrity_ok: passed,
            signature_verified,
            operator_key_verified: false,
            hash_algorithm: "sha256".to_owned(),
            head: "ab".repeat(32),
            session_window: None,
            unsigned_metadata: UnsignedMetadata {
                created_at: "c".to_owned(),
                ended_at: "e".to_owned(),
                producer_name: "akmon".to_owned(),
                producer_version: "v".to_owned(),
            },
            warnings: Vec::new(),
            violations_total: 0,
            violations_truncated: false,
            capture_origin: "native".to_owned(),
            activity_window: None,
            redacted_objects: RedactionSummary::default(),
            completeness_note: crate::report::COMPLETENESS_NOTE.to_owned(),
            timestamps: Vec::new(),
            timestamp_verified: false,
        }
    }

    fn sig(outcome: &str, key_id: &str) -> SignatureReport {
        SignatureReport {
            key_id: key_id.to_owned(),
            claimed_key_id: key_id.to_owned(),
            scheme: "ed25519".to_owned(),
            outcome: outcome.to_owned(),
        }
    }

    #[test]
    fn t_headline_variants() {
        assert_eq!(
            headline(&report(true, vec![])),
            "verified bundle: integrity OK; UNSIGNED (integrity only)"
        );
        assert!(
            headline(&report(true, vec![sig("unverified_no_key", "k")])).contains("NOT verified")
        );
        assert_eq!(
            headline(&report(true, vec![sig("verified", "kid1")])),
            "verified bundle: integrity OK; signature verified by key_id=kid1"
        );
        assert_eq!(
            headline(&report(false, vec![])),
            "bundle verification FAILED"
        );
    }

    #[test]
    fn t_headline_sanitizes_key_id() {
        let h = headline(&report(true, vec![sig("verified", "k\n- verified")]));
        assert!(!h.contains('\n'));
    }

    #[test]
    fn t_markdown_escape_neutralizes_tables_and_html() {
        assert_eq!(markdown_escape("a|b"), "a\\|b");
        assert_eq!(markdown_escape("<img>"), "\\<img\\>");
        assert_eq!(markdown_escape("*x*_y_`z`"), "\\*x\\*\\_y\\_\\`z\\`");
        assert_eq!(markdown_escape("line\nbreak"), "line\\\\x0abreak");
        // A literal backslash is escaped once (renders as a single backslash), not twice.
        assert_eq!(markdown_escape("a\\b"), "a\\\\b");
        assert_eq!(markdown_escape("\u{202e}"), "\\\\u{202e}");
    }

    fn with_capture(mut r: BundleVerifyReportV1, level: &str) -> BundleVerifyReportV1 {
        r.capture = Some(CaptureField {
            level: level.to_owned(),
            source_semconv: "1.37.0".to_owned(),
            ..CaptureField::default()
        });
        r.capture_origin = "otel_import".to_owned();
        r
    }

    #[test]
    fn t_partial_capture_is_surfaced_everywhere() {
        let r = with_capture(report(true, vec![sig("verified", "kid1")]), "partial");
        let h = headline(&r);
        assert!(h.contains("capture: PARTIAL"), "{h}");
        let line = capture_human_line(r.capture.as_ref()).expect("line");
        assert!(
            line.contains("PARTIAL") && line.contains("NOT full"),
            "{line}"
        );
        assert!(!line.contains("metadata only —"), "{line}");
        let md = markdown(&r);
        assert!(
            md.contains("| Capture level | PARTIAL (OTEL import) |"),
            "{md}"
        );
        assert!(md.contains("Partial capture records"), "{md}");
        assert!(!md.contains("Structural capture records"), "{md}");
    }

    #[test]
    fn t_full_capture_has_no_suffix_and_unknown_is_flagged() {
        let full = with_capture(report(true, vec![]), "full");
        assert!(!headline(&full).contains("capture:"));
        let odd = with_capture(report(true, vec![]), "weird");
        assert!(headline(&odd).contains("capture: NOT RECOGNIZED"));
        // Upper-casing the recorded value would have turned this one into the real level.
        let forged = with_capture(report(true, vec![]), "Full");
        let text = human_lines(&forged).join("\n");
        assert!(!text.contains("capture: FULL"), "{text}");
        assert!(text.contains("\"Full\""), "{text}");
    }

    #[test]
    fn t_markdown_unchanged_claim_requires_verified_signature() {
        let unsigned = markdown(&report(true, vec![]));
        assert!(!unsigned.contains("nothing was changed"), "{unsigned}");
        assert!(!unsigned.contains("nothing was altered"), "{unsigned}");
        assert!(unsigned.contains("internally consistent with session head"));
        let unverified = markdown(&report(true, vec![sig("unverified_no_key", "k")]));
        assert!(!unverified.contains("nothing was changed"));
        assert!(!unverified.contains("nothing was altered"));
        let signed = markdown(&report(true, vec![sig("verified", "kid1")]));
        assert!(signed.contains("signed session head"));
    }

    #[test]
    fn t_markdown_mentions_limits() {
        let md = markdown(&report(true, vec![]));
        assert!(md.contains("## VERDICT: PASSED"));
        assert!(md.contains("What this does not prove"));
        assert!(md.contains("Who produced the bundle"));
    }

    #[test]
    fn t_import_window_is_not_called_session_window() {
        let mut r = with_capture(report(true, vec![]), "full");
        r.session_window = Some(SessionWindow {
            first_event_at: "2027-01-01T13:31:21Z".to_owned(),
            last_event_at: "2027-01-01T13:31:22Z".to_owned(),
        });
        r.activity_window = Some(ActivityWindow {
            start: "2025-05-23T11:33:20Z".to_owned(),
            end: "2025-05-23T11:33:25Z".to_owned(),
            source: "provider_attempts".to_owned(),
        });
        let human = human_lines(&r).join("\n");
        let md = markdown(&r);
        for text in [&human, &md] {
            let lower = text.to_lowercase();
            assert!(!lower.contains("session window"), "{text}");
            assert!(
                lower.contains(
                    "import window (when the trace was imported, not when the agent ran)"
                ),
                "{text}"
            );
            assert!(text.contains("2025-05-23T11:33:20Z"), "{text}");
            assert!(
                text.contains("as reported by the source telemetry"),
                "{text}"
            );
        }
    }

    #[test]
    fn t_every_report_states_that_completeness_is_unprovable() {
        let r = report(true, vec![sig("verified", "kid1")]);
        assert!(human_lines(&r).join("\n").contains("No tool can prove"));
        assert!(markdown(&r).contains("No tool can prove"));
    }

    #[test]
    fn t_signature_cell_matches_the_outcome() {
        let md = |outcome: &str, integrity_ok: bool| {
            let mut r = report(integrity_ok, vec![sig(outcome, "kid1")]);
            r.signature_verified &= integrity_ok;
            markdown(&r)
        };
        let tampered = md("verified", false);
        assert!(
            tampered.contains("MATCHES THE DECLARED HEAD ONLY"),
            "{tampered}"
        );
        assert!(!tampered.contains("No trusted public key"), "{tampered}");
        assert!(
            !tampered.contains("No signature was verified"),
            "{tampered}"
        );
        let malformed = md("malformed", true);
        assert!(
            malformed.contains("| Head signature | MALFORMED |"),
            "{malformed}"
        );
        assert!(!malformed.contains("No trusted public key"), "{malformed}");
        let scheme = md("unsupported_scheme", true);
        assert!(
            scheme.contains("| Head signature | UNSUPPORTED SCHEME |"),
            "{scheme}"
        );
        assert!(!scheme.contains("No trusted public key"), "{scheme}");
    }
}
