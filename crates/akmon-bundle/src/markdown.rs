//! Plain-language Markdown auditor report of a [`BundleVerifyReportV1`].
//!
//! Same rules as [`crate::render`]: every string that comes out of a bundle is quoted and escaped, the
//! result comes before the claim, and each cell states only what was actually established.

use crate::policy::VERIFY_KEY_UNMATCHED_CATEGORY;
use crate::render::{
    MAX_RENDERED_ITEMS, activity_source, content_variants_line, headline, identity, key_mismatch,
    omission_lines, redacted_object_line, token,
};
use crate::report::{BundleVerifyReportV1, OperatorReport};
use crate::sanitize::{quote_untrusted, sanitize_line};

/// Escapes an untrusted value for inline Markdown: sanitizes control/bidi characters, then
/// backslash-escapes the Markdown metacharacters that matter inline (emphasis, code, links, HTML,
/// strikethrough, math, and `|` so table cells stay intact). Values are always rendered after a fixed
/// prefix, never at the start of a line, so block-level markers need no escaping.
///
/// A literal backslash in the value renders as ONE backslash in the rendered Markdown (source
/// `\\`); it is not first doubled by [`crate::sanitize::sanitize_display`] and then escaped again. An escaped
/// control character renders as its visible escape (for example `\x1b`).
#[must_use]
pub fn markdown_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut buf = [0u8; 4];
    for ch in value.chars() {
        if ch == '\\' {
            out.push_str("\\\\");
            continue;
        }
        for c in sanitize_line(ch.encode_utf8(&mut buf)).chars() {
            if matches!(
                c,
                '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '~' | '&' | '$'
            ) {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out
}

/// Whether a `--verify-key` was supplied that signed nothing here.
fn supplied_key_unmatched(report: &BundleVerifyReportV1) -> bool {
    report
        .warnings
        .iter()
        .any(|w| w.category == VERIFY_KEY_UNMATCHED_CATEGORY)
}

/// Head-signature cell for the Markdown checks table.
fn markdown_signature_cell(report: &BundleVerifyReportV1) -> (String, String) {
    if report.signatures.is_empty() {
        return (
            "NONE".to_owned(),
            "The bundle is unsigned. Nothing ties it to a key holder.".to_owned(),
        );
    }
    let has = |outcome: &str| report.signatures.iter().any(|s| s.outcome == outcome);
    if has("verified") {
        let kids: Vec<String> = report
            .signatures
            .iter()
            .filter(|s| s.outcome == "verified")
            .map(|s| markdown_escape(&token(&s.key_id)))
            .collect();
        let kids = kids.join(", ");
        if !report.integrity_ok {
            return (
                format!("MATCHES THE DECLARED HEAD ONLY (key_id {kids})"),
                "The signature matches the declared head, but the contents do not match that head, so it authenticates nothing here."
                    .to_owned(),
            );
        }
        let mut meaning =
            "The holder of this trusted key signed this exact session head.".to_owned();
        if has("invalid") {
            meaning.push_str(" Another signature names a trusted key but does not validate.");
        }
        return (format!("VERIFIED by key_id {kids}"), meaning);
    }
    if has("invalid") {
        return (
            "INVALID".to_owned(),
            "A signature names a trusted key but does not validate (tampering or corruption)."
                .to_owned(),
        );
    }
    if has("unverified_no_key") && supplied_key_unmatched(report) {
        return (
            "PRESENT, NOT BY THE SUPPLIED KEY".to_owned(),
            "No supplied --verify-key made this signature. Whoever signed the bundle is not the holder of the key you checked against."
                .to_owned(),
        );
    }
    if has("unverified_no_key") {
        return (
            "PRESENT, NOT VERIFIED".to_owned(),
            "No trusted public key was supplied (or none matched), so the signature was not checked."
                .to_owned(),
        );
    }
    if has("malformed") {
        return (
            "MALFORMED".to_owned(),
            "The signature entry is malformed (statement version or signature encoding), so it could not be checked with any key."
                .to_owned(),
        );
    }
    (
        "UNSUPPORTED SCHEME".to_owned(),
        "The signature uses a scheme this verifier does not support, so it could not be checked."
            .to_owned(),
    )
}

/// What one attestation shows, for the "What it means" column.
fn operator_meaning(op: &OperatorReport, integrity_ok: bool) -> &'static str {
    match op.outcome.as_str() {
        "verified" if integrity_ok => {
            "A trusted operator key signed this identity text. The text itself is self-asserted."
        }
        "verified" => {
            "The attestation matches the declared head, but the contents do not match that head, so it authenticates nothing here."
        }
        "invalid" => {
            "It names a trusted operator key but does not validate (tampering or corruption). Do not rely on the name."
        }
        "unverified_no_key" => {
            "Self-asserted only: no trusted operator key verified this claim. Do not rely on the name."
        }
        "malformed" => {
            "The attestation is malformed, so it could not be checked with any key. Do not rely on the name."
        }
        _ => {
            "The attestation uses a scheme this verifier does not support, so it could not be checked. Do not rely on the name."
        }
    }
}

/// Operator-attestation cell for the Markdown checks table: for each attestation the result, then
/// the claimed text, and an explanation of its own.
fn markdown_operator_cell(report: &BundleVerifyReportV1) -> (String, String) {
    if report.operators.is_empty() {
        return (
            "NONE".to_owned(),
            "No operator attestation is recorded.".to_owned(),
        );
    }
    let several = report.operators.len() > 1;
    let (mut results, mut meanings) = (Vec::new(), Vec::new());
    for (index, op) in report.operators.iter().enumerate() {
        let number = if several {
            format!("{}) ", index + 1)
        } else {
            String::new()
        };
        let verified = op.operator_key_verified && report.integrity_ok;
        let result = if verified {
            format!("YES (key_id {})", markdown_escape(&token(&op.key_id)))
        } else if op.operator_key_verified {
            "NO (matches the declared head only)".to_owned()
        } else {
            format!("NO ({})", markdown_escape(&op.outcome))
        };
        results.push(format!(
            "{number}key verified: {result} — claimed operator_id {} (role {})",
            markdown_escape(&identity(&op.operator_id, verified)),
            markdown_escape(&identity(&op.role, verified)),
        ));
        meanings.push(format!(
            "{number}{}",
            operator_meaning(op, report.integrity_ok)
        ));
    }
    (results.join("<br>"), meanings.join("<br>"))
}

/// Trusted-timestamp cell for the Markdown checks table.
fn markdown_timestamp_cell(report: &BundleVerifyReportV1) -> (String, String) {
    if report.timestamps.is_empty() {
        return (
            "NONE".to_owned(),
            "No trusted timestamp is attached, so nothing outside the producer's own clock says when this was sealed."
                .to_owned(),
        );
    }
    let lines: Vec<String> = report
        .timestamps
        .iter()
        .map(|t| markdown_escape(&t.line()))
        .collect();
    let (result, meaning) = if report.timestamp_verified {
        (
            "VERIFIED",
            "A time-stamping authority under a CA that the verifier chose to trust signed this statement at its own clock time. It does not show when the recorded events happened.",
        )
    } else if report.timestamps.iter().any(|t| t.outcome == "invalid") {
        (
            "INVALID",
            "A timestamp comes from a trusted TSA but does not fit this bundle. Do not rely on it.",
        )
    } else {
        (
            "PRESENT, NOT ESTABLISHED",
            "No timestamp was accepted, so none of the times below counts as evidence.",
        )
    };
    (
        result.to_owned(),
        format!("{meaning} {}", lines.join("<br>")),
    )
}

/// Capture-level cell for the Markdown checks table.
fn markdown_capture_cell(report: &BundleVerifyReportV1) -> (String, String) {
    match report.capture.as_ref() {
        None => (
            "FULL (native Akmon capture)".to_owned(),
            "The session config object identifies a native Akmon recording, which stores full message content.".to_owned(),
        ),
        Some(c) if c.level == "full" => (
            "FULL (OTEL import)".to_owned(),
            "The source telemetry included message content.".to_owned(),
        ),
        Some(c) if c.level == "structural" => (
            "STRUCTURAL (metadata only)".to_owned(),
            "No message content was imported; only structure and metadata are evidenced. This is not a full replay.".to_owned(),
        ),
        Some(c) if c.level == "partial" => (
            "PARTIAL (OTEL import)".to_owned(),
            "The source telemetry captured message content for only some provider calls; the rest are evidenced by structure and metadata only. This is not full capture and not a full replay.".to_owned(),
        ),
        Some(c) if c.config_redacted => (
            "UNKNOWN (redacted)".to_owned(),
            "The object that recorded how the session was captured was replaced by a redaction sentinel, so it is not known whether message content was captured.".to_owned(),
        ),
        Some(c) if c.level == "unknown" => (
            "UNKNOWN".to_owned(),
            "The session config object records no recognized capture level, so it is not known whether message content was captured.".to_owned(),
        ),
        Some(c) => (
            "NOT RECOGNIZED".to_owned(),
            format!(
                "The importer recorded the capture level {}, which is not a defined one, so it is not known whether message content was captured.",
                markdown_escape(&quote_untrusted(&c.level, 80))
            ),
        ),
    }
}

/// Renders a plain-language auditor report in Markdown.
#[must_use]
pub fn markdown(report: &BundleVerifyReportV1) -> String {
    let mut md = String::new();
    let mut line = |s: &str| {
        md.push_str(s);
        md.push('\n');
    };
    line("# AGEF evidence bundle verification report");
    line("");
    let redacted = &report.redacted_objects;
    let verdict = match (report.passed, key_mismatch(report)) {
        (true, Some(mismatch)) => format!("KEY MISMATCH — {mismatch}"),
        (true, None) if report.signature_verified => {
            "PASSED — integrity verified and signature verified".to_owned()
        }
        (true, None) => "PASSED — integrity verified (no signature verified)".to_owned(),
        (false, Some(mismatch)) => format!("FAILED — do not rely on this bundle; {mismatch}"),
        (false, None) => "FAILED — do not rely on this bundle".to_owned(),
    };
    line(&format!("## VERDICT: {verdict}"));
    line("");
    line(&markdown_escape(&headline(report)));
    line("");
    line("| Check | Result | What it means |");
    line("|---|---|---|");
    line(&format!(
        "| Integrity (hash chain, objects, head, counts) | {} | {} |",
        if report.integrity_ok { "OK" } else { "FAILED" },
        if report.integrity_ok && report.signature_verified {
            "Every event and object is consistent with the signed session head; nothing was altered, added, or removed since that head was computed and signed."
        } else if report.integrity_ok {
            "Every event and object is internally consistent with the session head shown below. Without a verified signature this does not show the contents are unaltered: anyone can edit an unsigned bundle and recompute a consistent head."
        } else {
            "The bundle is internally inconsistent: content was altered, added, removed, or corrupted."
        }
    ));
    let (sig_result, sig_meaning) = markdown_signature_cell(report);
    line(&format!(
        "| Head signature | {sig_result} | {sig_meaning} |"
    ));
    let (op_result, op_meaning) = markdown_operator_cell(report);
    line(&format!(
        "| Operator attestation | {op_result} | {op_meaning} |"
    ));
    let (ts_result, ts_meaning) = markdown_timestamp_cell(report);
    line(&format!(
        "| Trusted timestamp | {ts_result} | {ts_meaning} |"
    ));
    let (cap_result, cap_meaning) = markdown_capture_cell(report);
    let omissions = omission_lines(report);
    let omission_note = if omissions.is_empty() {
        String::new()
    } else {
        format!(
            " Known omissions: {}.",
            omissions
                .iter()
                .map(|o| markdown_escape(o))
                .collect::<Vec<_>>()
                .join("; ")
        )
    };
    line(&format!(
        "| Capture level | {cap_result} | {cap_meaning}{omission_note} |"
    ));
    if redacted.count == 0 {
        line("| Redaction | NONE | No object is a redaction sentinel. |");
    } else {
        line(&format!(
            "| Redaction | {} OBJECT(S) REDACTED | {} of them stood for session content. The originals are not in this bundle; see the list below. |",
            redacted.count, redacted.content_count
        ));
    }
    line("");
    line("## Session");
    line("");
    line(&format!(
        "- Session ID: {}",
        markdown_escape(&token(&report.session_id))
    ));
    line(&format!(
        "- Session head ({}): {}",
        markdown_escape(&token(&report.hash_algorithm)),
        markdown_escape(&token(&report.head))
    ));
    match &report.session_window {
        Some(w) => line(&format!(
            "- {}: {} to {}",
            if report.is_otel_import() {
                "Import window (when the trace was imported, not when the agent ran)"
            } else {
                "Session window (first to last event timestamp, producer clock)"
            },
            markdown_escape(&w.first_event_at),
            markdown_escape(&w.last_event_at)
        )),
        None => line("- Session window: no events"),
    }
    if let Some(w) = &report.activity_window {
        line(&format!(
            "- Activity window ({}): {} to {}",
            activity_source(&w.source),
            markdown_escape(&w.start),
            markdown_escape(&w.end)
        ));
    }
    line(&format!("- Events: {}", report.events_in_bundle));
    line(&format!("- Objects: {}", report.objects_in_bundle));
    line(&format!(
        "- AGEF version: {}",
        markdown_escape(&token(&report.agef_version))
    ));
    let meta = &report.unsigned_metadata;
    line(&format!(
        "- Producer (unsigned metadata): {} {}",
        markdown_escape(&token(&meta.producer_name)),
        markdown_escape(&token(&meta.producer_version))
    ));
    line("");
    line("## Unsigned metadata");
    line("");
    line(
        "The following manifest fields are not covered by any signature; anyone holding the file can edit them. The event timestamps above are the ones covered by integrity.",
    );
    line("");
    line(&format!(
        "- Declared start (created_at): {}",
        markdown_escape(&token(&meta.created_at))
    ));
    line(&format!(
        "- Declared end (ended_at): {}",
        markdown_escape(&token(&meta.ended_at))
    ));
    line("");
    line("## Completeness");
    line("");
    line(&markdown_escape(&report.completeness_note));
    if !omissions.is_empty() {
        line("");
        line("Omissions reported by the source telemetry or the importer:");
        line("");
        for omission in &omissions {
            line(&format!("- {}", markdown_escape(omission)));
        }
    }
    if let Some(variants) = content_variants_line(report) {
        line("");
        line(&format!(
            "Content variants: {}.",
            markdown_escape(&variants)
        ));
    }
    if redacted.count > 0 {
        line("");
        line("## Redacted objects");
        line("");
        line(
            "Each of these objects was replaced by a sentinel before the session head was computed. The details are what the person who redacted it recorded.",
        );
        line("");
        for object in redacted.objects.iter().take(MAX_RENDERED_ITEMS) {
            line(&format!(
                "- {}",
                markdown_escape(&redacted_object_line(object))
            ));
        }
        let more = redacted.count.saturating_sub(MAX_RENDERED_ITEMS as u64);
        if more > 0 {
            line(&format!("- and {more} more (listed in the JSON report)"));
        }
    }
    if !report.violations.is_empty() {
        line("");
        line("## Violations");
        line("");
        for v in &report.violations {
            line(&format!(
                "- {}: {}",
                markdown_escape(&v.category),
                markdown_escape(&v.message)
            ));
        }
        if report.violations_truncated {
            line(&format!(
                "- ({} violations found; only {} are listed)",
                report.violations_total,
                report.violations.len()
            ));
        }
    }
    if !report.warnings.is_empty() {
        line("");
        line("## Warnings");
        line("");
        for w in &report.warnings {
            line(&format!(
                "- {}: {}",
                markdown_escape(&w.category),
                markdown_escape(&w.message)
            ));
        }
    }
    line("");
    line("## What this proves");
    line("");
    if report.integrity_ok && report.signature_verified {
        line(
            "- The events and objects in this bundle are exactly the ones the signed session head commits to: nothing was changed, added, or removed after that head was computed and signed by the trusted key.",
        );
    } else if report.integrity_ok {
        line(&format!(
            "- The events and objects in this bundle are internally consistent with session head {}. That is all integrity shows on its own: no signature was verified against a trusted key, so anyone could have edited the contents and recomputed a matching head.",
            markdown_escape(&token(&report.head))
        ));
    } else {
        line(
            "- Nothing: integrity verification failed, so the contents cannot be tied to the session head.",
        );
    }
    if report.signature_verified {
        line(
            "- The holder of the trusted signing key named above signed this session head (and therefore these exact contents).",
        );
    }
    if report.operator_key_verified {
        line(
            "- A trusted operator key signed the operator identity claim shown above for this session head.",
        );
    }
    for timestamp in report.timestamps.iter().filter(|t| t.accepted) {
        line(&format!(
            "- Trusted timestamp, {}.",
            markdown_escape(&timestamp.line())
        ));
    }
    line("");
    line("## What this does not prove");
    line("");
    if report.timestamp_verified {
        line(
            "- When the session happened. Event timestamps come from the producer's own clock; the trusted timestamp only sets a latest possible time for the stamped statement.",
        );
        line("- That the TSA certificate was still good. Revocation was not checked.");
    } else {
        line(
            "- When the session happened. Event timestamps come from the producer's own clock; no trusted external timestamp (for example RFC 3161) was established by this report.",
        );
    }
    line(&format!(
        "- That the record is complete. {}",
        markdown_escape(&report.completeness_note)
    ));
    if redacted.count > 0 {
        line(
            "- What the redacted objects said. Only their sentinels are in this bundle; the recorded original hashes and reasons are statements by whoever redacted them.",
        );
    }
    if !report.integrity_ok && report.signatures.iter().any(|s| s.outcome == "verified") {
        line(
            "- Who produced these contents. A trusted key signed the declared head, but the contents do not match that head.",
        );
    } else if !report.signature_verified {
        line(
            "- Who produced the bundle. No signature was verified against a trusted key, so anyone could have created or re-created it.",
        );
    }
    line(
        "- Who a key belongs to. Binding a public key to a person or organization is outside this report.",
    );
    line(
        "- Operator identity. The operator_id, name, role, and organization are self-asserted text; only the key that signed them can be verified.",
    );
    match report.capture.as_ref().map(|c| c.level.as_str()) {
        None | Some("full") => {}
        Some("partial") => line(
            "- Everything that was said. Partial capture records message content for only some provider calls; the rest is metadata only. It is not a full replay of the session.",
        ),
        Some("unknown") => line(
            "- What was said. The capture level is unknown, so message content may be missing.",
        ),
        Some(_) => line(
            "- What was said. Structural capture records metadata only, not message content; it is not a full replay of the session.",
        ),
    }
    line(
        "- That the agent behaved correctly or that any obligation was met. This report covers evidence integrity and provenance only.",
    );
    md
}
