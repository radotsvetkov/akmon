//! Human-readable rendering of journal events, hashes, timestamps and resolved content.

use akmon_bundle::{SentinelStatus, sentinel_status};

use crate::bundle_cmd::{content_line, shown};
use crate::cli_args::BinaryMode;
use crate::display::{
    format_hash_full, format_iso_utc, format_optional_hash_full, format_parents_verbose,
    format_time_utc, truncate_hash,
};
use crate::inspect_report::{ResolvedContentClass, classify_resolved, resolve_object};

const RESOLVE_TEXT_MAX_BYTES: usize = 10 * 1024;

const RESOLVE_TEXT_PREVIEW_MAX_LINES: usize = 5;

const RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES: usize = 1024;

const RESOLVE_BINARY_HEX_MAX_BYTES: usize = 64;

const RESOLVE_BINARY_BASE64_MAX_CHARS: usize = 128;

fn format_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    let preview_len = bytes.len().min(max_bytes);
    let preview = bytes[..preview_len]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    if bytes.len() > max_bytes {
        format!(
            "{preview}... (truncated, {} more bytes)",
            bytes.len() - max_bytes
        )
    } else {
        preview
    }
}

fn format_base64_preview(bytes: &[u8], max_chars: usize) -> String {
    use base64::Engine;
    let full = base64::engine::general_purpose::STANDARD.encode(bytes);
    if full.len() > max_chars {
        format!(
            "{}... (truncated, {} more chars)",
            &full[..max_chars],
            full.len() - max_chars
        )
    } else {
        full
    }
}

// Duplicated from akmon-diff::resolve; promote to shared module when a third caller appears (Item 7.6 follow-up).
fn truncate_line_to_max_bytes(line: &str, max_bytes: usize) -> (&str, usize) {
    if line.len() <= max_bytes {
        return (line, 0);
    }
    let mut end = 0;
    for (idx, ch) in line.char_indices() {
        let next = idx + ch.len_utf8();
        if next <= max_bytes {
            end = next;
        } else {
            break;
        }
    }
    let omitted = line.len() - end;
    (&line[..end], omitted)
}

fn format_resolved_human(
    value_label: &str,
    hash: &akmon_journal::Hash,
    bytes: Option<Vec<u8>>,
    binary: BinaryMode,
) -> Vec<String> {
    let Some(bytes) = bytes else {
        return vec!["  | <unresolved>".to_owned()];
    };
    match classify_resolved(&bytes) {
        ResolvedContentClass::Sentinel(marker, _) => vec![
            format!("  {value_label}: [REDACTED: {}]", shown(&marker.reason)),
            format!("  | original size: {} bytes", marker.original_size),
            format!("  | original hash: {}", shown(&marker.original_hash)),
            format!(
                "  | redacted at: {}",
                shown(&marker.redacted_at.to_string())
            ),
        ],
        ResolvedContentClass::Empty => vec!["  | <empty>".to_owned()],
        ResolvedContentClass::Binary(size) => {
            let what = match sentinel_status(&bytes) {
                SentinelStatus::Malformed(_) => "malformed redaction sentinel",
                _ => "binary",
            };
            let mut out = vec![format!(
                "  | <{what}, {size} bytes, hash: {}>",
                format_hash_full(hash)
            )];
            match binary {
                BinaryMode::Meta => {}
                BinaryMode::Hex => out.push(format!(
                    "  | {}",
                    format_hex_preview(&bytes, RESOLVE_BINARY_HEX_MAX_BYTES)
                )),
                BinaryMode::Base64 => out.push(format!(
                    "  | {}",
                    format_base64_preview(&bytes, RESOLVE_BINARY_BASE64_MAX_CHARS)
                )),
            }
            out
        }
        ResolvedContentClass::Text(text, _) => {
            let lines: Vec<&str> = text.lines().collect();
            if lines.is_empty() {
                return vec!["  | <empty>".to_owned()];
            }
            if text.len() > RESOLVE_TEXT_MAX_BYTES || lines.len() > RESOLVE_TEXT_PREVIEW_MAX_LINES {
                let shown = lines
                    .iter()
                    .take(RESOLVE_TEXT_PREVIEW_MAX_LINES)
                    .map(|line| {
                        if line.len() > RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES {
                            let (prefix, _) = truncate_line_to_max_bytes(
                                line,
                                RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES,
                            );
                            format!(
                                "  | {}... (truncated, full hash: {})",
                                content_line(prefix),
                                hash.to_hex()
                            )
                        } else {
                            format!("  | {}", content_line(line))
                        }
                    })
                    .collect::<Vec<_>>();
                let more = lines.len().saturating_sub(RESOLVE_TEXT_PREVIEW_MAX_LINES);
                let mut out = shown;
                out.push(format!(
                    "  | ... ({more} more lines, full content via --format json)"
                ));
                out
            } else {
                lines
                    .iter()
                    .map(|line| {
                        if line.len() > RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES {
                            let (prefix, _) = truncate_line_to_max_bytes(
                                line,
                                RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES,
                            );
                            format!(
                                "  | {}... (truncated, full hash: {})",
                                content_line(prefix),
                                hash.to_hex()
                            )
                        } else {
                            format!("  | {}", content_line(line))
                        }
                    })
                    .collect()
            }
        }
    }
}

/// How the objects of an event are printed.
#[derive(Clone, Copy)]
struct Style {
    resolve: bool,
    binary: BinaryMode,
    full_hashes: bool,
}

fn push_hash_with_optional_resolution(
    lines: &mut Vec<String>,
    label: &str,
    value_label: &str,
    hash: &akmon_journal::Hash,
    store: &akmon_journal::RedbObjectStore,
    how: Style,
) {
    let rendered = if how.full_hashes {
        format_hash_full(hash)
    } else {
        truncate_hash(hash)
    };
    lines.push(format!("  {label}: {rendered}"));
    if how.resolve {
        lines.extend(format_resolved_human(
            value_label,
            hash,
            resolve_object(store, hash),
            how.binary,
        ));
    }
}

fn attempt_status_name(status: &akmon_journal::AttemptStatus) -> String {
    match status {
        akmon_journal::AttemptStatus::Success => "Success".to_owned(),
        akmon_journal::AttemptStatus::RateLimited => "RateLimited".to_owned(),
        akmon_journal::AttemptStatus::NetworkError => "NetworkError".to_owned(),
        akmon_journal::AttemptStatus::ServerError => "ServerError".to_owned(),
        akmon_journal::AttemptStatus::ClientError => "ClientError".to_owned(),
        akmon_journal::AttemptStatus::Cancelled => "Cancelled".to_owned(),
        akmon_journal::AttemptStatus::Other(other) => format!("Other({})", shown(other)),
    }
}

fn summarize_attempts(attempts: &[akmon_journal::AttemptRecord]) -> String {
    if attempts.is_empty() {
        return "0 attempts".to_owned();
    }
    let mut counts: Vec<(String, usize)> = Vec::new();
    for attempt in attempts {
        let name = attempt_status_name(&attempt.status);
        if let Some((_, count)) = counts.iter_mut().find(|(status, _)| *status == name) {
            *count += 1;
        } else {
            counts.push((name, 1));
        }
    }
    let mut parts = Vec::with_capacity(counts.len());
    for (status, count) in counts {
        if count == 1 {
            parts.push(format!("1 {status}"));
        } else {
            parts.push(format!("{count} {status}"));
        }
    }
    let noun = if attempts.len() == 1 {
        "1 attempt"
    } else {
        "attempts"
    };
    if attempts.len() == 1 {
        format!("{noun}: {}", parts.join(", "))
    } else {
        format!("{} {noun}: {}", attempts.len(), parts.join(", "))
    }
}

fn event_kind_name(kind: &akmon_journal::EventKind) -> &'static str {
    match kind {
        akmon_journal::EventKind::SessionStart { .. } => "SessionStart",
        akmon_journal::EventKind::UserTurn { .. } => "UserTurn",
        akmon_journal::EventKind::ProviderCall { .. } => "ProviderCall",
        akmon_journal::EventKind::ToolCall { .. } => "ToolCall",
        akmon_journal::EventKind::RetrievalCall { .. } => "RetrievalCall",
        akmon_journal::EventKind::PermissionGate { .. } => "PermissionGate",
        akmon_journal::EventKind::AssistantTurn { .. } => "AssistantTurn",
        akmon_journal::EventKind::SessionEnd { .. } => "SessionEnd",
    }
}

fn format_event_summary(
    seq: usize,
    hash: &akmon_journal::Hash,
    event: &akmon_journal::Event,
    store: &akmon_journal::RedbObjectStore,
    resolve: bool,
    binary: BinaryMode,
) -> String {
    let how = Style {
        resolve,
        binary,
        full_hashes: false,
    };
    let mut lines = Vec::new();
    lines.push(format!(
        "[{seq}] {}  hash={}",
        event_kind_name(&event.kind),
        truncate_hash(hash)
    ));
    match &event.kind {
        akmon_journal::EventKind::SessionStart {
            cwd_hash,
            config_hash,
        } => {
            push_hash_with_optional_resolution(&mut lines, "cwd_hash", "cwd", cwd_hash, store, how);
            push_hash_with_optional_resolution(
                &mut lines,
                "config_hash",
                "config",
                config_hash,
                store,
                how,
            );
        }
        akmon_journal::EventKind::UserTurn { prompt_hash } => {
            push_hash_with_optional_resolution(
                &mut lines,
                "prompt_hash",
                "prompt",
                prompt_hash,
                store,
                how,
            );
        }
        akmon_journal::EventKind::ProviderCall {
            provider_id,
            attempts,
            stream_hash,
        } => {
            lines.push(format!("  provider: {}", shown(provider_id)));
            lines.push(format!("  attempts: {}", summarize_attempts(attempts)));
            if let Some(stream_hash) = stream_hash.as_ref() {
                push_hash_with_optional_resolution(
                    &mut lines,
                    "stream_hash",
                    "stream",
                    stream_hash,
                    store,
                    how,
                );
            } else {
                lines.push("  stream_hash: none".to_owned());
            }
        }
        akmon_journal::EventKind::ToolCall {
            tool_id,
            input_hash,
            output_hash,
            side_effects_hash,
        } => {
            lines.push(format!("  tool: {}", shown(tool_id)));
            push_hash_with_optional_resolution(
                &mut lines,
                "input_hash",
                "input",
                input_hash,
                store,
                how,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "output_hash",
                "output",
                output_hash,
                store,
                how,
            );
            lines.push(format!(
                "  side_effects: {}",
                if side_effects_hash.is_some() {
                    "yes"
                } else {
                    "no"
                }
            ));
            if let Some(side_effects_hash) = side_effects_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "side_effects",
                    side_effects_hash,
                    resolve_object(store, side_effects_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::RetrievalCall {
            index_id,
            query_hash,
            results_hash,
        } => {
            lines.push(format!("  index_id: {}", shown(index_id)));
            push_hash_with_optional_resolution(
                &mut lines,
                "query_hash",
                "query",
                query_hash,
                store,
                how,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "results_hash",
                "results",
                results_hash,
                store,
                how,
            );
        }
        akmon_journal::EventKind::PermissionGate {
            policy_id,
            decision,
            context_hash,
        } => {
            lines.push(format!("  policy: {}", shown(policy_id)));
            lines.push(format!("  decision: {}", shown(decision)));
            push_hash_with_optional_resolution(
                &mut lines,
                "context_hash",
                "context",
                context_hash,
                store,
                how,
            );
        }
        akmon_journal::EventKind::AssistantTurn {
            message_hash,
            tool_calls_hash,
        } => {
            push_hash_with_optional_resolution(
                &mut lines,
                "message_hash",
                "message",
                message_hash,
                store,
                how,
            );
            lines.push(format!(
                "  tool_calls: {}",
                if tool_calls_hash.is_some() {
                    "yes"
                } else {
                    "no"
                }
            ));
            if let Some(tool_calls_hash) = tool_calls_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "tool_calls",
                    tool_calls_hash,
                    resolve_object(store, tool_calls_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::SessionEnd { summary_hash } => {
            if let Some(summary_hash) = summary_hash.as_ref() {
                push_hash_with_optional_resolution(
                    &mut lines,
                    "summary_hash",
                    "summary",
                    summary_hash,
                    store,
                    how,
                );
            } else {
                lines.push("  summary_hash: none".to_owned());
            }
        }
    }
    lines.join("\n")
}

fn format_event_verbose(
    seq: usize,
    hash: &akmon_journal::Hash,
    event: &akmon_journal::Event,
    store: &akmon_journal::RedbObjectStore,
    resolve: bool,
    binary: BinaryMode,
) -> String {
    let how = Style {
        resolve,
        binary,
        full_hashes: true,
    };
    let mut lines = Vec::new();
    lines.push(format!(
        "{}  seq={seq}  hash={}",
        event_kind_name(&event.kind),
        format_hash_full(hash)
    ));
    lines.extend(format_parents_verbose(&event.parents));
    lines.push(format!(
        "  emitted_at: {}",
        format_iso_utc(
            event.emitted_at.unix_timestamp(),
            event.emitted_at.nanosecond()
        )
    ));
    match &event.kind {
        akmon_journal::EventKind::SessionStart {
            cwd_hash,
            config_hash,
        } => {
            push_hash_with_optional_resolution(&mut lines, "cwd_hash", "cwd", cwd_hash, store, how);
            push_hash_with_optional_resolution(
                &mut lines,
                "config_hash",
                "config",
                config_hash,
                store,
                how,
            );
        }
        akmon_journal::EventKind::UserTurn { prompt_hash } => {
            push_hash_with_optional_resolution(
                &mut lines,
                "prompt_hash",
                "prompt",
                prompt_hash,
                store,
                how,
            );
        }
        akmon_journal::EventKind::ProviderCall {
            provider_id,
            attempts,
            stream_hash,
        } => {
            lines.push(format!("  provider: {}", shown(provider_id)));
            lines.push("  attempts:".to_owned());
            for attempt in attempts {
                lines.push(format!(
                    "    [{}] {}  started={}  ended={}",
                    attempt.attempt_number,
                    attempt_status_name(&attempt.status),
                    format_time_utc(
                        attempt.started_at.unix_timestamp(),
                        attempt.started_at.nanosecond()
                    ),
                    format_time_utc(
                        attempt.ended_at.unix_timestamp(),
                        attempt.ended_at.nanosecond()
                    )
                ));
                lines.push(format!(
                    "        request_hash: {}",
                    format_hash_full(&attempt.request_hash)
                ));
                if resolve {
                    lines.extend(format_resolved_human(
                        "request",
                        &attempt.request_hash,
                        resolve_object(store, &attempt.request_hash),
                        binary,
                    ));
                }
                lines.push(format!(
                    "        response_hash: {}",
                    format_optional_hash_full(attempt.response_hash.as_ref())
                ));
                if let Some(response_hash) = attempt.response_hash.as_ref()
                    && resolve
                {
                    lines.extend(format_resolved_human(
                        "response",
                        response_hash,
                        resolve_object(store, response_hash),
                        binary,
                    ));
                }
                lines.push(format!(
                    "        stream_hash: {}",
                    format_optional_hash_full(attempt.stream_hash.as_ref())
                ));
                if let Some(stream_hash) = attempt.stream_hash.as_ref()
                    && resolve
                {
                    lines.extend(format_resolved_human(
                        "stream",
                        stream_hash,
                        resolve_object(store, stream_hash),
                        binary,
                    ));
                }
                lines.push(format!(
                    "        error: {}",
                    attempt
                        .error_message
                        .as_ref()
                        .map_or_else(|| "none".to_owned(), |e| shown(e))
                ));
            }
            lines.push(format!(
                "  stream_hash: {}",
                format_optional_hash_full(stream_hash.as_ref())
            ));
            if let Some(stream_hash) = stream_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "stream",
                    stream_hash,
                    resolve_object(store, stream_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::ToolCall {
            tool_id,
            input_hash,
            output_hash,
            side_effects_hash,
        } => {
            lines.push(format!("  tool: {}", shown(tool_id)));
            push_hash_with_optional_resolution(
                &mut lines,
                "input_hash",
                "input",
                input_hash,
                store,
                how,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "output_hash",
                "output",
                output_hash,
                store,
                how,
            );
            lines.push(format!(
                "  side_effects_hash: {}",
                format_optional_hash_full(side_effects_hash.as_ref())
            ));
            if let Some(side_effects_hash) = side_effects_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "side_effects",
                    side_effects_hash,
                    resolve_object(store, side_effects_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::RetrievalCall {
            index_id,
            query_hash,
            results_hash,
        } => {
            lines.push(format!("  index_id: {}", shown(index_id)));
            push_hash_with_optional_resolution(
                &mut lines,
                "query_hash",
                "query",
                query_hash,
                store,
                how,
            );
            push_hash_with_optional_resolution(
                &mut lines,
                "results_hash",
                "results",
                results_hash,
                store,
                how,
            );
        }
        akmon_journal::EventKind::PermissionGate {
            policy_id,
            decision,
            context_hash,
        } => {
            lines.push(format!("  policy: {}", shown(policy_id)));
            lines.push(format!("  decision: {}", shown(decision)));
            push_hash_with_optional_resolution(
                &mut lines,
                "context_hash",
                "context",
                context_hash,
                store,
                how,
            );
        }
        akmon_journal::EventKind::AssistantTurn {
            message_hash,
            tool_calls_hash,
        } => {
            push_hash_with_optional_resolution(
                &mut lines,
                "message_hash",
                "message",
                message_hash,
                store,
                how,
            );
            lines.push(format!(
                "  tool_calls_hash: {}",
                format_optional_hash_full(tool_calls_hash.as_ref())
            ));
            if let Some(tool_calls_hash) = tool_calls_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "tool_calls",
                    tool_calls_hash,
                    resolve_object(store, tool_calls_hash),
                    binary,
                ));
            }
        }
        akmon_journal::EventKind::SessionEnd { summary_hash } => {
            lines.push(format!(
                "  summary_hash: {}",
                format_optional_hash_full(summary_hash.as_ref())
            ));
            if let Some(summary_hash) = summary_hash.as_ref()
                && resolve
            {
                lines.extend(format_resolved_human(
                    "summary",
                    summary_hash,
                    resolve_object(store, summary_hash),
                    binary,
                ));
            }
        }
    }
    lines.join("\n")
}

pub(crate) fn format_event(
    seq: usize,
    hash: &akmon_journal::Hash,
    event: &akmon_journal::Event,
    store: &akmon_journal::RedbObjectStore,
    resolve: bool,
    verbose: bool,
    binary: BinaryMode,
) -> String {
    if verbose {
        format_event_verbose(seq, hash, event, store, resolve, binary)
    } else {
        format_event_summary(seq, hash, event, store, resolve, binary)
    }
}

#[cfg(test)]
mod tests {
    use akmon_journal::HashAlgorithm;

    use super::*;

    #[test]
    fn t_format_resolved_human_long_line_with_multibyte_chars() {
        let mut line = String::new();
        while line.len() < 1100 {
            line.push_str("你好");
        }
        assert!(
            !line.is_char_boundary(RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES),
            "byte {RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES} must fall inside a multi-byte character (你好 is 6 bytes; 1020 + 4 = 1024)"
        );
        assert!(
            line.len() > RESOLVE_TEXT_PREVIEW_MAX_LINE_BYTES,
            "need a line longer than preview cap"
        );
        let text = format!("{line}\nrest");
        let hash = akmon_journal::Hash::from_bytes(HashAlgorithm::Sha256, [0u8; 32]);
        let rendered =
            format_resolved_human("value", &hash, Some(text.into_bytes()), BinaryMode::Meta);
        assert!(!rendered.is_empty());
        assert!(
            rendered
                .iter()
                .any(|entry| entry.contains("truncated, full hash"))
        );
    }
}
