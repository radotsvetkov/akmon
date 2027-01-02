//! `akmon inspect --format json`: the versioned report types and how they are built from events.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;

use akmon_bundle::{SentinelMarker, SentinelStatus, sentinel_status};
use akmon_journal::ObjectStore;
use serde::{Serialize, Serializer};

use crate::display::format_iso_utc;

/// Content text that several fields can share without a copy.
#[derive(Clone, Debug)]
struct SharedText(Rc<str>);

impl From<String> for SharedText {
    fn from(text: String) -> Self {
        Self(text.into())
    }
}

impl Serialize for SharedText {
    fn serialize<T: Serializer>(&self, serializer: T) -> Result<T::Ok, T::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Stable JSON shape for `akmon inspect --format json`.
#[derive(Debug, Serialize)]
pub(crate) struct InspectReportV1<E> {
    /// CLI crate version that produced this report.
    akmon_version: String,
    /// AGEF specification version implemented by the journal substrate.
    agef_version: String,
    /// Hyphenated session UUID.
    session_id: String,
    /// Resolved journal directory used for inspection.
    journal_path: String,
    /// Session events in sequence order.
    events: E,
}

/// One inspected event in machine-readable format.
#[derive(Debug, Serialize)]
struct InspectEvent {
    /// Monotonic per-session sequence.
    sequence: u64,
    /// Event content hash (hex).
    event_hash: String,
    /// Parent event hashes (hex).
    parent_hashes: Vec<String>,
    /// Event timestamp (ISO 8601 UTC).
    emitted_at: String,
    /// Kind-specific payload.
    kind: InspectEventKind,
}

/// Kind-specific event payload for `InspectEvent`.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum InspectEventKind {
    /// Session start payload.
    SessionStart {
        cwd_hash: String,
        config_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cwd_redacted_at: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        config_redacted_at: Option<SharedText>,
    },
    /// User turn payload.
    UserTurn {
        prompt_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt_redacted_at: Option<SharedText>,
    },
    /// Provider call payload.
    ProviderCall {
        provider_id: String,
        attempts: Vec<InspectAttempt>,
        stream_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_redacted_at: Option<SharedText>,
    },
    /// Tool call payload.
    ToolCall {
        tool_id: String,
        input_hash: String,
        output_hash: String,
        side_effects_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_redacted_at: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_redacted_at: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        side_effects_redacted_at: Option<SharedText>,
    },
    /// Retrieval call payload.
    RetrievalCall {
        index_id: String,
        query_hash: String,
        results_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        query_redacted_at: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        results_redacted_at: Option<SharedText>,
    },
    /// Permission gate payload.
    PermissionGate {
        policy_id: String,
        decision: String,
        context_hash: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        context_redacted_at: Option<SharedText>,
    },
    /// Assistant turn payload.
    AssistantTurn {
        message_hash: String,
        tool_calls_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        message_redacted_at: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_calls_redacted_at: Option<SharedText>,
    },
    /// Session end payload.
    SessionEnd {
        summary_hash: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_text: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_redacted: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_redaction_reason: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_original_hash: Option<SharedText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_original_size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        summary_redacted_at: Option<SharedText>,
    },
}

/// Provider attempt details for JSON inspect output.
#[derive(Debug, Serialize)]
struct InspectAttempt {
    /// 1-indexed attempt number.
    attempt_number: u32,
    /// Attempt status.
    status: String,
    /// Attempt start timestamp (ISO 8601 UTC).
    started_at: String,
    /// Attempt end timestamp (ISO 8601 UTC).
    ended_at: String,
    /// Request payload hash.
    request_hash: String,
    /// Response payload hash when present.
    response_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_text: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_redacted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_redaction_reason: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_original_hash: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_original_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_redacted_at: Option<SharedText>,
    /// Stream transcript hash when present.
    stream_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_text: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_redacted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_redaction_reason: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_original_hash: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_original_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_redacted_at: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_text: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_redacted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_redaction_reason: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_original_hash: Option<SharedText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_original_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_redacted_at: Option<SharedText>,
    /// Human-readable error message when present.
    error_message: Option<String>,
}

/// JSON shape emitted when inspect cannot read the session/journal.
#[derive(Debug, Serialize)]
pub(crate) struct InspectError {
    /// CLI crate version that produced this error.
    pub(crate) akmon_version: String,
    /// Stable infrastructure error category.
    pub(crate) category: String,
    /// Human-readable error description.
    pub(crate) error: String,
}

fn inspect_attempt_status_name(status: &akmon_journal::AttemptStatus) -> String {
    match status {
        akmon_journal::AttemptStatus::Success => "success".to_owned(),
        akmon_journal::AttemptStatus::RateLimited => "rate_limited".to_owned(),
        akmon_journal::AttemptStatus::NetworkError => "network_error".to_owned(),
        akmon_journal::AttemptStatus::ServerError => "server_error".to_owned(),
        akmon_journal::AttemptStatus::ClientError => "client_error".to_owned(),
        akmon_journal::AttemptStatus::Cancelled => "cancelled".to_owned(),
        akmon_journal::AttemptStatus::Other(other) => format!("other:{other}"),
    }
}

enum ContentClass {
    Text(String),
    Binary(usize),
    Empty,
}

pub(crate) enum ResolvedContentClass {
    Text(String, usize),
    Binary(usize),
    Empty,
    Sentinel(SentinelMarker, usize),
}

#[derive(Clone, Default)]
struct ResolvedContent {
    text: Option<SharedText>,
    size: Option<u64>,
    redacted: Option<bool>,
    redaction_reason: Option<SharedText>,
    original_hash: Option<SharedText>,
    original_size: Option<u64>,
    redacted_at: Option<SharedText>,
}

pub(crate) fn resolve_object<S: ObjectStore>(
    store: &S,
    hash: &akmon_journal::Hash,
) -> Option<Vec<u8>> {
    store
        .get(hash)
        .ok()
        .and_then(|bytes| bytes.map(|b| b.to_vec()))
}

fn classify_content(bytes: &[u8]) -> ContentClass {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.is_empty() => ContentClass::Text(text.to_owned()),
        Ok(_) => ContentClass::Empty,
        Err(_) => ContentClass::Binary(bytes.len()),
    }
}

pub(crate) fn classify_resolved(bytes: &[u8]) -> ResolvedContentClass {
    if let SentinelStatus::Redacted(marker) = sentinel_status(bytes) {
        return ResolvedContentClass::Sentinel(marker, bytes.len());
    }
    match classify_content(bytes) {
        ContentClass::Text(text) => ResolvedContentClass::Text(text, bytes.len()),
        ContentClass::Binary(size) => ResolvedContentClass::Binary(size),
        ContentClass::Empty => ResolvedContentClass::Empty,
    }
}

/// The contents that one event refers to. An event can name the same object many times, so each
/// object is read and kept only once.
struct Contents<'a, S> {
    store: &'a S,
    resolve: bool,
    seen: RefCell<HashMap<akmon_journal::Hash, ResolvedContent>>,
}

impl<S: ObjectStore> Contents<'_, S> {
    fn get(&self, hash: &akmon_journal::Hash) -> ResolvedContent {
        if !self.resolve {
            return ResolvedContent::default();
        }
        self.seen
            .borrow_mut()
            .entry(hash.clone())
            .or_insert_with(|| {
                resolve_object(self.store, hash)
                    .map(|bytes| resolved_content(&bytes))
                    .unwrap_or_default()
            })
            .clone()
    }
}

fn resolved_content(bytes: &[u8]) -> ResolvedContent {
    match classify_resolved(bytes) {
        ResolvedContentClass::Text(text, size) => ResolvedContent {
            text: Some(text.into()),
            size: Some(u64::try_from(size).unwrap_or(u64::MAX)),
            ..ResolvedContent::default()
        },
        ResolvedContentClass::Binary(size) => ResolvedContent {
            text: None,
            size: Some(u64::try_from(size).unwrap_or(u64::MAX)),
            ..ResolvedContent::default()
        },
        ResolvedContentClass::Empty => ResolvedContent {
            text: None,
            size: Some(0),
            ..ResolvedContent::default()
        },
        ResolvedContentClass::Sentinel(marker, size) => ResolvedContent {
            text: None,
            size: Some(u64::try_from(size).unwrap_or(u64::MAX)),
            redacted: Some(true),
            redaction_reason: Some(marker.reason.into()),
            original_hash: Some(marker.original_hash.into()),
            original_size: Some(marker.original_size),
            redacted_at: Some(marker.redacted_at.into()),
        },
    }
}

fn inspect_event_kind<S: ObjectStore>(
    kind: &akmon_journal::EventKind,
    contents: &Contents<'_, S>,
) -> InspectEventKind {
    match kind {
        akmon_journal::EventKind::SessionStart {
            cwd_hash,
            config_hash,
        } => {
            let cwd = contents.get(cwd_hash);
            let config = contents.get(config_hash);
            InspectEventKind::SessionStart {
                cwd_hash: cwd_hash.to_hex(),
                config_hash: config_hash.to_hex(),
                cwd_text: cwd.text,
                cwd_size: cwd.size,
                cwd_redacted: cwd.redacted,
                cwd_redaction_reason: cwd.redaction_reason,
                cwd_original_hash: cwd.original_hash,
                cwd_original_size: cwd.original_size,
                cwd_redacted_at: cwd.redacted_at,
                config_text: config.text,
                config_size: config.size,
                config_redacted: config.redacted,
                config_redaction_reason: config.redaction_reason,
                config_original_hash: config.original_hash,
                config_original_size: config.original_size,
                config_redacted_at: config.redacted_at,
            }
        }
        akmon_journal::EventKind::UserTurn { prompt_hash } => {
            let prompt = contents.get(prompt_hash);
            InspectEventKind::UserTurn {
                prompt_hash: prompt_hash.to_hex(),
                prompt_text: prompt.text,
                prompt_size: prompt.size,
                prompt_redacted: prompt.redacted,
                prompt_redaction_reason: prompt.redaction_reason,
                prompt_original_hash: prompt.original_hash,
                prompt_original_size: prompt.original_size,
                prompt_redacted_at: prompt.redacted_at,
            }
        }
        akmon_journal::EventKind::ProviderCall {
            provider_id,
            attempts,
            stream_hash,
        } => {
            let stream_resolved = stream_hash
                .as_ref()
                .map(|h| contents.get(h))
                .unwrap_or_default();
            InspectEventKind::ProviderCall {
                provider_id: provider_id.clone(),
                attempts: attempts
                    .iter()
                    .map(|attempt| {
                        let request = contents.get(&attempt.request_hash);
                        let response = attempt
                            .response_hash
                            .as_ref()
                            .map(|h| contents.get(h))
                            .unwrap_or_default();
                        let stream = attempt
                            .stream_hash
                            .as_ref()
                            .map(|h| contents.get(h))
                            .unwrap_or_default();
                        InspectAttempt {
                            attempt_number: attempt.attempt_number,
                            status: inspect_attempt_status_name(&attempt.status),
                            started_at: format_iso_utc(
                                attempt.started_at.unix_timestamp(),
                                attempt.started_at.nanosecond(),
                            ),
                            ended_at: format_iso_utc(
                                attempt.ended_at.unix_timestamp(),
                                attempt.ended_at.nanosecond(),
                            ),
                            request_hash: attempt.request_hash.to_hex(),
                            request_text: request.text,
                            request_size: request.size,
                            request_redacted: request.redacted,
                            request_redaction_reason: request.redaction_reason,
                            request_original_hash: request.original_hash,
                            request_original_size: request.original_size,
                            request_redacted_at: request.redacted_at,
                            response_hash: attempt
                                .response_hash
                                .as_ref()
                                .map(akmon_journal::Hash::to_hex),
                            response_text: response.text,
                            response_size: response.size,
                            response_redacted: response.redacted,
                            response_redaction_reason: response.redaction_reason,
                            response_original_hash: response.original_hash,
                            response_original_size: response.original_size,
                            response_redacted_at: response.redacted_at,
                            stream_hash: attempt
                                .stream_hash
                                .as_ref()
                                .map(akmon_journal::Hash::to_hex),
                            stream_text: stream.text,
                            stream_size: stream.size,
                            stream_redacted: stream.redacted,
                            stream_redaction_reason: stream.redaction_reason,
                            stream_original_hash: stream.original_hash,
                            stream_original_size: stream.original_size,
                            stream_redacted_at: stream.redacted_at,
                            error_message: attempt.error_message.clone(),
                        }
                    })
                    .collect(),
                stream_hash: stream_hash.as_ref().map(akmon_journal::Hash::to_hex),
                stream_text: stream_resolved.text,
                stream_size: stream_resolved.size,
                stream_redacted: stream_resolved.redacted,
                stream_redaction_reason: stream_resolved.redaction_reason,
                stream_original_hash: stream_resolved.original_hash,
                stream_original_size: stream_resolved.original_size,
                stream_redacted_at: stream_resolved.redacted_at,
            }
        }
        akmon_journal::EventKind::ToolCall {
            tool_id,
            input_hash,
            output_hash,
            side_effects_hash,
        } => {
            let input = contents.get(input_hash);
            let output = contents.get(output_hash);
            let side_effects = side_effects_hash
                .as_ref()
                .map(|h| contents.get(h))
                .unwrap_or_default();
            InspectEventKind::ToolCall {
                tool_id: tool_id.clone(),
                input_hash: input_hash.to_hex(),
                output_hash: output_hash.to_hex(),
                side_effects_hash: side_effects_hash.as_ref().map(akmon_journal::Hash::to_hex),
                input_text: input.text,
                input_size: input.size,
                input_redacted: input.redacted,
                input_redaction_reason: input.redaction_reason,
                input_original_hash: input.original_hash,
                input_original_size: input.original_size,
                input_redacted_at: input.redacted_at,
                output_text: output.text,
                output_size: output.size,
                output_redacted: output.redacted,
                output_redaction_reason: output.redaction_reason,
                output_original_hash: output.original_hash,
                output_original_size: output.original_size,
                output_redacted_at: output.redacted_at,
                side_effects_text: side_effects.text,
                side_effects_size: side_effects.size,
                side_effects_redacted: side_effects.redacted,
                side_effects_redaction_reason: side_effects.redaction_reason,
                side_effects_original_hash: side_effects.original_hash,
                side_effects_original_size: side_effects.original_size,
                side_effects_redacted_at: side_effects.redacted_at,
            }
        }
        akmon_journal::EventKind::RetrievalCall {
            index_id,
            query_hash,
            results_hash,
        } => {
            let query = contents.get(query_hash);
            let results = contents.get(results_hash);
            InspectEventKind::RetrievalCall {
                index_id: index_id.clone(),
                query_hash: query_hash.to_hex(),
                results_hash: results_hash.to_hex(),
                query_text: query.text,
                query_size: query.size,
                query_redacted: query.redacted,
                query_redaction_reason: query.redaction_reason,
                query_original_hash: query.original_hash,
                query_original_size: query.original_size,
                query_redacted_at: query.redacted_at,
                results_text: results.text,
                results_size: results.size,
                results_redacted: results.redacted,
                results_redaction_reason: results.redaction_reason,
                results_original_hash: results.original_hash,
                results_original_size: results.original_size,
                results_redacted_at: results.redacted_at,
            }
        }
        akmon_journal::EventKind::PermissionGate {
            policy_id,
            decision,
            context_hash,
        } => {
            let context = contents.get(context_hash);
            InspectEventKind::PermissionGate {
                policy_id: policy_id.clone(),
                decision: decision.clone(),
                context_hash: context_hash.to_hex(),
                context_text: context.text,
                context_size: context.size,
                context_redacted: context.redacted,
                context_redaction_reason: context.redaction_reason,
                context_original_hash: context.original_hash,
                context_original_size: context.original_size,
                context_redacted_at: context.redacted_at,
            }
        }
        akmon_journal::EventKind::AssistantTurn {
            message_hash,
            tool_calls_hash,
        } => {
            let message = contents.get(message_hash);
            let tool_calls = tool_calls_hash
                .as_ref()
                .map(|h| contents.get(h))
                .unwrap_or_default();
            InspectEventKind::AssistantTurn {
                message_hash: message_hash.to_hex(),
                tool_calls_hash: tool_calls_hash.as_ref().map(akmon_journal::Hash::to_hex),
                message_text: message.text,
                message_size: message.size,
                message_redacted: message.redacted,
                message_redaction_reason: message.redaction_reason,
                message_original_hash: message.original_hash,
                message_original_size: message.original_size,
                message_redacted_at: message.redacted_at,
                tool_calls_text: tool_calls.text,
                tool_calls_size: tool_calls.size,
                tool_calls_redacted: tool_calls.redacted,
                tool_calls_redaction_reason: tool_calls.redaction_reason,
                tool_calls_original_hash: tool_calls.original_hash,
                tool_calls_original_size: tool_calls.original_size,
                tool_calls_redacted_at: tool_calls.redacted_at,
            }
        }
        akmon_journal::EventKind::SessionEnd { summary_hash } => {
            let summary = summary_hash
                .as_ref()
                .map(|h| contents.get(h))
                .unwrap_or_default();
            InspectEventKind::SessionEnd {
                summary_hash: summary_hash.as_ref().map(akmon_journal::Hash::to_hex),
                summary_text: summary.text,
                summary_size: summary.size,
                summary_redacted: summary.redacted,
                summary_redaction_reason: summary.redaction_reason,
                summary_original_hash: summary.original_hash,
                summary_original_size: summary.original_size,
                summary_redacted_at: summary.redacted_at,
            }
        }
    }
}

/// Builds each event only when it is written, so that a long session does not fill the memory.
struct InspectEvents<'a, S> {
    store: &'a S,
    resolve: bool,
    history: &'a [(akmon_journal::Hash, akmon_journal::Event)],
}

impl<S: ObjectStore> Serialize for InspectEvents<'_, S> {
    fn serialize<T: Serializer>(&self, serializer: T) -> Result<T::Ok, T::Error> {
        serializer.collect_seq(self.history.iter().map(|(hash, event)| {
            let contents = Contents {
                store: self.store,
                resolve: self.resolve,
                seen: RefCell::default(),
            };
            InspectEvent {
                sequence: event.sequence,
                event_hash: hash.to_hex(),
                parent_hashes: event
                    .parents
                    .iter()
                    .map(akmon_journal::Hash::to_hex)
                    .collect(),
                emitted_at: format_iso_utc(
                    event.emitted_at.unix_timestamp(),
                    event.emitted_at.nanosecond(),
                ),
                kind: inspect_event_kind(&event.kind, &contents),
            }
        }))
    }
}

pub(crate) fn inspect_report_v1<'a, S: ObjectStore>(
    session_id: uuid::Uuid,
    journal_path: &Path,
    store: &'a S,
    resolve: bool,
    history: &'a [(akmon_journal::Hash, akmon_journal::Event)],
) -> InspectReportV1<impl Serialize + use<'a, S>> {
    let journal_path =
        dunce::canonicalize(journal_path).unwrap_or_else(|_| journal_path.to_path_buf());
    InspectReportV1 {
        akmon_version: env!("CARGO_PKG_VERSION").to_owned(),
        agef_version: akmon_journal::AGEF_SPEC_VERSION.to_owned(),
        session_id: session_id.to_string(),
        journal_path: journal_path.display().to_string(),
        events: InspectEvents {
            store,
            resolve,
            history,
        },
    }
}
