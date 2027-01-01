//! Journal encoding of completion streams, shared by every provider adapter,
//! [`crate::JournalingProvider`] and session replay.
//!
//! A successful attempt references a `stream_hash`: canonical CBOR of the ordered hashes of one
//! [`StreamChunkRecord`] per event. Replay decodes those records, plays the events back and hashes
//! them again, so recording and playback must agree on this encoding byte for byte. That is why it
//! has exactly one definition.

use serde::{Deserialize, Serialize};

use crate::{ModelError, ModelToolCall, StopReason, StreamEvent, UsageReport};

/// One recorded stream event.
///
/// Fields that do not apply to `kind` are omitted from the encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChunkRecord {
    /// Event kind: `provider_ready`, `status_hint`, `text_delta`, `done`, `usage_report` or `error`.
    pub kind: String,
    /// Provider label (`provider_ready`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Model id (`provider_ready`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Hint or error text (`status_hint`, `error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Assistant text (`text_delta`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Stop reason label (`done`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    /// Requested tool calls (`done`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ModelToolCall>>,
    /// Token usage (`usage_report`). Releases up to 3.0.0 recorded the event without its value, so
    /// this can be `None` in journals they wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageReport>,
}

impl StreamChunkRecord {
    fn empty(kind: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            provider: None,
            model: None,
            message: None,
            text: None,
            stop_reason: None,
            tool_calls: None,
            usage: None,
        }
    }

    /// Whether this is a `usage_report` whose token counts were not recorded.
    #[must_use]
    pub fn is_usage_without_value(&self) -> bool {
        self.kind == "usage_report" && self.usage.is_none()
    }

    /// The stream event this record describes, for playback.
    ///
    /// A `usage_report` without a recorded value plays back as zero usage, and an unknown `kind` as
    /// a [`StreamEvent::Error`].
    #[must_use]
    pub fn into_stream_event(self) -> StreamEvent {
        match self.kind.as_str() {
            "provider_ready" => StreamEvent::ProviderReady {
                provider: self.provider.unwrap_or_default(),
                model: self.model.unwrap_or_default(),
            },
            "status_hint" => StreamEvent::StatusHint {
                message: self.message.unwrap_or_default(),
            },
            "text_delta" => StreamEvent::TextDelta {
                text: self.text.unwrap_or_default(),
            },
            "done" => StreamEvent::Done {
                stop_reason: StopReason::from_record_label(self.stop_reason.as_deref()),
                tool_calls: self.tool_calls.unwrap_or_default(),
            },
            "usage_report" => StreamEvent::UsageReport(self.usage.unwrap_or(UsageReport {
                input_tokens: 0,
                output_tokens: 0,
                cache_creation_tokens: 0,
                cache_read_tokens: 0,
            })),
            "error" => StreamEvent::Error {
                error: ModelError::StreamInterrupted {
                    message: self
                        .message
                        .unwrap_or_else(|| "replayed stream error".to_owned()),
                },
            },
            _ => StreamEvent::Error {
                error: ModelError::StreamInterrupted {
                    message: format!("unknown replay stream chunk kind: {}", self.kind),
                },
            },
        }
    }
}

impl From<&StreamEvent> for StreamChunkRecord {
    fn from(event: &StreamEvent) -> Self {
        match event {
            StreamEvent::ProviderReady { provider, model } => Self {
                provider: Some(provider.clone()),
                model: Some(model.clone()),
                ..Self::empty("provider_ready")
            },
            StreamEvent::StatusHint { message } => Self {
                message: Some(message.clone()),
                ..Self::empty("status_hint")
            },
            StreamEvent::TextDelta { text } => Self {
                text: Some(text.clone()),
                ..Self::empty("text_delta")
            },
            StreamEvent::Done {
                stop_reason,
                tool_calls,
            } => Self {
                stop_reason: Some(stop_reason.record_label().to_owned()),
                tool_calls: Some(tool_calls.clone()),
                ..Self::empty("done")
            },
            StreamEvent::UsageReport(usage) => Self {
                usage: Some(usage.clone()),
                ..Self::empty("usage_report")
            },
            StreamEvent::Error { error } => Self {
                message: Some(error.to_string()),
                ..Self::empty("error")
            },
        }
    }
}

impl StopReason {
    /// Label used in journal records.
    #[must_use]
    pub fn record_label(&self) -> &'static str {
        match self {
            StopReason::EndTurn => "end_turn",
            StopReason::MaxTokens => "max_tokens",
            StopReason::ToolUse => "tool_use",
        }
    }

    /// Inverse of [`Self::record_label`]; a missing or unknown label is an ordinary end of turn.
    #[must_use]
    pub fn from_record_label(label: Option<&str>) -> Self {
        match label {
            Some("max_tokens") => StopReason::MaxTokens,
            Some("tool_use") => StopReason::ToolUse,
            _ => StopReason::EndTurn,
        }
    }
}

/// Complete model response assembled from a stream; canonical CBOR of it is the `response_hash`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseRecord {
    /// Concatenated assistant text.
    pub text: String,
    /// Tool calls carried by the final `done` event.
    pub tool_calls: Vec<ModelToolCall>,
    /// Stop reason label of the final `done` event, when one was seen.
    pub stop_reason: Option<String>,
}

impl ResponseRecord {
    /// Folds one stream event into the response.
    pub fn accumulate(&mut self, event: &StreamEvent) {
        match event {
            StreamEvent::TextDelta { text } => self.text.push_str(text),
            StreamEvent::Done {
                stop_reason,
                tool_calls,
            } => {
                self.stop_reason = Some(stop_reason.record_label().to_owned());
                self.tool_calls.clone_from(tool_calls);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events() -> Vec<StreamEvent> {
        vec![
            StreamEvent::ProviderReady {
                provider: "p".into(),
                model: "m".into(),
            },
            StreamEvent::StatusHint {
                message: "h".into(),
            },
            StreamEvent::TextDelta { text: "t".into() },
            StreamEvent::UsageReport(UsageReport {
                input_tokens: 11,
                output_tokens: 7,
                cache_creation_tokens: 3,
                cache_read_tokens: 2,
            }),
            StreamEvent::Done {
                stop_reason: StopReason::ToolUse,
                tool_calls: vec![ModelToolCall {
                    id: "1".into(),
                    name: "read_file".into(),
                    arguments: serde_json::json!({"path": "a"}),
                }],
            },
        ]
    }

    #[test]
    fn records_survive_encoding_and_playback_unchanged() {
        for event in events() {
            let record = StreamChunkRecord::from(&event);
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&record, &mut bytes).unwrap();
            let decoded: StreamChunkRecord = ciborium::de::from_reader(bytes.as_slice()).unwrap();
            assert_eq!(decoded, record);
            assert_eq!(decoded.into_stream_event(), event);
        }
    }

    /// The encoding is hashed into signed journals; a change to it breaks replay of existing ones.
    #[test]
    fn encoding_of_a_text_chunk_is_pinned() {
        let record = StreamChunkRecord::from(&StreamEvent::TextDelta { text: "hi".into() });
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&record, &mut bytes).unwrap();
        assert_eq!(
            hex::encode(bytes),
            "a2646b696e646a746578745f64656c74616474657874626869"
        );
    }

    #[test]
    fn usage_recorded_without_a_value_is_recognised() {
        let json = serde_json::json!({"kind": "usage_report"});
        let record: StreamChunkRecord = serde_json::from_value(json).unwrap();
        assert!(record.is_usage_without_value());
        assert!(!StreamChunkRecord::from(&events()[3]).is_usage_without_value());
    }
}
