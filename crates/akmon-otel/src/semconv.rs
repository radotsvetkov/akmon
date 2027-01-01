//! OpenTelemetry GenAI semantic-conventions keys, event names and operation
//! values understood by the importer.
//!
//! The GenAI conventions lived in the core `open-telemetry/semantic-conventions`
//! repository up to v1.41 and moved to `open-telemetry/semantic-conventions-genai`
//! with v1.42, which has its own version line starting at v0.1.0 (still marked
//! Development). The importer understands the structured form introduced in core
//! v1.37 through the standalone v0.1.0 (attribute content, the
//! `gen_ai.client.inference.operation.details` event as a span event or a log
//! record, `gen_ai.evaluation.result`, external content references, MCP tool
//! calls and the current operation names), plus the legacy (<= v1.36)
//! message-event form.

use serde::{Deserialize, Serialize};

/// The newest GenAI semantic-conventions version this importer is tested
/// against: the standalone `semantic-conventions-genai` release v0.1.0. The
/// `genai-` prefix keeps it apart from the core conventions' version line, whose
/// structured GenAI form (v1.37 and later) is supported too.
///
/// This is the importer's *supported* version. What the producer actually
/// declared (its `schemaUrl`) is recorded separately as `source_semconv`.
pub const SEMCONV_VERSION: &str = "genai-0.1.0";

// --- Attribute keys (structured GenAI form) ---

/// `gen_ai.operation.name`.
pub const OPERATION_NAME: &str = "gen_ai.operation.name";
/// `gen_ai.provider.name`.
pub const PROVIDER_NAME: &str = "gen_ai.provider.name";
/// Deprecated `gen_ai.system` (legacy provider identity).
pub const SYSTEM_DEPRECATED: &str = "gen_ai.system";
/// `gen_ai.request.model`.
pub const REQUEST_MODEL: &str = "gen_ai.request.model";
/// `gen_ai.response.model`.
pub const RESPONSE_MODEL: &str = "gen_ai.response.model";
/// `gen_ai.response.id`.
pub const RESPONSE_ID: &str = "gen_ai.response.id";
/// `gen_ai.response.finish_reasons` (array).
pub const FINISH_REASONS: &str = "gen_ai.response.finish_reasons";
/// `gen_ai.usage.input_tokens`.
pub const USAGE_INPUT_TOKENS: &str = "gen_ai.usage.input_tokens";
/// `gen_ai.usage.output_tokens`.
pub const USAGE_OUTPUT_TOKENS: &str = "gen_ai.usage.output_tokens";
/// `gen_ai.usage.cache_read.input_tokens` (v1.40+).
pub const USAGE_CACHE_READ_INPUT_TOKENS: &str = "gen_ai.usage.cache_read.input_tokens";
/// `gen_ai.usage.cache_write.input_tokens` (GenAI v0.1.0).
pub const USAGE_CACHE_WRITE_INPUT_TOKENS: &str = "gen_ai.usage.cache_write.input_tokens";
/// `gen_ai.usage.cache_creation.input_tokens` (core v1.40+), renamed to
/// [`USAGE_CACHE_WRITE_INPUT_TOKENS`].
pub const USAGE_CACHE_CREATION_INPUT_TOKENS: &str = "gen_ai.usage.cache_creation.input_tokens";
/// `gen_ai.usage.reasoning.output_tokens` (v1.41+).
pub const USAGE_REASONING_OUTPUT_TOKENS: &str = "gen_ai.usage.reasoning.output_tokens";
/// `gen_ai.request.temperature`.
pub const REQUEST_TEMPERATURE: &str = "gen_ai.request.temperature";
/// `gen_ai.request.max_tokens`.
pub const REQUEST_MAX_TOKENS: &str = "gen_ai.request.max_tokens";
/// `gen_ai.request.stream` (v1.41+).
pub const REQUEST_STREAM: &str = "gen_ai.request.stream";
/// `gen_ai.output.type`.
pub const OUTPUT_TYPE: &str = "gen_ai.output.type";
/// `gen_ai.conversation.id`.
pub const CONVERSATION_ID: &str = "gen_ai.conversation.id";
/// `gen_ai.agent.name`.
pub const AGENT_NAME: &str = "gen_ai.agent.name";
/// `gen_ai.agent.id`.
pub const AGENT_ID: &str = "gen_ai.agent.id";
/// `gen_ai.agent.version` (v1.40+).
pub const AGENT_VERSION: &str = "gen_ai.agent.version";

// --- Opt-in content keys (often absent) ---

/// `gen_ai.system_instructions`.
pub const SYSTEM_INSTRUCTIONS: &str = "gen_ai.system_instructions";
/// `gen_ai.input.messages`.
pub const INPUT_MESSAGES: &str = "gen_ai.input.messages";
/// `gen_ai.output.messages`.
pub const OUTPUT_MESSAGES: &str = "gen_ai.output.messages";
/// `gen_ai.tool.call.arguments`.
pub const TOOL_CALL_ARGUMENTS: &str = "gen_ai.tool.call.arguments";
/// `gen_ai.tool.call.result`.
pub const TOOL_CALL_RESULT: &str = "gen_ai.tool.call.result";
/// `gen_ai.tool.definitions` (v1.38+, opt-in).
pub const TOOL_DEFINITIONS: &str = "gen_ai.tool.definitions";

/// The opt-in content attributes: sealed as content, never recorded as metadata.
pub const CONTENT_KEYS: [&str; 6] = [
    SYSTEM_INSTRUCTIONS,
    INPUT_MESSAGES,
    OUTPUT_MESSAGES,
    TOOL_CALL_ARGUMENTS,
    TOOL_CALL_RESULT,
    TOOL_DEFINITIONS,
];

// --- Tool keys ---

/// `gen_ai.tool.name`.
pub const TOOL_NAME: &str = "gen_ai.tool.name";
/// `gen_ai.tool.call.id`.
pub const TOOL_CALL_ID: &str = "gen_ai.tool.call.id";
/// `mcp.method.name`: the JSON-RPC method of an MCP span.
pub const MCP_METHOD_NAME: &str = "mcp.method.name";
/// The MCP method that executes a tool.
pub const MCP_TOOLS_CALL: &str = "tools/call";

// --- References to externally stored content ---

/// Suffix of an attribute holding the URI of externally stored content, for
/// example `gen_ai.input.messages_ref`.
pub const REF_SUFFIX: &str = "_ref";

// --- Error keys ---

/// `error.type` (OTLP semconv): present when the span recorded an error.
pub const ERROR_TYPE: &str = "error.type";
/// Generic OTel `exception` span event (records a failure).
pub const EVENT_EXCEPTION: &str = "exception";
/// `exception.type` attribute of an exception event.
pub const EXCEPTION_TYPE: &str = "exception.type";
/// `exception.message` attribute of an exception event.
pub const EXCEPTION_MESSAGE: &str = "exception.message";

// --- Current (non-legacy) GenAI event names ---

/// `gen_ai.client.inference.operation.details` (v1.37+): the event form of the
/// input/output messages and system instructions. Imported as content.
pub const EVENT_INFERENCE_DETAILS: &str = "gen_ai.client.inference.operation.details";

// --- Legacy (<= v1.36) span-event names ---
//
// These are the five supported legacy GenAI message-event forms. A span carrying
// these events (rather than the structured `gen_ai.input.messages` /
// `gen_ai.output.messages` attributes) is reduced to the same structured content.

/// Legacy `gen_ai.system.message` event (system instruction body).
pub const EVENT_SYSTEM_MESSAGE: &str = "gen_ai.system.message";
/// Legacy `gen_ai.user.message` event (user message body).
pub const EVENT_USER_MESSAGE: &str = "gen_ai.user.message";
/// Legacy `gen_ai.assistant.message` event (assistant message body).
pub const EVENT_ASSISTANT_MESSAGE: &str = "gen_ai.assistant.message";
/// Legacy `gen_ai.tool.message` event (tool result body).
pub const EVENT_TOOL_MESSAGE: &str = "gen_ai.tool.message";
/// Legacy `gen_ai.choice` event (model response choice body).
pub const EVENT_CHOICE: &str = "gen_ai.choice";

/// The five supported legacy GenAI message-event names.
pub const SUPPORTED_LEGACY_EVENTS: [&str; 5] = [
    EVENT_SYSTEM_MESSAGE,
    EVENT_USER_MESSAGE,
    EVENT_ASSISTANT_MESSAGE,
    EVENT_TOOL_MESSAGE,
    EVENT_CHOICE,
];

// --- Legacy (<= v1.36) event-body attribute keys ---

/// Legacy event-body `role` attribute.
pub const BODY_ROLE: &str = "role";
/// Legacy event-body `content` attribute.
pub const BODY_CONTENT: &str = "content";
/// Legacy event-body `id` attribute (tool call/result id).
pub const BODY_ID: &str = "id";
/// Legacy event-body `tool_calls` attribute (JSON array of OpenAI-style calls).
pub const BODY_TOOL_CALLS: &str = "tool_calls";
/// Legacy event-body `index` attribute (choice index).
pub const BODY_INDEX: &str = "index";
/// Legacy event-body `finish_reason` attribute (choice finish reason).
pub const BODY_FINISH_REASON: &str = "finish_reason";
/// Legacy event-body `message` attribute (a `gen_ai.choice` nested message JSON).
pub const BODY_MESSAGE: &str = "message";

/// Classification of a span event name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenAiEventClass {
    /// One of the five supported legacy (<= v1.36) message events.
    SupportedLegacy,
    /// A legacy-shaped message event (`gen_ai.<role>.message`) we cannot reduce.
    UnknownLegacy,
    /// The inference-details content event.
    InferenceDetails,
    /// A failure-recording event: `exception` or any `gen_ai.*.exception`, such as
    /// `gen_ai.client.inference.exception` or `gen_ai.execute_tool.exception`.
    Exception,
    /// Any other (current or future) non-legacy `gen_ai.*` event, for example
    /// `gen_ai.evaluation.result`: recorded as structural metadata.
    StructuralMetadata,
    /// Not a GenAI event at all.
    NotGenAi,
}

/// Classifies a span event name (OTEL-2).
///
/// Only legacy-*shaped* message events that are not among the five supported
/// forms are refused: the legacy convention named its message events
/// `gen_ai.<role>.message`, so an unknown `gen_ai.<x>.message` is an ambiguous
/// legacy message body we cannot reduce. Every other unknown `gen_ai.*` event is
/// treated as current-convention structural metadata and recorded, not refused.
#[must_use]
pub fn classify_event(name: &str) -> GenAiEventClass {
    if name == EVENT_EXCEPTION {
        return GenAiEventClass::Exception;
    }
    let Some(rest) = name.strip_prefix("gen_ai.") else {
        return GenAiEventClass::NotGenAi;
    };
    if rest.ends_with(".exception") {
        return GenAiEventClass::Exception;
    }
    if SUPPORTED_LEGACY_EVENTS.contains(&name) {
        return GenAiEventClass::SupportedLegacy;
    }
    if name == EVENT_INFERENCE_DETAILS {
        return GenAiEventClass::InferenceDetails;
    }
    let legacy_shaped = rest
        .strip_suffix(".message")
        .is_some_and(|role| !role.is_empty() && !role.contains('.'));
    if legacy_shaped {
        GenAiEventClass::UnknownLegacy
    } else {
        GenAiEventClass::StructuralMetadata
    }
}

/// The recognized GenAI operation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// `chat` / `generate_content` / `text_completion` / `realtime_inference`: a
    /// provider model call.
    ProviderCall,
    /// `fetch_response`: retrieval of an earlier response (a provider call with no
    /// input messages of its own).
    FetchResponse,
    /// `embeddings`: an embeddings request (mapped as a provider call).
    Embeddings,
    /// `execute_tool`: a tool execution.
    ExecuteTool,
    /// `create_agent`: agent lifecycle (structural only).
    CreateAgent,
    /// `invoke_agent`: an agent invocation (a candidate session root).
    InvokeAgent,
    /// `invoke_workflow`: a workflow invocation (a candidate session root).
    InvokeWorkflow,
    /// `invoke_runner`: a framework runner (structural only).
    InvokeRunner,
    /// `user_speech`: recording of user speech (structural only).
    UserSpeech,
    /// `retrieval`: a retrieval pipeline (recorded with its attributes).
    Retrieval,
    /// The `*_memory` / `*_memory_store` operations (recorded with attributes).
    Memory,
    /// `plan`: a planning phase (recorded with its attributes).
    Plan,
}

impl Operation {
    /// Maps a `gen_ai.operation.name` value to an [`Operation`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "chat" | "generate_content" | "text_completion" | "realtime_inference" => {
                Some(Self::ProviderCall)
            }
            "fetch_response" => Some(Self::FetchResponse),
            "embeddings" => Some(Self::Embeddings),
            "execute_tool" => Some(Self::ExecuteTool),
            "create_agent" => Some(Self::CreateAgent),
            "invoke_agent" => Some(Self::InvokeAgent),
            "invoke_workflow" => Some(Self::InvokeWorkflow),
            "invoke_runner" => Some(Self::InvokeRunner),
            "user_speech" => Some(Self::UserSpeech),
            "retrieval" => Some(Self::Retrieval),
            "search_memory"
            | "create_memory"
            | "update_memory"
            | "upsert_memory"
            | "delete_memory"
            | "create_memory_store"
            | "delete_memory_store" => Some(Self::Memory),
            "plan" => Some(Self::Plan),
            _ => None,
        }
    }

    /// True when this operation can serve as the synthetic session root.
    #[must_use]
    pub fn is_session_root(self) -> bool {
        matches!(self, Self::InvokeAgent | Self::InvokeWorkflow)
    }

    /// True when this operation produces an AGEF event (provider or tool call).
    #[must_use]
    pub fn emits_event(self) -> bool {
        matches!(
            self,
            Self::ProviderCall | Self::FetchResponse | Self::Embeddings | Self::ExecuteTool
        )
    }

    /// True when the span is recorded, with its attributes, as a structural entry
    /// of the config object. AGEF has no event kind for these operations, but what
    /// an agent retrieved, remembered or planned often explains what it did.
    #[must_use]
    pub fn is_structural_entry(self) -> bool {
        matches!(self, Self::Retrieval | Self::Memory | Self::Plan)
    }
}

/// Whether real message/tool content was captured for the session (OTEL-1).
///
/// The level is computed from what the importer actually *emitted*, slot by
/// slot. The content slots are exactly:
///
/// - per chat / text-completion / generate-content / realtime-inference provider
///   call: the **request** slot, real only when **input messages** were captured
///   (`gen_ai.input.messages` or its details-event / legacy equivalent) — captured
///   `gen_ai.system_instructions` alone do NOT make it real, because the
///   user/input side of the conversation is still missing; and the **response**
///   slot, real when output messages were captured;
/// - per `fetch_response` call: the **response** slot only;
/// - per tool call: the **input** slot (`gen_ai.tool.call.arguments`) and the
///   **output** slot (`gen_ai.tool.call.result`).
///
/// Embeddings calls emit a provider-call event but contribute NO slots (the
/// semantic conventions define no message content for embeddings). A message slot
/// is real only when its value is an array of messages of which at least one holds
/// content; a value cut off by an attribute length limit is not. A tool slot is
/// real when the attribute is present, including an explicit `{}` or `[]` (a tool
/// without parameters); missing, `null` and blank values, and JSON that was cut off,
/// are not. Content that is only referenced by a `gen_ai.*_ref` URI is never real.
///
/// `full` is lowered to `partial` when the trace itself shows that content is
/// missing: a span with an unrecognised operation carried content, system
/// instructions were cut off, or the producer dropped events or event attributes
/// of a call whose content came from message events, or content that differs from the
/// one sealed for its call did not fit into the config object. Content on agent and workflow
/// spans does not count either way; it usually repeats the child calls. A session
/// with no slots at all (for example embeddings only) is `structural`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureLevel {
    /// Every content slot of every emitted provider/tool call holds real content.
    Full,
    /// Some, but not all, content slots hold real content.
    Partial,
    /// No content slot holds real content (metadata only; content opt-in was off).
    Structural,
}

impl CaptureLevel {
    /// Lowercase string form used inside content objects.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Structural => "structural",
        }
    }

    /// Derives the level from the number of real-content slots out of all slots.
    #[must_use]
    pub fn from_slots(real: u64, total: u64) -> Self {
        if real == 0 {
            Self::Structural
        } else if real >= total {
            Self::Full
        } else {
            Self::Partial
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_classification() {
        assert_eq!(
            classify_event("gen_ai.user.message"),
            GenAiEventClass::SupportedLegacy
        );
        assert_eq!(
            classify_event("gen_ai.developer.message"),
            GenAiEventClass::UnknownLegacy
        );
        assert_eq!(
            classify_event("gen_ai.client.inference.operation.details"),
            GenAiEventClass::InferenceDetails
        );
        assert_eq!(
            classify_event("gen_ai.evaluation.result"),
            GenAiEventClass::StructuralMetadata
        );
        assert_eq!(
            classify_event("gen_ai.some_future.event"),
            GenAiEventClass::StructuralMetadata
        );
        assert_eq!(classify_event("exception"), GenAiEventClass::Exception);
        assert_eq!(
            classify_event("gen_ai.client.operation.exception"),
            GenAiEventClass::Exception
        );
        for name in [
            "gen_ai.client.inference.exception",
            "gen_ai.client.embeddings.exception",
            "gen_ai.client.fetch_response.exception",
            "gen_ai.execute_tool.exception",
        ] {
            assert_eq!(classify_event(name), GenAiEventClass::Exception, "{name}");
        }
        assert_eq!(classify_event("http.request"), GenAiEventClass::NotGenAi);
    }

    #[test]
    fn operation_names() {
        for name in [
            "chat",
            "text_completion",
            "generate_content",
            "realtime_inference",
        ] {
            assert_eq!(Operation::from_name(name), Some(Operation::ProviderCall));
        }
        assert_eq!(
            Operation::from_name("embeddings"),
            Some(Operation::Embeddings)
        );
        assert_eq!(
            Operation::from_name("execute_tool"),
            Some(Operation::ExecuteTool)
        );
        assert_eq!(
            Operation::from_name("invoke_agent"),
            Some(Operation::InvokeAgent)
        );
        assert_eq!(
            Operation::from_name("create_agent"),
            Some(Operation::CreateAgent)
        );
        assert_eq!(
            Operation::from_name("invoke_workflow"),
            Some(Operation::InvokeWorkflow)
        );
        assert_eq!(Operation::from_name("bogus"), None);
    }

    #[test]
    fn capture_from_slots() {
        assert_eq!(CaptureLevel::from_slots(0, 4), CaptureLevel::Structural);
        assert_eq!(CaptureLevel::from_slots(2, 4), CaptureLevel::Partial);
        assert_eq!(CaptureLevel::from_slots(4, 4), CaptureLevel::Full);
    }
}
