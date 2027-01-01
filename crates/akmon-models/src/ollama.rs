//! [Ollama](https://ollama.com/) `/api/chat` backend.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::{Stream, StreamExt, ready};
use pin_project_lite::pin_project;
use reqwest::StatusCode;
use reqwest::header::HeaderMap;
use serde::Serialize;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::config::CompletionConfig;
use crate::error::ModelError;
use crate::message::{Message, MessageRole};
use crate::redact::SecretRedactor;
use crate::stream::{CompletionStream, ModelToolCall, StopReason, StreamEvent};
use crate::stream_record::{ResponseRecord, StreamChunkRecord};
use crate::tool_arguments::parse_tool_arguments;
use crate::tool_def::ToolDefinition;
use crate::{AttemptObserver, LlmProvider};
use crate::{infer_ollama_capability_hint, probe_ollama};
use akmon_journal::{AttemptRecord, AttemptStatus, Hash, HashAlgorithm};

/// JSON line from Ollama's NDJSON chat stream (or the single JSON body when `stream: false`).
#[derive(Debug, serde::Deserialize)]
struct OllamaChatLine {
    #[serde(default)]
    message: Option<OllamaMessageBody>,
    #[serde(default)]
    done: bool,
    #[serde(default)]
    done_reason: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<serde_json::Value>>,
}

#[derive(Debug, serde::Deserialize)]
struct OllamaMessageBody {
    #[serde(default)]
    content: String,
    #[serde(default)]
    tool_calls: Option<Vec<serde_json::Value>>,
}

/// One tool entry in the Ollama `/api/chat` `tools` array (OpenAI-style).
#[derive(Debug, Serialize)]
struct OllamaToolWire<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    function: OllamaFunctionWire<'a>,
}

#[derive(Debug, Serialize)]
struct OllamaFunctionWire<'a> {
    name: &'a str,
    description: &'a str,
    parameters: &'a serde_json::Value,
}

fn ollama_tools_from_config(config: &CompletionConfig) -> Vec<OllamaToolWire<'_>> {
    config
        .tools
        .iter()
        .map(|t: &ToolDefinition| OllamaToolWire {
            kind: "function",
            function: OllamaFunctionWire {
                name: t.name.as_str(),
                description: t.description.as_str(),
                parameters: &t.parameters,
            },
        })
        .collect()
}

/// Outgoing chat request body for `/api/chat`.
#[derive(Debug, Serialize)]
struct OllamaChatRequest<'a> {
    model: &'a str,
    messages: Vec<OllamaApiMessage<'a>>,
    stream: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<OllamaToolWire<'a>>,
    options: OllamaOptions,
}

#[derive(Debug, Serialize)]
struct OllamaOptions {
    temperature: f32,
    num_predict: i32,
}

#[derive(Debug, Serialize)]
struct OllamaApiMessage<'a> {
    role: &'a str,
    content: &'a str,
}

/// Cap on the line-reassembly buffer while waiting for a newline delimiter.
///
/// A legitimate NDJSON chat line stays far under this; a broken or hostile endpoint that never
/// sends a newline would otherwise grow the buffer without bound (a streaming
/// decompression-bomb: memory exhaustion instead of a hang).
const MAX_LINE_BUFFER_BYTES: usize = 64 * 1024 * 1024;

pin_project! {
    /// Incrementally splits a byte stream into newline-terminated UTF-8 lines.
    ///
    /// `S` is typically `reqwest`'s response body byte stream. The projection keeps
    /// `poll_next` correct when `S` is pinned.
    pub(crate) struct OllamaLineDemux<S> {
        #[pin]
        source: S,
        buffer: String,
        max_buffer_bytes: usize,
    }
}

impl<S> OllamaLineDemux<S> {
    /// Wraps `source` with an empty line buffer.
    pub(crate) fn new(source: S) -> Self {
        Self {
            source,
            buffer: String::new(),
            max_buffer_bytes: MAX_LINE_BUFFER_BYTES,
        }
    }

    /// Same as [`OllamaLineDemux::new`] but seeds `buffer` (e.g. after a partial read).
    pub(crate) fn with_buffer(source: S, buffer: String) -> Self {
        Self {
            source,
            buffer,
            max_buffer_bytes: MAX_LINE_BUFFER_BYTES,
        }
    }

    /// Same as [`OllamaLineDemux::new`] but with an explicit buffer cap, so the decompression-
    /// bomb guard can be tested with a tiny limit instead of a real 64MiB buffer.
    #[cfg(test)]
    pub(crate) fn with_capacity_cap(source: S, max_buffer_bytes: usize) -> Self {
        Self {
            source,
            buffer: String::new(),
            max_buffer_bytes,
        }
    }
}

impl<S> Stream for OllamaLineDemux<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Send,
{
    type Item = Result<String, ModelError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        loop {
            if let Some(pos) = this.buffer.find('\n') {
                let line = this.buffer[..pos].to_string();
                this.buffer.drain(..=pos);
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                return Poll::Ready(Some(Ok(trimmed.to_string())));
            }
            match ready!(this.source.as_mut().poll_next(cx)) {
                None => {
                    let rest = std::mem::take(this.buffer);
                    let trimmed = rest.trim();
                    if trimmed.is_empty() {
                        return Poll::Ready(None);
                    }
                    return Poll::Ready(Some(Ok(trimmed.to_string())));
                }
                Some(Err(e)) => {
                    return Poll::Ready(Some(Err(map_reqwest_stream_error(e))));
                }
                Some(Ok(bytes)) => {
                    this.buffer.push_str(&String::from_utf8_lossy(&bytes));
                    if this.buffer.len() > *this.max_buffer_bytes {
                        return Poll::Ready(Some(Err(ModelError::StreamInterrupted {
                            message: format!(
                                "line buffer exceeded {}MiB without a newline (malformed or hostile stream)",
                                *this.max_buffer_bytes / (1024 * 1024)
                            ),
                        })));
                    }
                }
            }
        }
    }
}

/// Talks to a single Ollama server and model id.
pub struct OllamaBackend {
    base_url: String,
    model: String,
    client: reqwest::Client,
    redactor: SecretRedactor,
    attempt_observer: Arc<RwLock<Option<Arc<dyn AttemptObserver>>>>,
    /// Advertised context size (approximate; Ollama does not always expose this per pull).
    context_window_tokens: usize,
}

impl Clone for OllamaBackend {
    fn clone(&self) -> Self {
        Self {
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            client: self.client.clone(),
            redactor: self.redactor.clone(),
            attempt_observer: Arc::clone(&self.attempt_observer),
            context_window_tokens: self.context_window_tokens,
        }
    }
}

impl OllamaBackend {
    /// Builds a backend for `base_url` (trailing `/` stripped) and `model`.
    pub fn new(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        let mut base_url = base_url.into();
        while base_url.ends_with('/') {
            base_url.pop();
        }
        let client = build_http_client();
        // The only credential Ollama can be configured with is a password in the URL.
        let password = reqwest::Url::parse(&base_url)
            .ok()
            .and_then(|url| url.password().map(str::to_owned));
        let redactor = SecretRedactor::new(password.as_deref());
        let model = model.into();
        let context_window_tokens =
            infer_ollama_capability_hint(&model, None).context_window_tokens_hint;
        Self {
            base_url,
            model,
            client,
            redactor,
            attempt_observer: Arc::new(RwLock::new(None)),
            context_window_tokens,
        }
    }

    /// Overrides the value returned by [`LlmProvider::context_window_tokens`].
    pub fn with_context_window_tokens(mut self, n: usize) -> Self {
        self.context_window_tokens = n;
        self
    }

    /// Exposes the configured API base (without trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Exposes the Ollama model tag.
    pub fn model(&self) -> &str {
        &self.model
    }

    fn chat_url(&self) -> String {
        format!("{base}/api/chat", base = self.base_url)
    }

    fn observer(&self) -> Option<Arc<dyn AttemptObserver>> {
        self.attempt_observer
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .map(|observer| self.redactor.observer(observer))
    }

    fn emit_attempt(&self, attempt: AttemptRecord) {
        if let Some(observer) = self.observer() {
            observer.record_attempt(attempt);
        }
    }

    fn map_messages(messages: &[Message]) -> Vec<OllamaApiMessage<'_>> {
        messages
            .iter()
            .map(|m| OllamaApiMessage {
                role: match m.role {
                    MessageRole::System => "system",
                    MessageRole::User => "user",
                    MessageRole::Assistant => "assistant",
                    MessageRole::Tool => "tool",
                },
                content: m.content.as_str(),
            })
            .collect()
    }
}

fn build_http_client() -> reqwest::Client {
    crate::http_client::build_http_client(5, 120).unwrap_or_else(|e| {
        panic!("ollama HTTP client: {e}");
    })
}

fn map_reqwest_send_error(e: reqwest::Error) -> ModelError {
    if e.is_connect() {
        return ModelError::BackendUnavailable {
            message: e.to_string(),
        };
    }
    if e.is_timeout() {
        return ModelError::FirstTokenTimeout;
    }
    ModelError::BackendUnavailable {
        message: e.to_string(),
    }
}

fn map_reqwest_stream_error(e: reqwest::Error) -> ModelError {
    ModelError::StreamInterrupted {
        message: e.to_string(),
    }
}

fn canonical_cbor_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, ModelError> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).map_err(|err| {
        ModelError::BackendUnavailable {
            message: format!("canonical cbor encode failed: {err}"),
        }
    })?;
    Ok(bytes)
}

fn sentinel_hash() -> Hash {
    Hash::from_bytes(HashAlgorithm::Sha256, [0_u8; 32])
}

fn map_model_error_to_attempt_status(err: &ModelError) -> AttemptStatus {
    match err {
        ModelError::RateLimited { .. } => AttemptStatus::RateLimited,
        ModelError::FirstTokenTimeout | ModelError::StreamInterrupted { .. } => {
            AttemptStatus::NetworkError
        }
        ModelError::BackendUnavailable { .. } => AttemptStatus::ServerError,
        ModelError::AuthError
        | ModelError::ContextWindowExceeded
        | ModelError::ModelNotFound { .. } => AttemptStatus::ClientError,
    }
}

fn map_status(status: StatusCode, body: &str, headers: &HeaderMap) -> ModelError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => ModelError::AuthError,
        StatusCode::TOO_MANY_REQUESTS => ModelError::RateLimited {
            retry_after_secs: headers
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok()),
        },
        StatusCode::BAD_REQUEST if body.to_lowercase().contains("context") => {
            ModelError::ContextWindowExceeded
        }
        _ => ModelError::BackendUnavailable {
            message: format!("HTTP {status}: {body}"),
        },
    }
}

/// Final stop reason given the merged tool-call list for this completion (streaming may put
/// `tool_calls` only on an earlier chunk while `done: true` arrives on a later line).
fn finalize_stop_reason(line: &OllamaChatLine, tool_calls: &[ModelToolCall]) -> StopReason {
    if line
        .done_reason
        .as_deref()
        .is_some_and(|r| r.eq_ignore_ascii_case("length"))
    {
        return StopReason::MaxTokens;
    }
    if !tool_calls.is_empty() {
        return StopReason::ToolUse;
    }
    StopReason::EndTurn
}

fn stop_reason_from_line(line: &OllamaChatLine) -> StopReason {
    let tool_calls = extract_tool_calls_from_line(line);
    finalize_stop_reason(line, &tool_calls)
}

fn parse_arguments_field(v: &serde_json::Value) -> serde_json::Value {
    match v.as_str() {
        Some(raw) => parse_tool_arguments(raw),
        None => v.clone(),
    }
}

/// Parses one wire tool call. Not every Ollama version sends an id; a missing one is
/// left empty until [`fill_missing_call_ids`].
fn parse_one_tool_call(v: &serde_json::Value) -> Option<ModelToolCall> {
    let id = v
        .get("id")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    let func = v.get("function")?;
    let name = func.get("name").and_then(|x| x.as_str())?.to_string();
    let arguments = func
        .get("arguments")
        .map(parse_arguments_field)
        .unwrap_or_else(|| serde_json::json!({}));
    Some(ModelToolCall {
        id,
        name,
        arguments,
    })
}

fn extract_tool_calls_from_line(line: &OllamaChatLine) -> Vec<ModelToolCall> {
    let mut out = Vec::new();
    let mut push_list = |list: &[serde_json::Value]| {
        for v in list {
            if let Some(c) = parse_one_tool_call(v) {
                out.push(c);
            }
        }
    };
    if let Some(list) = line.tool_calls.as_deref() {
        push_list(list);
    }
    if let Some(msg) = &line.message
        && let Some(list) = msg.tool_calls.as_deref()
    {
        push_list(list);
    }
    out
}

/// Adds the tool calls of one stream line to those of the lines before it.
///
/// Ollama may send each call of a reply on a line of its own. A call with a known id replaces the
/// earlier one, and a final line that repeats all earlier calls adds only what is new.
fn merge_tool_calls(pending: &mut Vec<ModelToolCall>, line: Vec<ModelToolCall>, done: bool) {
    if done && line.starts_with(pending) {
        *pending = line;
        return;
    }
    for call in line {
        match pending
            .iter_mut()
            .find(|p| !call.id.is_empty() && p.id == call.id)
        {
            Some(known) => *known = call,
            None => pending.push(call),
        }
    }
}

/// Gives every call without an id one derived from the request and the call itself.
///
/// The same reply to the same request always gets the same ids, and a later turn gets others,
/// because its request holds more messages.
fn fill_missing_call_ids(calls: &mut [ModelToolCall], messages: &[Message]) {
    for (index, call) in calls.iter_mut().enumerate() {
        if !call.id.is_empty() {
            continue;
        }
        let key = serde_json::json!([
            OllamaBackend::map_messages(messages),
            index,
            call.name,
            call.arguments
        ]);
        let digest = Sha256::digest(key.to_string().as_bytes());
        call.id = format!("call_{}", hex::encode(&digest[..12]));
    }
}

/// Reads until the first complete `\n`-terminated line or EOF, enforcing `deadline` for the
/// first body chunk(s). Returns the line and a demuxer for any remaining bytes.
async fn read_first_line_with_timeout<S>(
    mut stream: S,
    deadline: Duration,
) -> Result<(String, OllamaLineDemux<S>), ModelError>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    let mut buf = String::new();
    let outcome = tokio::time::timeout(deadline, async {
        loop {
            if let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim().to_string();
                buf.drain(..=pos);
                if line.is_empty() {
                    continue;
                }
                return Ok::<_, ModelError>((line, buf, stream));
            }
            match stream.next().await {
                None => {
                    return if buf.trim().is_empty() {
                        Err(ModelError::StreamInterrupted {
                            message: "empty response stream".into(),
                        })
                    } else {
                        Ok((buf.trim().to_string(), String::new(), stream))
                    };
                }
                Some(Err(e)) => return Err(map_reqwest_stream_error(e)),
                Some(Ok(bytes)) => {
                    buf.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
        }
    })
    .await;

    match outcome {
        Err(_) => Err(ModelError::FirstTokenTimeout),
        Ok(Err(e)) => Err(e),
        Ok(Ok((line, remainder, stream))) => {
            let demux = if remainder.is_empty() {
                OllamaLineDemux::new(stream)
            } else {
                OllamaLineDemux::with_buffer(stream, remainder)
            };
            Ok((line, demux))
        }
    }
}

/// Parses one NDJSON line into the stream events it carries, in order.
fn process_json_line(
    line: &str,
    messages: &[Message],
    pending_tool_calls: &mut Vec<ModelToolCall>,
    received_content: &mut bool,
    received_tool_calls: &mut bool,
    first_token: Option<&Arc<AtomicBool>>,
) -> Result<Vec<StreamEvent>, ModelError> {
    let mut events = Vec::new();
    let v: JsonValue = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => {
            let peek: String = line.chars().take(100).collect();
            tracing::debug!("Ollama: skipping unparseable line: {peek:?}");
            return Ok(events);
        }
    };
    if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
        let lower = err.to_lowercase();
        if lower.contains("context") || lower.contains("length") || lower.contains("token") {
            return Err(ModelError::ContextWindowExceeded);
        }
        return Err(ModelError::StreamInterrupted {
            message: err.to_string(),
        });
    }
    let parsed: OllamaChatLine = match serde_json::from_value(v) {
        Ok(p) => p,
        Err(_) => {
            let peek: String = line.chars().take(100).collect();
            tracing::debug!("Ollama: skipping line that is not a chat chunk: {peek:?}");
            return Ok(events);
        }
    };

    if let Some(msg) = &parsed.message
        && !msg.content.is_empty()
    {
        *received_content = true;
        events.push(StreamEvent::TextDelta {
            text: msg.content.clone(),
        });
    }

    let from_line = extract_tool_calls_from_line(&parsed);
    let has_tools = !from_line.is_empty();
    if has_tools {
        *received_tool_calls = true;
        merge_tool_calls(pending_tool_calls, from_line, parsed.done);
    }

    if parsed.done {
        let mut tool_calls = std::mem::take(pending_tool_calls);
        fill_missing_call_ids(&mut tool_calls, messages);
        let reason = finalize_stop_reason(&parsed, &tool_calls);
        events.push(StreamEvent::Done {
            stop_reason: reason,
            tool_calls,
        });
    }

    let content_hit = parsed
        .message
        .as_ref()
        .is_some_and(|m| !m.content.is_empty());
    if (content_hit || has_tools)
        && let Some(f) = first_token
    {
        f.store(true, Ordering::SeqCst);
    }

    Ok(events)
}

async fn ollama_model_missing_error(base_url: &str, model_name: &str) -> ModelError {
    let available = crate::fetch_ollama_models(base_url).await;
    let available_list = if available.is_empty() {
        "No models found. Run: ollama pull qwen2.5-coder:7b".to_string()
    } else {
        format!(
            "Available models:\n{}",
            available
                .iter()
                .map(|m| format!("  ollama run {}", m.name))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    ModelError::ModelNotFound {
        model: model_name.to_string(),
        hint: format!(
            "Model '{model_name}' not found in Ollama.\n\
To install it: ollama pull {model_name}\n\n\
If startup looks stuck: ollama ps\n\
To switch quickly in Akmon: /model qwen2.5-coder:7b\n\n\
{available_list}",
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OllamaRunMode {
    Streaming,
    Buffered,
}

fn status_hint_schedule_for_mode(mode: OllamaRunMode, model: &str) -> Vec<(Duration, String)> {
    let _ = mode;
    vec![
        (Duration::from_secs(3), format!("⟳ Loading {model}…")),
        (
            Duration::from_secs(10),
            "⟳ Loading model into RAM… first request is slow".into(),
        ),
        (
            Duration::from_secs(25),
            "⟳ Still loading… M-series loads to unified RAM, subsequent requests will be fast"
                .into(),
        ),
    ]
}

fn spawn_status_hint_scheduler(
    mode: OllamaRunMode,
    tx: mpsc::Sender<Result<StreamEvent, ModelError>>,
    model: String,
    first_token_received: Arc<AtomicBool>,
) {
    let schedule = status_hint_schedule_for_mode(mode, &model);
    tokio::spawn(async move {
        let mut elapsed = Duration::from_secs(0);
        for (target_delay, message) in schedule {
            let sleep_for = target_delay.saturating_sub(elapsed);
            tokio::time::sleep(sleep_for).await;
            elapsed = target_delay;
            if first_token_received.load(Ordering::SeqCst) {
                break;
            }
            let _ = tx.send(Ok(StreamEvent::StatusHint { message })).await;
        }
    });
}

fn idle_timeout_remediation_message(model: &str, idle_timeout_secs: u64) -> String {
    format!(
        "Ollama stream timeout: no response for {idle_timeout_secs} seconds (model={model}). \
Try: ollama ps; if unloaded run `ollama run {model}` first; or switch model with `/model qwen2.5-coder:7b`."
    )
}

fn no_output_remediation_message(
    context_window_hint_tokens: usize,
    tools_requested: bool,
) -> String {
    let tool_hint = if tools_requested {
        " If tools are required, pick a tool-capable local model (for example qwen2.5-coder:7b)."
    } else {
        ""
    };
    format!(
        "Model produced no output. This usually means cold-start stall or context overflow \
(hinted context window ~{context_window_hint_tokens} tokens). Try: /clear, then retry; check `ollama ps`; \
or switch models with `/model qwen2.5-coder:7b`.{tool_hint}"
    )
}

async fn run_streaming(
    backend: OllamaBackend,
    messages: Vec<Message>,
    config: CompletionConfig,
    tx: mpsc::Sender<Result<StreamEvent, ModelError>>,
) {
    let url = backend.chat_url();
    let tools = ollama_tools_from_config(&config);
    let req_body = OllamaChatRequest {
        model: backend.model.as_str(),
        messages: OllamaBackend::map_messages(&messages),
        stream: true,
        tools,
        options: OllamaOptions {
            temperature: config.temperature,
            num_predict: config.max_tokens.min(i32::MAX as u32) as i32,
        },
    };

    let observer = backend.observer();
    let started_at = time::OffsetDateTime::now_utc();
    let request_hash = if let Some(obs) = observer.as_ref() {
        let request_bytes = match canonical_cbor_bytes(&req_body) {
            Ok(bytes) => bytes,
            Err(err) => {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: AttemptStatus::Other(err.to_string()),
                    request_hash: sentinel_hash(),
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(err.to_string()),
                });
                let _ = tx.send(Err(err)).await;
                return;
            }
        };
        match obs.put_object(&request_bytes) {
            Ok(hash) => Some(hash),
            Err(err) => {
                let ended_at = time::OffsetDateTime::now_utc();
                let msg = format!("journal write failed: {err}");
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: AttemptStatus::Other(msg.clone()),
                    request_hash: sentinel_hash(),
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(msg.clone()),
                });
                let _ = tx
                    .send(Err(ModelError::BackendUnavailable { message: msg }))
                    .await;
                return;
            }
        }
    } else {
        None
    };

    let resp = match backend.client.post(&url).json(&req_body).send().await {
        Ok(r) => r,
        Err(e) => {
            let err = map_reqwest_send_error(e);
            if let Some(request_hash) = request_hash.clone() {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: map_model_error_to_attempt_status(&err),
                    request_hash,
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(err.to_string()),
                });
            }
            let _ = tx.send(Err(err)).await;
            return;
        }
    };

    let status = resp.status();
    let headers = resp.headers().clone();
    if !status.is_success() {
        let body = match resp.text().await {
            Ok(t) => t,
            Err(e) => {
                let err = ModelError::StreamInterrupted {
                    message: e.to_string(),
                };
                if let Some(request_hash) = request_hash.clone() {
                    let ended_at = time::OffsetDateTime::now_utc();
                    backend.emit_attempt(AttemptRecord {
                        attempt_number: 1,
                        started_at,
                        ended_at,
                        status: map_model_error_to_attempt_status(&err),
                        request_hash,
                        response_hash: None,
                        stream_hash: None,
                        error_message: Some(err.to_string()),
                    });
                }
                let _ = tx.send(Err(err)).await;
                return;
            }
        };
        if status == StatusCode::NOT_FOUND {
            let err =
                ollama_model_missing_error(backend.base_url.as_str(), backend.model.as_str()).await;
            if let Some(request_hash) = request_hash.clone() {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: map_model_error_to_attempt_status(&err),
                    request_hash,
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(err.to_string()),
                });
            }
            let _ = tx.send(Err(err)).await;
            return;
        }
        let err = map_status(status, &body, &headers);
        if let Some(request_hash) = request_hash.clone() {
            let ended_at = time::OffsetDateTime::now_utc();
            backend.emit_attempt(AttemptRecord {
                attempt_number: 1,
                started_at,
                ended_at,
                status: map_model_error_to_attempt_status(&err),
                request_hash,
                response_hash: None,
                stream_hash: None,
                error_message: Some(err.to_string()),
            });
        }
        let _ = tx.send(Err(err)).await;
        return;
    }

    let _ = tx
        .send(Ok(StreamEvent::ProviderReady {
            provider: "Ollama".into(),
            model: backend.model.clone(),
        }))
        .await;

    let probe = tokio::time::timeout(
        Duration::from_millis(1200),
        probe_ollama(backend.base_url.as_str()),
    )
    .await
    .ok();
    let capability_hint = infer_ollama_capability_hint(backend.model.as_str(), probe.as_ref());
    if !capability_hint.likely_tool_call_support && !config.tools.is_empty() {
        let _ = tx
            .send(Ok(StreamEvent::StatusHint {
                message: "⟳ This local model may ignore tool calls. If it stalls, switch to qwen2.5-coder:7b.".into(),
            }))
            .await;
    }

    let first_token_received = Arc::new(AtomicBool::new(false));
    spawn_status_hint_scheduler(
        OllamaRunMode::Streaming,
        tx.clone(),
        backend.model.clone(),
        Arc::clone(&first_token_received),
    );

    let byte_stream = resp.bytes_stream();
    let first_token_deadline_ms = config
        .first_token_deadline_ms
        .max(capability_hint.first_token_deadline_ms);
    let deadline = Duration::from_millis(first_token_deadline_ms);

    let (first_line, mut lines) = match read_first_line_with_timeout(byte_stream, deadline).await {
        Ok(x) => x,
        Err(ModelError::StreamInterrupted { message }) if message == "empty response stream" => {
            let _ = tx
                .send(Err(ModelError::StreamInterrupted {
                    message: no_output_remediation_message(
                        capability_hint.context_window_tokens_hint,
                        !config.tools.is_empty(),
                    ),
                }))
                .await;
            return;
        }
        Err(e) => {
            let _ = tx.send(Err(e)).await;
            return;
        }
    };

    // Sent only after the attempt is recorded: the journaling wrapper closes the provider call as
    // soon as it sees `Done`, and an attempt recorded later would be lost.
    let mut final_done: Option<StreamEvent> = None;
    let mut pending_tool_calls: Vec<ModelToolCall> = Vec::new();
    let mut received_content = false;
    let mut received_tool_calls = false;
    let mut chunk_hashes: Vec<Hash> = Vec::new();
    let mut response_synth = ResponseRecord::default();
    let mut first = true;
    loop {
        let line = if first {
            first = false;
            first_line.clone()
        } else {
            let idle_timeout = capability_hint.idle_stream_timeout_secs;
            match tokio::time::timeout(Duration::from_secs(idle_timeout), lines.next()).await {
                Err(_) => {
                    let err = ModelError::BackendUnavailable {
                        message: idle_timeout_remediation_message(
                            backend.model.as_str(),
                            idle_timeout,
                        ),
                    };
                    if let Some(request_hash) = request_hash.clone()
                        && let Some(obs) = observer.as_ref()
                    {
                        let ended_at = time::OffsetDateTime::now_utc();
                        let response_hash = canonical_cbor_bytes(&response_synth)
                            .ok()
                            .and_then(|bytes| obs.put_object(&bytes).ok());
                        let stream_hash = canonical_cbor_bytes(&chunk_hashes)
                            .ok()
                            .and_then(|bytes| obs.put_object(&bytes).ok());
                        backend.emit_attempt(AttemptRecord {
                            attempt_number: 1,
                            started_at,
                            ended_at,
                            status: map_model_error_to_attempt_status(&err),
                            request_hash,
                            response_hash,
                            stream_hash,
                            error_message: Some(err.to_string()),
                        });
                    }
                    let _ = tx.send(Err(err)).await;
                    return;
                }
                Ok(next) => match next {
                    None => break,
                    Some(Err(e)) => {
                        if let Some(request_hash) = request_hash.clone()
                            && let Some(obs) = observer.as_ref()
                        {
                            let ended_at = time::OffsetDateTime::now_utc();
                            let response_hash = canonical_cbor_bytes(&response_synth)
                                .ok()
                                .and_then(|bytes| obs.put_object(&bytes).ok());
                            let stream_hash = canonical_cbor_bytes(&chunk_hashes)
                                .ok()
                                .and_then(|bytes| obs.put_object(&bytes).ok());
                            backend.emit_attempt(AttemptRecord {
                                attempt_number: 1,
                                started_at,
                                ended_at,
                                status: map_model_error_to_attempt_status(&e),
                                request_hash,
                                response_hash,
                                stream_hash,
                                error_message: Some(e.to_string()),
                            });
                        }
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                    Some(Ok(line)) => line,
                },
            }
        };

        let events = match process_json_line(
            &line,
            &messages,
            &mut pending_tool_calls,
            &mut received_content,
            &mut received_tool_calls,
            Some(&first_token_received),
        ) {
            Ok(events) => events,
            Err(e) => {
                if let Some(request_hash) = request_hash.clone()
                    && let Some(obs) = observer.as_ref()
                {
                    let ended_at = time::OffsetDateTime::now_utc();
                    let response_hash = canonical_cbor_bytes(&response_synth)
                        .ok()
                        .and_then(|bytes| obs.put_object(&bytes).ok());
                    let stream_hash = canonical_cbor_bytes(&chunk_hashes)
                        .ok()
                        .and_then(|bytes| obs.put_object(&bytes).ok());
                    backend.emit_attempt(AttemptRecord {
                        attempt_number: 1,
                        started_at,
                        ended_at,
                        status: map_model_error_to_attempt_status(&e),
                        request_hash,
                        response_hash,
                        stream_hash,
                        error_message: Some(e.to_string()),
                    });
                }
                let _ = tx.send(Err(e)).await;
                return;
            }
        };

        for ev in events {
            if let Some(obs) = observer.as_ref()
                && let Ok(bytes) = canonical_cbor_bytes(&StreamChunkRecord::from(&ev))
                && let Ok(hash) = obs.put_object(&bytes)
            {
                chunk_hashes.push(hash);
            }
            response_synth.accumulate(&ev);
            if matches!(ev, StreamEvent::Done { .. }) {
                final_done = Some(ev);
                break;
            }
            if tx.send(Ok(ev)).await.is_err() {
                return;
            }
        }
        if final_done.is_some() {
            break;
        }
    }

    // A reply that ended with `done: true` is complete even when empty: models often have nothing to
    // add after their tool calls did the work.
    if final_done.is_none() && !received_content && !received_tool_calls {
        let err = ModelError::StreamInterrupted {
            message: no_output_remediation_message(
                capability_hint.context_window_tokens_hint,
                !config.tools.is_empty(),
            ),
        };
        if let Some(request_hash) = request_hash.clone()
            && observer.is_some()
        {
            let ended_at = time::OffsetDateTime::now_utc();
            backend.emit_attempt(AttemptRecord {
                attempt_number: 1,
                started_at,
                ended_at,
                status: map_model_error_to_attempt_status(&err),
                request_hash,
                response_hash: None,
                stream_hash: None,
                error_message: Some(err.to_string()),
            });
        }
        let _ = tx.send(Err(err)).await;
        return;
    }

    let done_ev = final_done.unwrap_or_else(|| {
        let done_ev = StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: vec![],
        };
        if let Some(obs) = observer.as_ref() {
            if let Ok(bytes) = canonical_cbor_bytes(&StreamChunkRecord::from(&done_ev))
                && let Ok(hash) = obs.put_object(&bytes)
            {
                chunk_hashes.push(hash);
            }
            response_synth.accumulate(&done_ev);
        }
        done_ev
    });

    if let Some(request_hash) = request_hash
        && let Some(obs) = observer.as_ref()
    {
        let ended_at = time::OffsetDateTime::now_utc();
        let response_hash = if response_synth.text.is_empty()
            && response_synth.tool_calls.is_empty()
            && response_synth.stop_reason.is_none()
        {
            None
        } else {
            match canonical_cbor_bytes(&response_synth).and_then(|bytes| {
                obs.put_object(&bytes)
                    .map_err(|e| ModelError::BackendUnavailable {
                        message: format!("journal write failed: {e}"),
                    })
            }) {
                Ok(hash) => Some(hash),
                Err(err) => {
                    backend.emit_attempt(AttemptRecord {
                        attempt_number: 1,
                        started_at,
                        ended_at,
                        status: AttemptStatus::Other(err.to_string()),
                        request_hash: sentinel_hash(),
                        response_hash: None,
                        stream_hash: None,
                        error_message: Some(err.to_string()),
                    });
                    let _ = tx.send(Ok(done_ev)).await;
                    return;
                }
            }
        };
        let stream_hash = if chunk_hashes.is_empty() {
            None
        } else {
            match canonical_cbor_bytes(&chunk_hashes).and_then(|bytes| {
                obs.put_object(&bytes)
                    .map_err(|e| ModelError::BackendUnavailable {
                        message: format!("journal write failed: {e}"),
                    })
            }) {
                Ok(hash) => Some(hash),
                Err(err) => {
                    backend.emit_attempt(AttemptRecord {
                        attempt_number: 1,
                        started_at,
                        ended_at,
                        status: AttemptStatus::Other(err.to_string()),
                        request_hash: sentinel_hash(),
                        response_hash: None,
                        stream_hash: None,
                        error_message: Some(err.to_string()),
                    });
                    let _ = tx.send(Ok(done_ev)).await;
                    return;
                }
            }
        };
        backend.emit_attempt(AttemptRecord {
            attempt_number: 1,
            started_at,
            ended_at,
            status: AttemptStatus::Success,
            request_hash,
            response_hash,
            stream_hash,
            error_message: None,
        });
    }
    let _ = tx.send(Ok(done_ev)).await;
}

async fn run_buffered(
    backend: OllamaBackend,
    messages: Vec<Message>,
    config: CompletionConfig,
    tx: mpsc::Sender<Result<StreamEvent, ModelError>>,
) {
    let url = backend.chat_url();
    let tools = ollama_tools_from_config(&config);
    let req_body = OllamaChatRequest {
        model: backend.model.as_str(),
        messages: OllamaBackend::map_messages(&messages),
        stream: false,
        tools,
        options: OllamaOptions {
            temperature: config.temperature,
            num_predict: config.max_tokens.min(i32::MAX as u32) as i32,
        },
    };
    let observer = backend.observer();
    let started_at = time::OffsetDateTime::now_utc();
    let request_hash = if let Some(obs) = observer.as_ref() {
        let request_bytes = match canonical_cbor_bytes(&req_body) {
            Ok(bytes) => bytes,
            Err(err) => {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: AttemptStatus::Other(err.to_string()),
                    request_hash: sentinel_hash(),
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(err.to_string()),
                });
                let _ = tx.send(Err(err)).await;
                return;
            }
        };
        match obs.put_object(&request_bytes) {
            Ok(hash) => Some(hash),
            Err(err) => {
                let ended_at = time::OffsetDateTime::now_utc();
                let msg = format!("journal write failed: {err}");
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: AttemptStatus::Other(msg.clone()),
                    request_hash: sentinel_hash(),
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(msg.clone()),
                });
                let _ = tx
                    .send(Err(ModelError::BackendUnavailable { message: msg }))
                    .await;
                return;
            }
        }
    } else {
        None
    };

    let probe = tokio::time::timeout(
        Duration::from_millis(1200),
        probe_ollama(backend.base_url.as_str()),
    )
    .await
    .ok();
    let capability_hint = infer_ollama_capability_hint(backend.model.as_str(), probe.as_ref());
    let first_token_deadline_ms = config
        .first_token_deadline_ms
        .max(capability_hint.first_token_deadline_ms);
    let deadline = Duration::from_millis(first_token_deadline_ms);

    let first_token_received = Arc::new(AtomicBool::new(false));
    if !capability_hint.likely_tool_call_support && !config.tools.is_empty() {
        let _ = tx
            .send(Ok(StreamEvent::StatusHint {
                message: "⟳ This local model may ignore tool calls. If it stalls, switch to qwen2.5-coder:7b.".into(),
            }))
            .await;
    }
    spawn_status_hint_scheduler(
        OllamaRunMode::Buffered,
        tx.clone(),
        backend.model.clone(),
        Arc::clone(&first_token_received),
    );

    let tx_ok = tx.clone();
    let collect = async {
        let resp = backend
            .client
            .post(&url)
            .json(&req_body)
            .send()
            .await
            .map_err(map_reqwest_send_error)?;

        let status = resp.status();
        let headers = resp.headers().clone();
        if !status.is_success() {
            let body = resp
                .text()
                .await
                .map_err(|e| ModelError::StreamInterrupted {
                    message: e.to_string(),
                })?;
            if status == StatusCode::NOT_FOUND {
                return Err(ollama_model_missing_error(
                    backend.base_url.as_str(),
                    backend.model.as_str(),
                )
                .await);
            }
            return Err(map_status(status, &body, &headers));
        }

        let _ = tx_ok
            .send(Ok(StreamEvent::ProviderReady {
                provider: "Ollama".into(),
                model: backend.model.clone(),
            }))
            .await;

        resp.text()
            .await
            .map_err(|e| ModelError::StreamInterrupted {
                message: e.to_string(),
            })
    };

    let text = match tokio::time::timeout(deadline, collect).await {
        Err(_) => {
            let err = ModelError::FirstTokenTimeout;
            if let Some(request_hash) = request_hash.clone() {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: map_model_error_to_attempt_status(&err),
                    request_hash,
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(err.to_string()),
                });
            }
            let _ = tx.send(Err(err)).await;
            return;
        }
        Ok(Err(e)) => {
            if let Some(request_hash) = request_hash.clone() {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: map_model_error_to_attempt_status(&e),
                    request_hash,
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(e.to_string()),
                });
            }
            let _ = tx.send(Err(e)).await;
            return;
        }
        Ok(Ok(t)) => {
            first_token_received.store(true, Ordering::SeqCst);
            t
        }
    };

    let v: JsonValue = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            let err = ModelError::StreamInterrupted {
                message: format!("invalid JSON body: {e}"),
            };
            if let Some(request_hash) = request_hash.clone() {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: map_model_error_to_attempt_status(&err),
                    request_hash,
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(err.to_string()),
                });
            }
            let _ = tx.send(Err(err)).await;
            return;
        }
    };
    if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
        let lower = err.to_lowercase();
        if lower.contains("context") || lower.contains("length") || lower.contains("token") {
            let err = ModelError::ContextWindowExceeded;
            if let Some(request_hash) = request_hash.clone() {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: map_model_error_to_attempt_status(&err),
                    request_hash,
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(err.to_string()),
                });
            }
            let _ = tx.send(Err(err)).await;
            return;
        }
        let e = ModelError::StreamInterrupted {
            message: err.to_string(),
        };
        if let Some(request_hash) = request_hash.clone() {
            let ended_at = time::OffsetDateTime::now_utc();
            backend.emit_attempt(AttemptRecord {
                attempt_number: 1,
                started_at,
                ended_at,
                status: map_model_error_to_attempt_status(&e),
                request_hash,
                response_hash: None,
                stream_hash: None,
                error_message: Some(e.to_string()),
            });
        }
        let _ = tx.send(Err(e)).await;
        return;
    }
    let parsed: OllamaChatLine = match serde_json::from_value(v) {
        Ok(v) => v,
        Err(e) => {
            let err = ModelError::StreamInterrupted {
                message: format!("invalid chat response JSON: {e}"),
            };
            if let Some(request_hash) = request_hash.clone() {
                let ended_at = time::OffsetDateTime::now_utc();
                backend.emit_attempt(AttemptRecord {
                    attempt_number: 1,
                    started_at,
                    ended_at,
                    status: map_model_error_to_attempt_status(&err),
                    request_hash,
                    response_hash: None,
                    stream_hash: None,
                    error_message: Some(err.to_string()),
                });
            }
            let _ = tx.send(Err(err)).await;
            return;
        }
    };

    let mut received_content = false;
    if let Some(ref msg) = parsed.message
        && !msg.content.is_empty()
    {
        received_content = true;
        let _ = tx
            .send(Ok(StreamEvent::TextDelta {
                text: msg.content.clone(),
            }))
            .await;
    }

    let reason = stop_reason_from_line(&parsed);
    let mut tool_calls = extract_tool_calls_from_line(&parsed);
    fill_missing_call_ids(&mut tool_calls, &messages);
    let received_tool_calls = !tool_calls.is_empty();
    // As in `run_streaming`: `done: true` with an empty message is a complete reply.
    if !parsed.done && !received_content && !received_tool_calls {
        let err = ModelError::StreamInterrupted {
            message: no_output_remediation_message(
                capability_hint.context_window_tokens_hint,
                !config.tools.is_empty(),
            ),
        };
        if let Some(request_hash) = request_hash.clone() {
            let ended_at = time::OffsetDateTime::now_utc();
            backend.emit_attempt(AttemptRecord {
                attempt_number: 1,
                started_at,
                ended_at,
                status: map_model_error_to_attempt_status(&err),
                request_hash,
                response_hash: None,
                stream_hash: None,
                error_message: Some(err.to_string()),
            });
        }
        let _ = tx.send(Err(err)).await;
        return;
    }
    let mut chunk_hashes: Vec<Hash> = Vec::new();
    let mut synth = ResponseRecord::default();
    if let Some(msg) = parsed.message.as_ref()
        && !msg.content.is_empty()
    {
        let ev = StreamEvent::TextDelta {
            text: msg.content.clone(),
        };
        if let Some(obs) = observer.as_ref()
            && let Ok(bytes) = canonical_cbor_bytes(&StreamChunkRecord::from(&ev))
            && let Ok(hash) = obs.put_object(&bytes)
        {
            chunk_hashes.push(hash);
        }
        synth.accumulate(&ev);
    }
    let done_ev = StreamEvent::Done {
        stop_reason: reason,
        tool_calls,
    };
    if let Some(obs) = observer.as_ref()
        && let Ok(bytes) = canonical_cbor_bytes(&StreamChunkRecord::from(&done_ev))
        && let Ok(hash) = obs.put_object(&bytes)
    {
        chunk_hashes.push(hash);
    }
    synth.accumulate(&done_ev);

    if let Some(request_hash) = request_hash
        && let Some(obs) = observer.as_ref()
    {
        let ended_at = time::OffsetDateTime::now_utc();
        let response_hash = if synth.text.is_empty()
            && synth.tool_calls.is_empty()
            && synth.stop_reason.is_none()
        {
            None
        } else if let Ok(bytes) = canonical_cbor_bytes(&synth) {
            obs.put_object(&bytes).ok()
        } else {
            None
        };
        let stream_hash = if chunk_hashes.is_empty() {
            None
        } else if let Ok(bytes) = canonical_cbor_bytes(&chunk_hashes) {
            obs.put_object(&bytes).ok()
        } else {
            None
        };
        backend.emit_attempt(AttemptRecord {
            attempt_number: 1,
            started_at,
            ended_at,
            status: AttemptStatus::Success,
            request_hash,
            response_hash,
            stream_hash,
            error_message: None,
        });
    }
    let _ = tx.send(Ok(done_ev)).await;
}

#[async_trait]
impl LlmProvider for OllamaBackend {
    fn name(&self) -> &str {
        "ollama"
    }

    fn context_window_tokens(&self) -> usize {
        self.context_window_tokens
    }

    fn completion_model_id(&self) -> &str {
        self.model.as_str()
    }

    fn set_attempt_observer(&self, observer: Arc<dyn AttemptObserver>) {
        *self
            .attempt_observer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(observer);
    }

    async fn complete(
        &self,
        messages: &[Message],
        config: &CompletionConfig,
    ) -> Result<CompletionStream, ModelError> {
        let (tx, rx) = mpsc::channel::<Result<StreamEvent, ModelError>>(64);
        let redactor = self.redactor.clone();
        let backend = self.clone();
        let messages_vec: Vec<Message> = messages.to_vec();
        let cfg = config.clone();

        if config.stream {
            tokio::spawn(run_streaming(backend, messages_vec, cfg, tx));
        } else {
            tokio::spawn(run_buffered(backend, messages_vec, cfg, tx));
        }

        Ok(redactor.stream(rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journaling::JournalingProvider;
    use akmon_journal::{
        EventKind, HashAlgorithm, MemoryObjectStore, MemorySessionGraph, ObjectStore, SessionGraph,
    };
    use futures::StreamExt;
    use futures::stream;
    use mockito::Server;
    use std::sync::Mutex;

    #[test]
    fn new_trims_slash_and_stores_fields() {
        let b = OllamaBackend::new("http://127.0.0.1:11434///", "llama3.2");
        assert_eq!(b.base_url(), "http://127.0.0.1:11434");
        assert_eq!(b.model(), "llama3.2");
    }

    /// A stream that never sends a newline is rejected once the buffer crosses the cap, instead
    /// of growing without bound: the decompression-bomb guard for NDJSON line reassembly.
    #[tokio::test]
    async fn line_buffer_exceeding_cap_is_rejected() {
        let chunks: Vec<Result<Bytes, reqwest::Error>> =
            (0..4).map(|_| Ok(Bytes::from(vec![b'x'; 32]))).collect();
        let mut demux = OllamaLineDemux::with_capacity_cap(stream::iter(chunks), 64);
        let result = demux.next().await;
        assert!(
            matches!(&result, Some(Err(ModelError::StreamInterrupted { message })) if message.contains("exceeded")),
            "expected a cap-exceeded error, got {result:?}"
        );
    }

    #[test]
    fn status_hint_schedule_is_shared_for_stream_and_buffered() {
        let stream = status_hint_schedule_for_mode(OllamaRunMode::Streaming, "qwen2.5-coder:7b");
        let buffered = status_hint_schedule_for_mode(OllamaRunMode::Buffered, "qwen2.5-coder:7b");
        assert_eq!(stream, buffered);
        assert_eq!(stream.len(), 3);
    }

    #[tokio::test]
    async fn first_token_timeout_returns_expected_error_and_message() {
        let pending = stream::pending::<Result<Bytes, reqwest::Error>>();
        let err = match read_first_line_with_timeout(pending, Duration::from_millis(5)).await {
            Ok(_) => panic!("timeout expected"),
            Err(e) => e,
        };
        assert!(matches!(err, ModelError::FirstTokenTimeout));
        assert!(err.to_string().contains("first token deadline exceeded"));
    }

    #[test]
    fn no_output_remediation_contains_actionable_steps() {
        let msg = no_output_remediation_message(8192, true);
        assert!(msg.contains("/clear"));
        assert!(msg.contains("ollama ps"));
        assert!(msg.contains("/model"));
        assert!(msg.contains("tool-capable"));
    }

    #[tokio::test]
    async fn t_ollama_publishes_attempt_record_with_full_hashes() {
        let mut server = Server::new_async().await;
        let stream_body = concat!(
            "{\"message\":{\"role\":\"assistant\",\"content\":\"one\"},\"done\":false}\n",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"two\"},\"done\":false}\n",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"three\"},\"done\":true,\"done_reason\":\"stop\"}\n"
        );
        let _mock = server
            .mock("POST", "/api/chat")
            .with_status(200)
            .with_header("content-type", "application/x-ndjson")
            .with_body(stream_body)
            .create_async()
            .await;

        let backend = OllamaBackend::new(server.url(), "llama3.2");
        let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
        let mut graph = MemorySessionGraph::open_new(Arc::clone(&store), uuid::Uuid::new_v4());
        let cwd_hash = store.put(b"cwd").expect("cwd hash");
        let config_hash = store.put(b"cfg").expect("cfg hash");
        graph
            .append(EventKind::SessionStart {
                cwd_hash,
                config_hash,
            })
            .expect("session start");
        let graph = Arc::new(Mutex::new(graph));
        let wrapped = JournalingProvider::new(
            backend,
            "ollama".to_owned(),
            Arc::clone(&store),
            Arc::clone(&graph),
        );

        let messages = vec![Message {
            role: MessageRole::User,
            content: "hello".to_owned(),
        }];
        let cfg = CompletionConfig::default();
        let mut stream = wrapped.complete(&messages, &cfg).await.expect("complete");
        while let Some(item) = stream.next().await {
            item.expect("stream item");
        }

        let history = graph
            .lock()
            .expect("graph lock")
            .history()
            .expect("history");
        let provider_call = history
            .iter()
            .find_map(|(_, event)| match &event.kind {
                EventKind::ProviderCall {
                    provider_id,
                    attempts,
                    stream_hash,
                } => Some((provider_id.clone(), attempts.clone(), stream_hash.clone())),
                _ => None,
            })
            .expect("provider call");
        assert_eq!(provider_call.1.len(), 1);
        let attempt = &provider_call.1[0];
        assert_eq!(attempt.attempt_number, 1);
        assert_eq!(attempt.status, AttemptStatus::Success);
        assert!(attempt.response_hash.is_some());
        assert!(attempt.stream_hash.is_some());
        assert!(
            store
                .contains(&attempt.request_hash)
                .expect("request in store")
        );
        assert!(
            store
                .contains(attempt.response_hash.as_ref().expect("response hash"))
                .expect("response in store")
        );
        assert!(
            store
                .contains(attempt.stream_hash.as_ref().expect("stream hash"))
                .expect("stream in store")
        );
        assert_eq!(provider_call.2, attempt.stream_hash);
    }

    fn user(content: &str) -> Message {
        Message {
            role: MessageRole::User,
            content: content.to_owned(),
        }
    }

    /// Runs one journaled completion against `body`; returns the tool calls of the final event and
    /// those in the recorded response.
    async fn journaled_tool_calls(
        body: &str,
        stream: bool,
        messages: &[Message],
    ) -> (Vec<ModelToolCall>, Vec<ModelToolCall>) {
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("POST", "/api/chat")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;
        let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
        let mut graph = MemorySessionGraph::open_new(Arc::clone(&store), uuid::Uuid::new_v4());
        let hash = store.put(b"x").expect("put");
        graph
            .append(EventKind::SessionStart {
                cwd_hash: hash.clone(),
                config_hash: hash,
            })
            .expect("session start");
        let graph = Arc::new(Mutex::new(graph));
        let wrapped = JournalingProvider::new(
            OllamaBackend::new(server.url(), "llama3.2"),
            "ollama".to_owned(),
            Arc::clone(&store),
            Arc::clone(&graph),
        );
        let config = CompletionConfig {
            stream,
            ..CompletionConfig::default()
        };
        let mut events = wrapped.complete(messages, &config).await.expect("complete");
        let mut sent = None;
        while let Some(event) = events.next().await {
            if let StreamEvent::Done {
                stop_reason,
                tool_calls,
            } = event.expect("event")
            {
                assert_eq!(stop_reason, StopReason::ToolUse);
                sent = Some(tool_calls);
            }
        }
        let history = graph.lock().expect("graph").history().expect("history");
        let response = history
            .iter()
            .find_map(|(_, event)| match &event.kind {
                EventKind::ProviderCall { attempts, .. } => attempts[0].response_hash.clone(),
                _ => None,
            })
            .expect("recorded response");
        let bytes = store.get(&response).expect("store").expect("object");
        let record: ResponseRecord = ciborium::de::from_reader(bytes.as_ref()).expect("record");
        (sent.expect("done"), record.tool_calls)
    }

    #[tokio::test]
    async fn tool_calls_without_an_id_are_kept_and_recorded_with_a_stable_one() {
        // Two calls on lines of their own, as Ollama streams them; the second repeats the first.
        let call = r#"{"function":{"name":"read_file","arguments":{"path":"a"}}}"#;
        let line = |calls: &str, done: bool| {
            format!(
                r#"{{"message":{{"role":"assistant","content":"","tool_calls":[{calls}]}},"done":{done}}}"#
            )
        };
        let streamed = format!(
            "{}\n{}\n{}\n",
            line(call, false),
            line(call, false),
            line("", true)
        );
        let buffered = line(&format!("{call},{call}"), true);
        let first_turn = [user("read a")];
        let (sent, recorded) = journaled_tool_calls(&streamed, true, &first_turn).await;
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert!(sent.iter().all(|c| c.name == "read_file"));
        assert!(sent.iter().all(|c| c.id.starts_with("call_")), "{sent:?}");
        assert_ne!(sent[0].id, sent[1].id);
        assert_eq!(recorded, sent, "the record holds the ids that were used");

        let (again, _) = journaled_tool_calls(&streamed, true, &first_turn).await;
        assert_eq!(again, sent);
        let (not_streamed, recorded) = journaled_tool_calls(&buffered, false, &first_turn).await;
        assert_eq!(not_streamed, sent);
        assert_eq!(recorded, sent);

        let second_turn = [user("read a"), user("read a again")];
        let (later, _) = journaled_tool_calls(&streamed, true, &second_turn).await;
        assert_ne!(later[0].id, sent[0].id, "ids do not repeat in a later turn");
    }

    #[test]
    fn tool_calls_of_several_lines_are_merged() {
        let call = |id: &str, name: &str| ModelToolCall {
            id: id.into(),
            name: name.into(),
            arguments: serde_json::json!({}),
        };
        let (a, b, c) = (call("1", "a"), call("2", "b"), call("", "c"));
        let merged = |lines: &[(&[&ModelToolCall], bool)]| {
            let mut pending = Vec::new();
            for (calls, done) in lines {
                let calls = calls.iter().map(|c| (*c).clone()).collect();
                merge_tool_calls(&mut pending, calls, *done);
            }
            pending
        };
        let all = vec![a.clone(), b.clone(), c.clone()];
        assert_eq!(
            merged(&[(&[&a], false), (&[&b, &c], false), (&[], true)]),
            all
        );
        // A cumulative line, and a final line that repeats everything, add nothing twice.
        assert_eq!(merged(&[(&[&a], false), (&[&a, &b, &c], false)]), all);
        assert_eq!(
            merged(&[(&[&a, &b, &c], false), (&[&a, &b, &c], true)]),
            all
        );
    }
}
