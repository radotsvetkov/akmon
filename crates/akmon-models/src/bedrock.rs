//! Amazon Bedrock Runtime `InvokeModelWithResponseStream` (Claude Messages API payload) with SigV4.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::RwLock;
use std::time::Duration;

use akmon_core::Secret;
use async_trait::async_trait;
use base64::Engine;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use hmac::{Hmac, Mac};
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::anthropic::{
    ToolAccum, apply_anthropic_sse_json, build_bedrock_anthropic_invoke_json, collect_tool_calls,
};
use crate::config::CompletionConfig;
use crate::error::ModelError;
use crate::message::Message;
use crate::openai_compat::infer_context_window_tokens;
use crate::redact::SecretRedactor;
use crate::stream::{CompletionStream, ModelToolCall, StopReason, StreamEvent, UsageReport};
use crate::stream_record::{ResponseRecord, StreamChunkRecord};
use crate::{AttemptObserver, LlmProvider};
use akmon_journal::{AttemptRecord, AttemptStatus, Hash, HashAlgorithm};

type HmacSha256 = Hmac<Sha256>;

/// Well-known Bedrock model ids (for docs / UI).
pub const BEDROCK_DISPLAY_MODEL_IDS: &[&str] = &[
    "anthropic.claude-haiku-4-5-v1:0",
    "anthropic.claude-sonnet-4-6-v1:0",
    "anthropic.claude-opus-4-6-v1:0",
    "meta.llama3-8b-instruct-v1:0",
    "meta.llama3-70b-instruct-v1:0",
];

fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    hex::encode(d)
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ModelError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| ModelError::AuthError)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn signing_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<Vec<u8>, ModelError> {
    let k_date = hmac_sha256_bytes(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256_bytes(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256_bytes(&k_region, service.as_bytes())?;
    hmac_sha256_bytes(&k_service, b"aws4_request")
}

/// SigV4 request time (`YYYYMMDDTHHMMSSZ`) and credential scope date (`YYYYMMDD`) for a UTC time.
fn sigv4_dates(now: time::OffsetDateTime) -> (String, String) {
    let date = format!(
        "{:04}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    let amz_date = format!(
        "{date}T{:02}{:02}{:02}Z",
        now.hour(),
        now.minute(),
        now.second()
    );
    (amz_date, date)
}

/// Builds the SigV4 `Authorization` header and required `x-amz-*` fields.
#[allow(clippy::too_many_arguments)]
fn authorization_header(
    method: &str,
    host: &str,
    canonical_uri: &str,
    region: &str,
    body: &[u8],
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    amz_date: &str,
    date_stamp: &str,
) -> Result<HeaderMap, ModelError> {
    let payload_hash = sha256_hex(body);
    let mut signed_set = vec!["content-type", "host", "x-amz-content-sha256", "x-amz-date"];
    if session_token.is_some() {
        signed_set.push("x-amz-security-token");
    }
    signed_set.sort();
    signed_set.dedup();

    let canonical_headers = {
        let mut lines = String::new();
        let ct = "application/json";
        lines.push_str(&format!("content-type:{ct}\n"));
        lines.push_str(&format!("host:{host}\n"));
        lines.push_str(&format!("x-amz-content-sha256:{payload_hash}\n"));
        lines.push_str(&format!("x-amz-date:{amz_date}\n"));
        if let Some(st) = session_token {
            lines.push_str(&format!("x-amz-security-token:{st}\n"));
        }
        lines
    };

    let signed_headers = signed_set.join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    let canonical_hash = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{region}/bedrock/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let key = signing_key(secret_key, date_stamp, region, "bedrock")?;
    let sig = hex::encode(hmac_sha256_bytes(&key, string_to_sign.as_bytes())?);

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={sig}"
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        reqwest::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        HeaderName::from_static("host"),
        HeaderValue::from_str(host).map_err(|e| ModelError::BackendUnavailable {
            message: e.to_string(),
        })?,
    );
    headers.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(amz_date).map_err(|e| ModelError::BackendUnavailable {
            message: e.to_string(),
        })?,
    );
    headers.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&payload_hash).map_err(|e| ModelError::BackendUnavailable {
            message: e.to_string(),
        })?,
    );
    if let Some(st) = session_token {
        headers.insert(
            HeaderName::from_static("x-amz-security-token"),
            HeaderValue::from_str(st).map_err(|e| ModelError::BackendUnavailable {
                message: e.to_string(),
            })?,
        );
    }
    headers.insert(
        reqwest::header::AUTHORIZATION,
        HeaderValue::from_str(&auth).map_err(|e| ModelError::BackendUnavailable {
            message: e.to_string(),
        })?,
    );
    Ok(headers)
}

/// Extracts JSON payload bytes from one AWS event-stream frame.
fn payload_from_event_frame(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 4 {
        return None;
    }
    let total = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if frame.len() < 4 + total {
        return None;
    }
    let body = &frame[4..4 + total];
    if body.len() < 12 {
        return None;
    }
    let hl = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let payload_start = 8 + hl;
    if body.len() < payload_start + 4 {
        return None;
    }
    let payload_end = body.len() - 4;
    if payload_start > payload_end {
        return None;
    }
    Some(&body[payload_start..payload_end])
}

fn bedrock_chunk_b64(outer: &Value) -> Option<&str> {
    outer
        .pointer("/chunk/bytes")
        .or_else(|| outer.get("bytes"))
        .and_then(|v| v.as_str())
}

struct BedrockInner {
    region: String,
    model_id: String,
    access_key_id: Secret<String>,
    secret_access_key: Secret<String>,
    session_token: Option<Secret<String>>,
    redactor: SecretRedactor,
    client: reqwest::Client,
    name_buf: String,
    context_window: usize,
    endpoint_base: Option<String>,
}

/// Amazon Bedrock Runtime client (SigV4, Claude Messages JSON, Anthropic-style stream events).
///
/// Credentials are stored with [`Secret`] and this type does **not** implement [`std::fmt::Debug`].
pub struct BedrockBackend {
    inner: Arc<BedrockInner>,
    attempt_observer: Arc<RwLock<Option<Arc<dyn AttemptObserver>>>>,
}

impl BedrockBackend {
    /// Builds a backend with explicit long-lived or temporary AWS keys.
    pub fn new(
        region: String,
        model_id: String,
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
    ) -> Self {
        let client = crate::http_client::build_http_client(10, 300).unwrap_or_else(|e| {
            panic!("bedrock HTTP client: {e}");
        });
        let name_buf = format!("bedrock/{model_id}");
        let context_window = infer_context_window_tokens(&model_id);
        let redactor = SecretRedactor::new(
            "",
            [access_key_id.as_str(), secret_access_key.as_str()]
                .into_iter()
                .chain(session_token.as_deref()),
        );
        Self {
            inner: Arc::new(BedrockInner {
                redactor,
                region,
                model_id,
                access_key_id: Secret::new(access_key_id),
                secret_access_key: Secret::new(secret_access_key),
                session_token: session_token.map(Secret::new),
                client,
                name_buf,
                context_window,
                endpoint_base: None,
            }),
            attempt_observer: Arc::new(RwLock::new(None)),
        }
    }

    #[cfg(test)]
    fn with_endpoint_base(mut self, endpoint_base: String) -> Self {
        let mut inner = BedrockInner {
            redactor: self.inner.redactor.clone(),
            region: self.inner.region.clone(),
            model_id: self.inner.model_id.clone(),
            access_key_id: Secret::new(self.inner.access_key_id.expose_secret().clone()),
            secret_access_key: Secret::new(self.inner.secret_access_key.expose_secret().clone()),
            session_token: self
                .inner
                .session_token
                .as_ref()
                .map(|s| Secret::new(s.expose_secret().clone())),
            client: self.inner.client.clone(),
            name_buf: self.inner.name_buf.clone(),
            context_window: self.inner.context_window,
            endpoint_base: Some(endpoint_base),
        };
        if inner
            .endpoint_base
            .as_ref()
            .is_some_and(|s| s.ends_with('/'))
        {
            inner.endpoint_base = inner
                .endpoint_base
                .as_ref()
                .map(|s| s.trim_end_matches('/').to_owned());
        }
        self.inner = Arc::new(inner);
        self
    }

    /// Reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optional `AWS_SESSION_TOKEN`.
    pub fn from_env(region: String, model_id: String) -> Option<Self> {
        let ak = std::env::var("AWS_ACCESS_KEY_ID").ok()?;
        let sk = std::env::var("AWS_SECRET_ACCESS_KEY").ok()?;
        let st = std::env::var("AWS_SESSION_TOKEN").ok();
        Some(Self::new(region, model_id, ak, sk, st))
    }

    /// Configured region (e.g. `us-east-1`).
    pub fn region(&self) -> &str {
        &self.inner.region
    }

    /// Bedrock `modelId` path segment (may contain `:`).
    pub fn model_id(&self) -> &str {
        &self.inner.model_id
    }

    /// Canonical URI path used in SigV4 (encoded model id).
    pub fn canonical_uri_path(&self) -> String {
        let enc = urlencoding::encode(&self.inner.model_id);
        format!("/model/{enc}/invoke-with-response-stream")
    }

    fn observer(&self) -> Option<Arc<dyn AttemptObserver>> {
        self.attempt_observer
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .map(|observer| self.inner.redactor.observer(observer))
    }
}

fn canonical_cbor_bytes<T: serde::Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, ModelError> {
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

/// Cap on a single Bedrock event-stream frame's claimed length.
///
/// The 4-byte length prefix is read directly off the wire with no other bound; without a cap, a
/// malicious or broken endpoint could claim a length near `u32::MAX` and have the client wait
/// indefinitely while accumulating whatever bytes actually arrive. A real Bedrock frame (even a
/// large tool-call payload) stays far under this.
const MAX_BEDROCK_FRAME_BYTES: usize = 64 * 1024 * 1024;

async fn read_next_frame<S>(
    acc: &mut Vec<u8>,
    stream: &mut S,
) -> Result<Option<Vec<u8>>, ModelError>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    read_next_frame_capped(acc, stream, MAX_BEDROCK_FRAME_BYTES).await
}

/// Like [`read_next_frame`], but with an explicit frame-length cap so the guard can be tested
/// with a tiny limit instead of a real 64MiB frame.
async fn read_next_frame_capped<S>(
    acc: &mut Vec<u8>,
    stream: &mut S,
    max_frame_bytes: usize,
) -> Result<Option<Vec<u8>>, ModelError>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Unpin,
{
    loop {
        if acc.len() >= 4 {
            let total = u32::from_be_bytes([acc[0], acc[1], acc[2], acc[3]]) as usize;
            if total > max_frame_bytes {
                return Err(ModelError::StreamInterrupted {
                    message: format!(
                        "Bedrock frame claims {total} bytes, exceeding the {}MiB cap (malformed or hostile stream)",
                        max_frame_bytes / (1024 * 1024)
                    ),
                });
            }
            let need = 4 + total;
            if acc.len() >= need {
                let frame = acc[..need].to_vec();
                acc.drain(..need);
                return Ok(Some(frame));
            }
        }
        match stream.next().await {
            None => {
                if acc.is_empty() {
                    return Ok(None);
                }
                return Err(ModelError::StreamInterrupted {
                    message: "truncated Bedrock event stream".into(),
                });
            }
            Some(Err(e)) => {
                return Err(ModelError::StreamInterrupted {
                    message: e.to_string(),
                });
            }
            Some(Ok(b)) => acc.extend_from_slice(&b),
        }
    }
}

async fn run_bedrock_response_stream(
    inner: Arc<BedrockInner>,
    observer: Option<Arc<dyn AttemptObserver>>,
    request_body_for_hash: Value,
    body: Vec<u8>,
    config: CompletionConfig,
    tx: mpsc::Sender<Result<StreamEvent, ModelError>>,
) {
    let host = format!(
        "bedrock-runtime.{region}.amazonaws.com",
        region = inner.region
    );
    let canonical_uri = {
        let enc = urlencoding::encode(&inner.model_id);
        format!("/model/{enc}/invoke-with-response-stream")
    };
    let url = if let Some(base) = inner.endpoint_base.as_ref() {
        format!("{base}{canonical_uri}")
    } else {
        format!("https://{host}{canonical_uri}")
    };

    let (amz_date, date_stamp) = sigv4_dates(time::OffsetDateTime::now_utc());

    let started_at = time::OffsetDateTime::now_utc();
    let request_hash = if let Some(obs) = observer.as_ref() {
        // Hash determinism here depends on build_bedrock_anthropic_invoke_json
        // producing consistent serde_json::Value structure across invocations
        // for identical inputs. Verified by t_bedrock_request_canonical_cbor_is_deterministic.
        let request_bytes = match canonical_cbor_bytes(&request_body_for_hash) {
            Ok(bytes) => bytes,
            Err(err) => {
                let ended_at = time::OffsetDateTime::now_utc();
                obs.record_attempt(AttemptRecord {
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
                obs.record_attempt(AttemptRecord {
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

    let headers = match authorization_header(
        "POST",
        &host,
        &canonical_uri,
        &inner.region,
        &body,
        inner.access_key_id.expose_secret(),
        inner.secret_access_key.expose_secret(),
        inner
            .session_token
            .as_ref()
            .map(|s| s.expose_secret().as_str()),
        &amz_date,
        &date_stamp,
    ) {
        Ok(h) => h,
        Err(e) => {
            if let Some(request_hash) = request_hash
                && let Some(obs) = observer.as_ref()
            {
                let ended_at = time::OffsetDateTime::now_utc();
                obs.record_attempt(AttemptRecord {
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
    };

    let resp = match inner
        .client
        .post(&url)
        .headers(headers)
        .body(body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let err = ModelError::BackendUnavailable {
                message: e.to_string(),
            };
            if let Some(request_hash) = request_hash.clone()
                && let Some(obs) = observer.as_ref()
            {
                let ended_at = time::OffsetDateTime::now_utc();
                obs.record_attempt(AttemptRecord {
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

    if !resp.status().is_success() {
        let status = resp.status();
        let text = inner
            .redactor
            .redact(&resp.text().await.unwrap_or_default());
        let err = match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => ModelError::AuthError,
            StatusCode::TOO_MANY_REQUESTS => ModelError::RateLimited {
                retry_after_secs: None,
            },
            _ => ModelError::BackendUnavailable {
                message: format!(
                    "HTTP {status}: {snippet}",
                    snippet = crate::text::truncate_at_char_boundary(&text, 512)
                ),
            },
        };
        if let Some(request_hash) = request_hash.clone()
            && let Some(obs) = observer.as_ref()
        {
            let ended_at = time::OffsetDateTime::now_utc();
            obs.record_attempt(AttemptRecord {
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

    let provider_ready = StreamEvent::ProviderReady {
        provider: "AWS Bedrock".into(),
        model: inner.model_id.clone(),
    };
    if let Some(obs) = observer.as_ref()
        && let Ok(bytes) = canonical_cbor_bytes(&StreamChunkRecord::from(&provider_ready))
    {
        let _ = obs.put_object(&bytes);
    }
    let _ = tx.send(Ok(provider_ready)).await;

    let mut bytes_stream = resp.bytes_stream();
    let mut acc: Vec<u8> = Vec::new();
    let mut tool_builds: BTreeMap<usize, ToolAccum> = BTreeMap::new();
    let mut finished_tools: BTreeMap<usize, ModelToolCall> = BTreeMap::new();
    let mut usage_acc: Option<UsageReport> = None;
    // Sent only after the attempt is recorded: the journaling wrapper closes the provider call
    // as soon as it sees `Done`, and an attempt recorded later would be lost.
    let mut final_done: Option<StreamEvent> = None;
    let mut chunk_hashes: Vec<Hash> = Vec::new();
    let mut response_synth = ResponseRecord::default();

    let deadline = Duration::from_millis(config.first_token_deadline_ms);
    let first =
        match tokio::time::timeout(deadline, read_next_frame(&mut acc, &mut bytes_stream)).await {
            Err(_) => {
                let err = ModelError::FirstTokenTimeout;
                if let Some(request_hash) = request_hash.clone()
                    && let Some(obs) = observer.as_ref()
                {
                    let ended_at = time::OffsetDateTime::now_utc();
                    obs.record_attempt(AttemptRecord {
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
                if let Some(request_hash) = request_hash.clone()
                    && let Some(obs) = observer.as_ref()
                {
                    let ended_at = time::OffsetDateTime::now_utc();
                    obs.record_attempt(AttemptRecord {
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
            Ok(Ok(None)) => {
                let err = ModelError::StreamInterrupted {
                    message: "empty Bedrock stream".into(),
                };
                if let Some(request_hash) = request_hash.clone()
                    && let Some(obs) = observer.as_ref()
                {
                    let ended_at = time::OffsetDateTime::now_utc();
                    obs.record_attempt(AttemptRecord {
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
            Ok(Ok(Some(f))) => f,
        };

    let mut pending_frame = Some(first);
    loop {
        let frame = match pending_frame.take() {
            Some(f) => f,
            None => match read_next_frame(&mut acc, &mut bytes_stream).await {
                Ok(Some(f)) => f,
                Ok(None) => break,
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
                        obs.record_attempt(AttemptRecord {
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
            },
        };

        let Some(payload) = payload_from_event_frame(&frame) else {
            continue;
        };
        let payload_str = match std::str::from_utf8(payload) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let outer: Value = match serde_json::from_str(payload_str) {
            Ok(v) => v,
            Err(_) => continue,
        };

        if outer
            .get("internalServerException")
            .or_else(|| outer.get("throttlingException"))
            .or_else(|| outer.get("validationException"))
            .is_some()
        {
            let err = ModelError::BackendUnavailable {
                message: format!("Bedrock: {outer}"),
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
                obs.record_attempt(AttemptRecord {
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

        let Some(inner_chunk) = bedrock_chunk_b64(&outer) else {
            continue;
        };
        let decoded = match base64::engine::general_purpose::STANDARD.decode(inner_chunk.as_bytes())
        {
            Ok(b) => b,
            Err(_) => continue,
        };
        let inner_text = match String::from_utf8(decoded) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let v: Value = match serde_json::from_str(&inner_text) {
            Ok(x) => x,
            Err(_) => continue,
        };

        let events = match apply_anthropic_sse_json(
            &v,
            &mut tool_builds,
            &mut finished_tools,
            &mut usage_acc,
        ) {
            Ok(evs) => evs,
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
                    obs.record_attempt(AttemptRecord {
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

    if final_done.is_none() {
        if let Some(ref snap) = usage_acc {
            let usage_ev = StreamEvent::UsageReport(snap.clone());
            if let Some(obs) = observer.as_ref()
                && let Ok(bytes) = canonical_cbor_bytes(&StreamChunkRecord::from(&usage_ev))
                && let Ok(hash) = obs.put_object(&bytes)
            {
                chunk_hashes.push(hash);
            }
            let _ = tx.send(Ok(usage_ev)).await;
        }
        let done_ev = StreamEvent::Done {
            stop_reason: StopReason::EndTurn,
            tool_calls: collect_tool_calls(&mut tool_builds, &mut finished_tools),
        };
        if let Some(obs) = observer.as_ref()
            && let Ok(bytes) = canonical_cbor_bytes(&StreamChunkRecord::from(&done_ev))
            && let Ok(hash) = obs.put_object(&bytes)
        {
            chunk_hashes.push(hash);
        }
        response_synth.accumulate(&done_ev);
        final_done = Some(done_ev);
    }

    if let Some(request_hash) = request_hash
        && let Some(obs) = observer.as_ref()
    {
        let ended_at = time::OffsetDateTime::now_utc();
        let response_hash = if response_synth.text.is_empty()
            && response_synth.tool_calls.is_empty()
            && response_synth.stop_reason.is_none()
        {
            None
        } else if let Ok(bytes) = canonical_cbor_bytes(&response_synth) {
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
        obs.record_attempt(AttemptRecord {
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
    if let Some(done_ev) = final_done {
        let _ = tx.send(Ok(done_ev)).await;
    }
}

#[async_trait]
impl LlmProvider for BedrockBackend {
    fn name(&self) -> &str {
        self.inner.name_buf.as_str()
    }

    fn context_window_tokens(&self) -> usize {
        self.inner.context_window
    }

    fn completion_model_id(&self) -> &str {
        self.inner.model_id.as_str()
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
        let body_json = build_bedrock_anthropic_invoke_json(messages, config);
        let request_body_for_hash = body_json.clone();
        let body = serde_json::to_vec(&body_json).map_err(|e| ModelError::BackendUnavailable {
            message: e.to_string(),
        })?;
        let (tx, rx) = mpsc::channel(64);
        let inner = Arc::clone(&self.inner);
        let cfg = config.clone();
        let observer = self.observer();
        tokio::spawn(run_bedrock_response_stream(
            inner,
            observer,
            request_body_for_hash,
            body,
            cfg,
            tx,
        ));
        Ok(self.inner.redactor.stream(rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journaling::JournalingProvider;
    use akmon_journal::{
        EventKind, HashAlgorithm, MemoryObjectStore, MemorySessionGraph, ObjectStore, SessionGraph,
        digest_bytes,
    };
    use futures::StreamExt;
    use mockito::Server;
    use std::sync::Mutex;

    fn bedrock_event_frame(payload: &[u8]) -> Vec<u8> {
        let headers_len: u32 = 0;
        let body_len = 8 + headers_len as usize + payload.len() + 4;
        let mut body = Vec::new();
        body.extend_from_slice(&headers_len.to_be_bytes());
        body.extend_from_slice(&[0_u8; 4]);
        body.extend_from_slice(payload);
        body.extend_from_slice(&[0_u8; 4]);
        let mut frame = Vec::new();
        frame.extend_from_slice(&(body_len as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    /// A claimed frame length past the cap is rejected as soon as the 4-byte header is read,
    /// without waiting for any body bytes to arrive: this is the decompression-bomb guard for
    /// the Bedrock event stream (a malicious length prefix, not just a slow/broken server).
    #[tokio::test]
    async fn frame_length_exceeding_cap_is_rejected_immediately() {
        let claimed_len: u32 = 1_000_000;
        let header: Vec<Result<Bytes, reqwest::Error>> =
            vec![Ok(Bytes::from(claimed_len.to_be_bytes().to_vec()))];
        let mut stream = futures::stream::iter(header);
        let mut acc: Vec<u8> = Vec::new();
        let result = read_next_frame_capped(&mut acc, &mut stream, 16).await;
        assert!(
            matches!(&result, Err(ModelError::StreamInterrupted { message }) if message.contains("exceeding")),
            "expected a cap-exceeded error, got {result:?}"
        );
    }

    #[test]
    fn from_env_none_without_vars() {
        if std::env::var("AWS_ACCESS_KEY_ID").is_ok()
            || std::env::var("AWS_SECRET_ACCESS_KEY").is_ok()
        {
            return;
        }
        assert!(BedrockBackend::from_env("us-east-1".into(), "m".into()).is_none());
    }

    #[test]
    fn canonical_path_encodes_colon() {
        let b = BedrockBackend::new(
            "us-east-1".into(),
            "anthropic.claude-haiku-4-5-v1:0".into(),
            "AKIA".into(),
            "secret".into(),
            None,
        );
        let p = b.canonical_uri_path();
        assert!(p.contains("%3A"), "colon in model id must be encoded: {p}");
        assert!(p.contains("invoke-with-response-stream"));
    }

    #[test]
    fn sigv4_authorization_contains_credential_scope() {
        let headers = authorization_header(
            "POST",
            "bedrock-runtime.us-east-1.amazonaws.com",
            "/model/x%3Ay/invoke-with-response-stream",
            "us-east-1",
            b"{\"a\":1}",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            "20260106T120000Z",
            "20260106",
        )
        .expect("headers");
        let auth = headers
            .get(reqwest::header::AUTHORIZATION)
            .expect("Authorization")
            .to_str()
            .expect("str");
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential="));
        assert!(auth.contains("20260106/us-east-1/bedrock/aws4_request"));
        assert!(auth.contains("SignedHeaders="));
        assert!(auth.contains("Signature="));
    }

    #[test]
    fn event_frame_extracts_payload() {
        let hl: u32 = 0;
        let payload = b"{}";
        let body_len = 8 + hl as usize + payload.len() + 4;
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&hl.to_be_bytes());
        body.extend_from_slice(&[0u8; 4]);
        body.extend_from_slice(payload);
        body.extend_from_slice(&[0u8; 4]);
        let mut frame: Vec<u8> = Vec::new();
        frame.extend_from_slice(&(body_len as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        let p = payload_from_event_frame(&frame).expect("payload");
        assert_eq!(p, payload);
    }

    #[test]
    fn t_bedrock_request_canonical_cbor_is_deterministic() {
        let messages = vec![Message {
            role: crate::message::MessageRole::User,
            content: "deterministic".to_owned(),
        }];
        let cfg = CompletionConfig::default();
        let req_a = build_bedrock_anthropic_invoke_json(&messages, &cfg);
        let req_b = build_bedrock_anthropic_invoke_json(&messages, &cfg);

        let cbor_a = canonical_cbor_bytes(&req_a).expect("cbor a");
        let cbor_b = canonical_cbor_bytes(&req_b).expect("cbor b");
        assert_eq!(cbor_a, cbor_b);

        let hash_a = digest_bytes(HashAlgorithm::Sha256, &cbor_a);
        let hash_b = digest_bytes(HashAlgorithm::Sha256, &cbor_b);
        assert_eq!(hash_a, hash_b);
    }

    #[tokio::test]
    async fn t_bedrock_publishes_attempt_record_with_full_hashes() {
        let mut server = Server::new_async().await;
        let model_id = "anthropic.claude-haiku-4-5-v1:0";
        let enc = urlencoding::encode(model_id);
        let path = format!("/model/{enc}/invoke-with-response-stream");

        let text1 = serde_json::json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "text_delta", "text": "one" }
        });
        let text2 = serde_json::json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "text_delta", "text": "two" }
        });
        let done = serde_json::json!({
            "type": "message_delta",
            "delta": { "stop_reason": "end_turn" },
            "usage": { "input_tokens": 11, "output_tokens": 7 }
        });
        let outer1 = serde_json::json!({ "bytes": base64::engine::general_purpose::STANDARD.encode(text1.to_string().as_bytes()) });
        let outer2 = serde_json::json!({ "bytes": base64::engine::general_purpose::STANDARD.encode(text2.to_string().as_bytes()) });
        let outer3 = serde_json::json!({ "bytes": base64::engine::general_purpose::STANDARD.encode(done.to_string().as_bytes()) });
        let start = serde_json::json!({
            "type": "message_start",
            "message": { "usage": { "input_tokens": 11, "output_tokens": 0 } }
        });
        let outer0 = serde_json::json!({ "bytes": base64::engine::general_purpose::STANDARD.encode(start.to_string().as_bytes()) });
        let mut body = Vec::new();
        body.extend_from_slice(&bedrock_event_frame(outer0.to_string().as_bytes()));
        body.extend_from_slice(&bedrock_event_frame(outer1.to_string().as_bytes()));
        body.extend_from_slice(&bedrock_event_frame(outer2.to_string().as_bytes()));
        body.extend_from_slice(&bedrock_event_frame(outer3.to_string().as_bytes()));

        let _mock = server
            .mock("POST", path.as_str())
            .with_status(200)
            .with_header("content-type", "application/vnd.amazon.eventstream")
            .with_body(body)
            .create_async()
            .await;

        let backend = BedrockBackend::new(
            "us-east-1".into(),
            model_id.into(),
            "AKIA".into(),
            "secret".into(),
            None,
        )
        .with_endpoint_base(server.url());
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
            "bedrock".to_owned(),
            Arc::clone(&store),
            Arc::clone(&graph),
        );
        let messages = vec![Message {
            role: crate::message::MessageRole::User,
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
        let list = store
            .get(attempt.stream_hash.as_ref().expect("stream hash"))
            .expect("get")
            .expect("stream list");
        let hashes: Vec<Hash> = ciborium::de::from_reader(list.as_ref()).expect("list");
        let usage = hashes.iter().find_map(|h| {
            let bytes = store.get(h).expect("get").expect("chunk");
            let chunk: StreamChunkRecord =
                ciborium::de::from_reader(bytes.as_ref()).expect("chunk");
            chunk.usage
        });
        let usage = usage.expect("usage recorded with its value");
        assert_eq!((usage.input_tokens, usage.output_tokens), (11, 7));
    }

    #[test]
    fn sigv4_dates_match_chrono() {
        // Written by chrono 0.4.44 with `%Y%m%dT%H%M%SZ` and `%Y%m%d`.
        for (secs, amz_date, date) in [
            (0, "19700101T000000Z", "19700101"),
            (951_782_400, "20000229T000000Z", "20000229"),
            (1_700_000_000, "20231114T221320Z", "20231114"),
            (253_402_300_799, "99991231T235959Z", "99991231"),
        ] {
            let now = time::OffsetDateTime::from_unix_timestamp(secs).expect("in range")
                + time::Duration::nanoseconds(999_999_999);
            assert_eq!(sigv4_dates(now), (amz_date.to_owned(), date.to_owned()));
        }
    }

    #[tokio::test]
    async fn aws_credentials_in_an_error_body_are_redacted() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", mockito::Matcher::Any)
            .with_status(400)
            .with_body(
                r#"{"message":"Credential=AKIACANARY/20270101 wJalr/CANARY+KEY tok%2FCANARY%3D"}"#,
            )
            .create_async()
            .await;
        let backend = BedrockBackend::new(
            "us-east-1".into(),
            "m".into(),
            "AKIACANARY".into(),
            "wJalr/CANARY+KEY".into(),
            Some("tok/CANARY=".into()),
        )
        .with_endpoint_base(server.url());
        let mut stream = backend
            .complete(&[], &CompletionConfig::default())
            .await
            .expect("complete");
        let error = stream
            .next()
            .await
            .expect("item")
            .expect_err("HTTP 400")
            .to_string();
        assert!(error.contains("Credential=[REDACTED]/20270101"), "{error}");
        assert!(!error.contains("CANARY"), "{error}");
    }
}
