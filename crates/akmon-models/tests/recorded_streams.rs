//! What the real adapters record about a successful stream, against a local mock server.

use std::sync::{Arc, Mutex};

use akmon_core::Secret;
use akmon_journal::{
    AttemptRecord, AttemptStatus, EventKind, Hash, HashAlgorithm, MemoryObjectStore,
    MemorySessionGraph, ObjectStore, SessionGraph,
};
use akmon_models::stream_record::StreamChunkRecord;
use akmon_models::{
    AnthropicBackend, CompletionConfig, JournalingProvider, LlmProvider, Message, MessageRole,
    ModelError, OllamaBackend, OpenAiCompatBackend, StreamEvent, UsageReport,
    invalid_tool_arguments,
};
use futures::StreamExt;

/// Completes once through the journaling wrapper, stopping at `Done` as the agent loop does.
/// Returns the recorded attempts and the recorded stream chunks of the provider call.
async fn record(
    provider: Arc<dyn LlmProvider + Send + Sync>,
) -> (Vec<AttemptRecord>, Vec<StreamChunkRecord>) {
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let mut graph = MemorySessionGraph::open_new(Arc::clone(&store), uuid::Uuid::new_v4());
    let blob = store.put(b"x").unwrap();
    graph
        .append(EventKind::SessionStart {
            cwd_hash: blob.clone(),
            config_hash: blob,
        })
        .unwrap();
    let graph = Arc::new(Mutex::new(graph));
    let wrapped =
        JournalingProvider::new(provider, "p".into(), Arc::clone(&store), Arc::clone(&graph));
    let messages = [Message {
        role: MessageRole::User,
        content: "hello".into(),
    }];
    let mut stream = wrapped
        .complete(&messages, &CompletionConfig::default())
        .await
        .unwrap();
    while let Some(item) = stream.next().await {
        if matches!(item.unwrap(), StreamEvent::Done { .. }) {
            break;
        }
    }
    drop(stream);
    let history = graph.lock().unwrap().history().unwrap();
    let Some(EventKind::ProviderCall {
        attempts,
        stream_hash,
        ..
    }) = history.last().map(|(_, e)| e.kind.clone())
    else {
        panic!("no provider call recorded");
    };
    let list = store.get(&stream_hash.unwrap()).unwrap().unwrap();
    let hashes: Vec<Hash> = ciborium::de::from_reader(list.as_ref()).unwrap();
    let chunks = hashes
        .iter()
        .map(|h| ciborium::de::from_reader(store.get(h).unwrap().unwrap().as_ref()).unwrap())
        .collect();
    // The attempt must be the adapter's own (its request object is the HTTP body it sent), not one
    // the wrapper synthesized because the adapter reported too late.
    for attempt in &attempts {
        let body = store.get(&attempt.request_hash).unwrap().unwrap();
        let body: serde_json::Value = ciborium::de::from_reader(body.as_ref()).unwrap();
        assert!(body.get("model").is_some(), "{body}");
    }
    (attempts, chunks)
}

async fn server_with(path: &str, body: &str) -> (mockito::ServerGuard, mockito::Mock) {
    let mut server = mockito::Server::new_async().await;
    let mock = server
        .mock("POST", path)
        .with_status(200)
        .with_body(body)
        .expect_at_least(1)
        .create_async()
        .await;
    (server, mock)
}

fn recorded_usage(chunks: &[StreamChunkRecord]) -> Option<UsageReport> {
    chunks
        .iter()
        .find(|c| c.kind == "usage_report")
        .and_then(|c| c.usage.clone())
}

const OPENAI_BODY: &str = concat!(
    "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],",
    "\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7}}\n\n",
    "data: [DONE]\n\n",
);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openai_usage_is_recorded_with_its_value_and_the_attempt_is_never_lost() {
    let (server, _mock) = server_with("/chat/completions", OPENAI_BODY).await;
    // Repeated because the attempt used to race with the consumer seeing `Done`.
    for _ in 0..25 {
        let backend = OpenAiCompatBackend::custom(server.url(), "k".into(), "gpt-4o".into());
        let (attempts, chunks) = record(Arc::new(backend)).await;
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].status, AttemptStatus::Success);
        let usage = recorded_usage(&chunks).expect("usage value");
        assert_eq!((usage.input_tokens, usage.output_tokens), (11, 7));
    }
}

/// OpenAI's own form: null usage until a last chunk that has no choices.
#[tokio::test]
async fn openai_usage_after_the_finish_chunk_is_recorded() {
    let body = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n",
        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":null}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7}}\n\n",
        "data: [DONE]\n\n",
    );
    let (server, _mock) = server_with("/chat/completions", body).await;
    let backend = OpenAiCompatBackend::custom(server.url(), "k".into(), "gpt-4o".into());
    let (attempts, chunks) = record(Arc::new(backend)).await;
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].status, AttemptStatus::Success);
    let usage = recorded_usage(&chunks).expect("usage value");
    assert_eq!((usage.input_tokens, usage.output_tokens), (11, 7));
    let kinds: Vec<&str> = chunks.iter().map(|c| c.kind.as_str()).collect();
    assert!(
        kinds.ends_with(&["text_delta", "usage_report", "done"]),
        "{kinds:?}"
    );
}

#[tokio::test]
async fn anthropic_usage_is_recorded_with_its_value() {
    let body = concat!(
        "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":0}}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\n",
    );
    let (server, _mock) = server_with("/v1/messages", body).await;
    let backend =
        AnthropicBackend::with_base_url(Secret::new("k".into()), "claude-x", server.url());
    let (_, chunks) = record(Arc::new(backend)).await;
    let usage = recorded_usage(&chunks).expect("usage value");
    assert_eq!((usage.input_tokens, usage.output_tokens), (11, 7));
}

/// Ollama sends tool calls on a line before `done: true`; the record used to drop them.
#[tokio::test]
async fn ollama_tool_calls_from_an_earlier_line_are_recorded() {
    let body = concat!(
        "{\"message\":{\"role\":\"assistant\",\"content\":\"hi\",\"tool_calls\":[{\"id\":\"c1\",\"function\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"a\"}}}]},\"done\":false}\n",
        "{\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"stop\"}\n",
    );
    let (server, _mock) = server_with("/api/chat", body).await;
    let backend = OllamaBackend::new(server.url(), "qwen");
    let (attempts, chunks) = record(Arc::new(backend)).await;
    assert_eq!(attempts.len(), 1);
    let done = chunks.last().unwrap();
    assert_eq!(done.kind, "done");
    assert_eq!(done.stop_reason.as_deref(), Some("tool_use"));
    assert_eq!(done.tool_calls.as_ref().unwrap()[0].name, "read_file");
}

/// The text of the recorded call to `write_file`, and the stop reason recorded with it.
fn recorded_invalid_arguments(chunks: &[StreamChunkRecord]) -> (Option<String>, Option<String>) {
    let done = chunks.last().unwrap();
    assert_eq!(done.kind, "done");
    let calls = done.tool_calls.as_ref().unwrap();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].name, "write_file");
    (
        invalid_tool_arguments(&calls[0].arguments).map(str::to_owned),
        done.stop_reason.clone(),
    )
}

#[tokio::test]
async fn arguments_that_are_not_json_are_recorded_as_sent() {
    let cut_off = r#"{"path":"src/z.txt","content":"trunc"#;
    for raw in ["{bad json", cut_off] {
        let text = serde_json::Value::from(raw).to_string();

        // `length` is how a reply that hit the token limit ends; the last case just stops.
        for (finish, stop) in [
            ("\"tool_calls\"", "tool_use"),
            ("\"length\"", "max_tokens"),
            ("null", "end_turn"),
        ] {
            let body = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"c\",\"function\":{{\"name\":\"write_file\",\"arguments\":{text}}}}}]}}}}]}}\n\n\
                 data: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":{finish}}}]}}\n\ndata: [DONE]\n\n"
            );
            let (server, _mock) = server_with("/chat/completions", &body).await;
            let backend = OpenAiCompatBackend::custom(server.url(), "k".into(), "gpt-4o".into());
            let (_, chunks) = record(Arc::new(backend)).await;
            let expected = (Some(raw.to_owned()), Some(stop.to_owned()));
            assert_eq!(recorded_invalid_arguments(&chunks), expected);
        }

        // Bedrock shares this parser. Without the stop event, the block was cut off as well.
        for stop_event in [
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "",
        ] {
            let body = format!(
                "data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"c\",\"name\":\"write_file\"}}}}\n\n\
                 data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{text}}}}}\n\n\
                 {stop_event}data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"tool_use\"}}}}\n\n"
            );
            let (server, _mock) = server_with("/v1/messages", &body).await;
            let backend =
                AnthropicBackend::with_base_url(Secret::new("k".into()), "claude-x", server.url());
            let (_, chunks) = record(Arc::new(backend)).await;
            assert_eq!(recorded_invalid_arguments(&chunks).0.as_deref(), Some(raw));
        }

        let body = format!(
            "{{\"message\":{{\"role\":\"assistant\",\"content\":\"\",\"tool_calls\":[{{\"id\":\"c\",\"function\":{{\"name\":\"write_file\",\"arguments\":{text}}}}}]}},\"done\":true}}\n"
        );
        let (server, _mock) = server_with("/api/chat", &body).await;
        let (_, chunks) = record(Arc::new(OllamaBackend::new(server.url(), "qwen"))).await;
        assert_eq!(recorded_invalid_arguments(&chunks).0.as_deref(), Some(raw));
    }
}

/// Everything that one failed call returns to the caller or leaves in the journal.
async fn failure(provider: Arc<dyn LlmProvider + Send + Sync>) -> String {
    let store = Arc::new(MemoryObjectStore::new(HashAlgorithm::Sha256));
    let mut graph = MemorySessionGraph::open_new(Arc::clone(&store), uuid::Uuid::new_v4());
    let blob = store.put(b"x").unwrap();
    graph
        .append(EventKind::SessionStart {
            cwd_hash: blob.clone(),
            config_hash: blob,
        })
        .unwrap();
    let graph = Arc::new(Mutex::new(graph));
    let wrapped = JournalingProvider::new(provider, "p".into(), store, Arc::clone(&graph));
    let messages = [Message {
        role: MessageRole::User,
        content: "hello".into(),
    }];
    let mut stream = wrapped
        .complete(&messages, &CompletionConfig::default())
        .await
        .unwrap();
    let mut errors: Vec<ModelError> = Vec::new();
    while let Some(item) = stream.next().await {
        errors.extend(item.err());
    }
    drop(stream);
    assert!(!errors.is_empty());
    let history = graph.lock().unwrap().history().unwrap();
    format!("{errors:?} {history:?}")
}

#[tokio::test]
async fn credentials_echoed_in_an_error_reach_neither_the_user_nor_the_journal() {
    const KEY: &str = "sk-CANARYKEY-77aa88bb99";
    // The second key lies across the point where long bodies are cut.
    let echo = format!(
        "{{\"error\":\"bad key Bearer {KEY} or Bearer other-token-1234 x-api-key={KEY} {}{KEY}\"}}",
        "x".repeat(380)
    );
    let sse_error = format!(
        "data: {{\"type\":\"error\",\"error\":{{\"message\":\"bad key Bearer {KEY} {KEY} Bearer other-token-1234\"}}}}\n\n"
    );
    for (status, body) in [(400, &echo), (500, &echo), (200, &sse_error)] {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", mockito::Matcher::Any)
            .with_status(status)
            .with_body(body)
            .create_async()
            .await;
        let url = server.url();
        let with_password = url.replace("http://", &format!("http://u:{KEY}@"));
        let mut providers: Vec<Arc<dyn LlmProvider + Send + Sync>> = vec![Arc::new(
            AnthropicBackend::with_base_url(Secret::new(KEY.into()), "claude-x", url.clone()),
        )];
        if status != 200 {
            providers.push(Arc::new(OpenAiCompatBackend::custom(
                url.clone(),
                KEY.into(),
                "gpt-4o".into(),
            )));
            providers.push(Arc::new(OllamaBackend::new(with_password, "qwen")));
        }
        for provider in providers {
            let name = provider.name().to_owned();
            let seen = failure(provider).await;
            assert!(seen.contains("bad key Bearer [REDACTED]"), "{name}: {seen}");
            for secret in ["CANARY", "other-token"] {
                assert!(!seen.contains(secret), "{name} {status}: {seen}");
            }
        }
    }
}

/// A password in the base URL is sent percent-decoded, as basic authentication.
#[tokio::test]
async fn url_credentials_echoed_in_an_error_are_redacted_in_every_form() {
    let echo = r#"{"error":"bad auth: [\"Basic Ym9iOnBAc3MvdzByZA==\"] user bob pw p@ss/w0rd or p%40ss%2Fw0rd raw Ym9iOnBAc3MvdzByZA== other Basic eHl6OnNlY3JldA=="}"#;
    let mut server = mockito::Server::new_async().await;
    let _mock = server
        .mock("POST", mockito::Matcher::Any)
        .with_status(400)
        .with_body(echo)
        .create_async()
        .await;
    let url = server.url().replace("http://", "http://bob:p%40ss%2Fw0rd@");
    let providers: Vec<Arc<dyn LlmProvider + Send + Sync>> = vec![
        Arc::new(OllamaBackend::new(url.clone(), "qwen")),
        Arc::new(OpenAiCompatBackend::custom(
            url.clone(),
            "sk-key".into(),
            "gpt-4o".into(),
        )),
        Arc::new(AnthropicBackend::with_base_url(
            Secret::new("sk-key".into()),
            "claude-x",
            url,
        )),
    ];
    for provider in providers {
        let name = provider.name().to_owned();
        let seen = failure(provider).await;
        assert!(seen.contains("user bob pw [REDACTED]"), "{name}: {seen}");
        for secret in ["Ym9iOn", "p@ss", "p%40ss", "w0rd", "eHl6"] {
            assert!(!seen.contains(secret), "{name}: {seen}");
        }
    }
}
