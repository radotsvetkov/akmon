//! HTTP GET helper with conservative SSRF checks on URLs, redirect targets and resolved addresses.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use akmon_core::{Permission, redact_url};
use async_trait::async_trait;
use serde_json::Value as JsonValue;
use url::Url;

use crate::Tool;
use crate::context::ToolContext;
use crate::http_error;
use crate::ip_guard::{GuardedResolver, refuse_host};
use crate::output::{ToolErrorCode, ToolOutput};

fn web_fetch_permissions() -> &'static [Permission] {
    static CELL: OnceLock<[Permission; 1]> = OnceLock::new();
    CELL.get_or_init(|| [Permission::NetworkFetch { url: String::new() }])
        .as_slice()
}

/// Redirects followed for one fetch.
const MAX_REDIRECTS: usize = 5;

fn error(code: ToolErrorCode, message: impl Into<String>) -> ToolOutput {
    ToolOutput::Error {
        code,
        message: message.into(),
    }
}

/// Validates a URL for safe outbound HTTP(S) fetches (blocks loopback, private, link-local, other
/// special-purpose and cloud metadata targets, and URLs that embed a username or password).
///
/// Parsing uses the `url` crate only; hostnames are **not** resolved here. [`WebFetchTool`] checks
/// the resolved addresses when it connects.
pub fn validate_url(url_str: &str) -> Result<Url, ToolOutput> {
    let u = Url::parse(url_str).map_err(|_| error(ToolErrorCode::InvalidArgs, "invalid URL"))?;
    check_url(&u)?;
    Ok(u)
}

fn check_url(u: &Url) -> Result<(), ToolOutput> {
    if !matches!(u.scheme(), "http" | "https") {
        return Err(error(
            ToolErrorCode::InvalidArgs,
            format!("unsupported scheme: {}", u.scheme()),
        ));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(error(
            ToolErrorCode::InvalidArgs,
            "URLs with an embedded username or password are not permitted",
        ));
    }
    let Some(host) = u.host() else {
        return Err(error(ToolErrorCode::InvalidArgs, "URL has no host"));
    };
    match refuse_host(&host) {
        Some(why) => Err(error(ToolErrorCode::InvalidArgs, why)),
        None => Ok(()),
    }
}

/// Fetches public HTTP(S) documents with size and time limits and SSRF checks.
pub struct WebFetchTool {
    max_response_bytes: usize,
    timeout_secs: u64,
    allowed_schemes: Vec<String>,
    /// Loopback `host:port` pairs that tests may reach despite the address checks.
    #[cfg(test)]
    test_authorities: Vec<String>,
}

impl WebFetchTool {
    /// Default limits: 512 KiB body, 30 s timeout, schemes `https` and `http`.
    pub fn new() -> Self {
        Self {
            max_response_bytes: 524_288,
            timeout_secs: 30,
            allowed_schemes: vec!["https".into(), "http".into()],
            #[cfg(test)]
            test_authorities: Vec::new(),
        }
    }
}

impl Default for WebFetchTool {
    fn default() -> Self {
        Self::new()
    }
}

impl WebFetchTool {
    fn scheme_allowed(&self, scheme: &str) -> bool {
        self.allowed_schemes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(scheme))
    }

    /// All checks a URL must pass before it is requested, whether given by the model or by a
    /// redirect.
    fn check_target(&self, url: &Url) -> Result<(), ToolOutput> {
        #[cfg(test)]
        if self
            .test_authorities
            .iter()
            .any(|a| a == &url[url::Position::BeforeHost..url::Position::AfterPort])
        {
            return Ok(());
        }
        check_url(url)?;
        if !self.scheme_allowed(url.scheme()) {
            return Err(error(
                ToolErrorCode::InvalidArgs,
                format!("unsupported scheme: {}", url.scheme()),
            ));
        }
        Ok(())
    }

    /// Requests `start` and follows redirects, checking every hop like the first URL.
    ///
    /// Returns the response with the redirect targets visited, in order.
    async fn fetch(
        &self,
        start: Url,
        ctx: &ToolContext,
    ) -> Result<(reqwest::Response, Vec<Url>), ToolOutput> {
        let deadline = Instant::now() + Duration::from_secs(self.timeout_secs);
        let mut url = start;
        let mut hops: Vec<Url> = Vec::new();
        loop {
            self.check_target(&url)?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            let host = url.host_str().unwrap_or_default().to_string();
            let client = reqwest::Client::builder()
                .timeout(remaining)
                .redirect(reqwest::redirect::Policy::none())
                .dns_resolver(Arc::new(GuardedResolver { host }))
                .user_agent("akmon/0.1.0")
                .use_rustls_tls()
                .build()
                .map_err(|e| {
                    error(
                        ToolErrorCode::PermissionDenied,
                        format!("could not build HTTP client: {}", http_error::describe(e)),
                    )
                })?;
            let response = client.get(url.clone()).send().await.map_err(|e| {
                error(
                    ToolErrorCode::PermissionDenied,
                    format!("request failed: {}", http_error::describe(e)),
                )
            })?;
            let Some(next) = redirect_target(&url, &response)? else {
                return Ok((response, hops));
            };
            if hops.len() == MAX_REDIRECTS {
                return Err(error(
                    ToolErrorCode::PermissionDenied,
                    format!("too many redirects (limit {MAX_REDIRECTS})"),
                ));
            }
            self.check_target(&next).map_err(|e| match e {
                ToolOutput::Error { code, message } => error(
                    code,
                    format!(
                        "redirect to {} blocked: {message}",
                        redact_url(next.as_str())
                    ),
                ),
                other => other,
            })?;
            authorize_redirect(&url, &next, ctx)?;
            hops.push(next.clone());
            url = next;
        }
    }
}

/// The absolute redirect target of `response`, if it is a redirect.
fn redirect_target(from: &Url, response: &reqwest::Response) -> Result<Option<Url>, ToolOutput> {
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let Some(location) = response.headers().get(reqwest::header::LOCATION) else {
        return Ok(None);
    };
    location
        .to_str()
        .ok()
        .and_then(|l| from.join(l).ok())
        .map(Some)
        .ok_or_else(|| {
            error(
                ToolErrorCode::InvalidArgs,
                "redirect with an invalid Location header",
            )
        })
}

/// Checks that the approval of this fetch extends to a redirect target.
///
/// Where policy decides network access by itself, it decides about the target as well. Otherwise
/// the user approved one specific URL, so only the same host is followed; another host needs a call,
/// and thus an approval, of its own.
fn authorize_redirect(from: &Url, to: &Url, ctx: &ToolContext) -> Result<(), ToolOutput> {
    let permission = Permission::NetworkFetch {
        url: to.to_string(),
    };
    let session = ctx.session_id().to_string();
    let decision =
        ctx.policy_engine()
            .evaluate_automatic_for_tool(&session, permission, Some("web_fetch"));
    let reason = match decision {
        Ok(d) if d.allowed => return Ok(()),
        Ok(d) if ctx.has_configured_policy() => d.reason,
        _ if from.host() == to.host() => return Ok(()),
        _ => "it leads to another host; fetch that URL directly to request access".to_string(),
    };
    Err(error(
        ToolErrorCode::PermissionDenied,
        format!("redirect to {} blocked: {reason}", redact_url(to.as_str())),
    ))
}

#[async_trait]
impl Tool for WebFetchTool {
    fn name(&self) -> &str {
        "web_fetch"
    }

    fn description(&self) -> &str {
        "Fetch the content of a URL. Use for reading documentation, API references, GitHub issues, and public web pages. Only https and http URLs are supported. Internal network addresses are blocked."
    }

    fn required_permissions(&self) -> &[Permission] {
        web_fetch_permissions()
    }

    fn parameters_schema(&self) -> JsonValue {
        serde_json::json!({
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "The URL to fetch. Must be https or http. Internal/private IP addresses are blocked."
                }
            },
            "required": ["url"]
        })
    }

    async fn execute(&self, args: JsonValue, ctx: &ToolContext) -> ToolOutput {
        let url_str = match args.get("url").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => s,
            _ => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: "missing or empty \"url\" string".into(),
                };
            }
        };

        let Ok(parsed) = Url::parse(url_str) else {
            return error(ToolErrorCode::InvalidArgs, "invalid URL");
        };
        let url_display = parsed.as_str().to_string();
        let (mut response, hops) = match self.fetch(parsed, ctx).await {
            Ok(r) => r,
            Err(e) => return e,
        };
        // Redirect targets are chosen by the server and often carry signed or session tokens.
        let hops: Vec<String> = hops.iter().map(|u| redact_url(u.as_str())).collect();
        let final_url = hops.last().unwrap_or(&url_display).clone();

        let status = response.status();
        if status.is_client_error() || status.is_server_error() {
            return ToolOutput::Error {
                code: ToolErrorCode::InvalidArgs,
                message: format!("HTTP {status}: {final_url}"),
            };
        }

        let mut body: Vec<u8> = Vec::new();
        let mut truncated = false;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let cap = self.max_response_bytes;
                    let remaining = cap.saturating_sub(body.len());
                    if remaining == 0 {
                        truncated = true;
                        break;
                    }
                    if chunk.len() <= remaining {
                        body.extend_from_slice(&chunk);
                    } else {
                        body.extend_from_slice(&chunk[..remaining]);
                        truncated = true;
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    return ToolOutput::Error {
                        code: ToolErrorCode::PermissionDenied,
                        message: format!(
                            "failed to read response body: {}",
                            http_error::describe(e)
                        ),
                    };
                }
            }
        }

        let mut text = match String::from_utf8(body) {
            Ok(s) => s,
            Err(_) => {
                return ToolOutput::Error {
                    code: ToolErrorCode::BinaryContent,
                    message: "response body is not valid UTF-8".into(),
                };
            }
        };

        if truncated {
            let kb = self.max_response_bytes.div_ceil(1024);
            text.push_str(&format!("\n[response truncated at {kb}KB]"));
        }

        let payload = serde_json::json!({
            "url": url_display,
            "final_url": final_url,
            "redirects": hops,
            "status": status.as_u16(),
            "content": text,
            "truncated": truncated,
        });

        let content = match serde_json::to_string(&payload) {
            Ok(s) => s,
            Err(e) => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: format!("failed to serialize result: {e}"),
                };
            }
        };

        ToolOutput::Success { content }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_url_accepts_public_https() {
        let u = validate_url("https://example.com/path?q=1").expect("ok");
        assert_eq!(u.scheme(), "https");
        assert_eq!(u.host_str(), Some("example.com"));
    }

    #[test]
    fn validate_url_rejects_http_localhost() {
        let e = validate_url("http://localhost/foo").expect_err("blocked");
        match e {
            ToolOutput::Error { message, .. } => {
                assert!(message.contains("localhost"), "{message}");
            }
            ToolOutput::Success { .. } => panic!("expected error"),
            ToolOutput::Question { .. } => panic!("unexpected question"),
        }
    }

    #[test]
    fn validate_url_rejects_127() {
        assert!(validate_url("https://127.0.0.1/").is_err());
    }

    #[test]
    fn validate_url_rejects_10_net() {
        assert!(validate_url("http://10.0.0.1/").is_err());
    }

    #[test]
    fn validate_url_rejects_192_168() {
        assert!(validate_url("http://192.168.1.1/").is_err());
    }

    #[test]
    fn validate_url_rejects_172_16() {
        assert!(validate_url("http://172.16.0.1/").is_err());
    }

    #[test]
    fn validate_url_rejects_metadata_ip() {
        let e = validate_url("http://169.254.169.254/").expect_err("blocked");
        match e {
            ToolOutput::Error { message, .. } => assert!(
                message.contains("metadata") || message.contains("cloud"),
                "{message}"
            ),
            ToolOutput::Success { .. } => panic!("expected error"),
            ToolOutput::Question { .. } => panic!("unexpected question"),
        }
    }

    #[test]
    fn validate_url_rejects_metadata_host() {
        let e = validate_url("http://metadata.google.internal/").expect_err("blocked");
        match e {
            ToolOutput::Error { message, .. } => assert!(message.contains("metadata"), "{message}"),
            ToolOutput::Success { .. } => panic!("expected error"),
            ToolOutput::Question { .. } => panic!("unexpected question"),
        }
    }

    #[test]
    fn validate_url_rejects_ftp() {
        let e = validate_url("ftp://example.com/").expect_err("blocked");
        match e {
            ToolOutput::Error { message, .. } => assert!(message.contains("scheme"), "{message}"),
            ToolOutput::Success { .. } => panic!("expected error"),
            ToolOutput::Question { .. } => panic!("unexpected question"),
        }
    }

    #[test]
    fn validate_url_rejects_no_host() {
        // Forms with an empty authority: `url` may reject at parse time (`invalid URL`) or yield `host: None`.
        let candidates = ["https:///", "http:///"];
        let mut matched = false;
        for s in candidates {
            if let Err(ToolOutput::Error { message, .. }) = validate_url(s) {
                if message.contains("host") || message == "invalid URL" {
                    matched = true;
                    break;
                }
                panic!("unexpected message for {s:?}: {message}");
            }
        }
        assert!(
            matched,
            "expected an empty-authority URL to be rejected (no host or invalid URL)"
        );
    }

    #[test]
    fn validate_url_rejects_colon_colon_one() {
        assert!(validate_url("http://[::1]/").is_err());
    }

    #[test]
    fn validate_url_rejects_other_spellings_of_internal_hosts() {
        for url in [
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::127.0.0.1]/",
            "http://0.0.0.0/",
            "http://0/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://localhost./",
            "http://LOCALHOST../",
            "http://app.localhost/",
            "http://metadata.google.internal./",
            "http://127.0.0.1./",
            "http://100.64.0.1/",
        ] {
            assert!(validate_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn validate_url_rejects_userinfo() {
        for url in ["http://docs.rs:x@example.com/", "http://u@example.com/"] {
            let Err(ToolOutput::Error { message, .. }) = validate_url(url) else {
                panic!("expected {url} to be rejected");
            };
            assert!(message.contains("username"), "{message}");
        }
    }

    fn context(mode: akmon_core::PolicyEngineMode) -> ToolContext {
        ToolContext::new(
            akmon_core::Sandbox::new(std::env::temp_dir()),
            Arc::new(akmon_core::PolicyEngine::new(mode)),
        )
    }

    fn yes_web() -> ToolContext {
        context(akmon_core::PolicyEngineMode::AutoApproveReadsAndFetch {
            confirm_writes: false,
        })
    }

    /// Serves `response(port)` to every connection and counts requests.
    async fn serve(
        response: impl Fn(u16) -> String + Send + 'static,
    ) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(response(port).as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (port, hits)
    }

    fn redirect(to: &str) -> String {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    fn body(text: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    }

    fn tool_reaching(ports: &[u16]) -> WebFetchTool {
        WebFetchTool {
            test_authorities: ports.iter().map(|p| format!("127.0.0.1:{p}")).collect(),
            ..WebFetchTool::new()
        }
    }

    async fn get(tool: &WebFetchTool, url: String, ctx: &ToolContext) -> Result<JsonValue, String> {
        match tool.execute(serde_json::json!({ "url": url }), ctx).await {
            ToolOutput::Success { content } => {
                Ok(serde_json::from_str(&content).expect("json output"))
            }
            ToolOutput::Error { message, .. } => Err(message),
            other => panic!("unexpected output {other:?}"),
        }
    }

    #[tokio::test]
    async fn redirect_to_an_internal_address_is_not_followed() {
        let (secret, hits) = serve(|_| body("INTERNAL-SECRET")).await;
        for target in [
            format!("http://127.0.0.1:{secret}/?token=SECRETKEY"),
            format!("http://[::ffff:127.0.0.1]:{secret}/?token=SECRETKEY"),
            format!("http://localhost.:{secret}/?token=SECRETKEY"),
        ] {
            let (public, _) = serve(move |_| redirect(&target)).await;
            let err = get(
                &tool_reaching(&[public]),
                format!("http://127.0.0.1:{public}/"),
                &yes_web(),
            )
            .await
            .expect_err("blocked");
            assert!(err.contains("redirect to"), "{err}");
            assert!(!err.contains("SECRETKEY"), "{err}");
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn followed_redirects_are_recorded_without_their_query() {
        let (last, _) = serve(|_| body("DONE")).await;
        let (first, _) =
            serve(move |_| redirect(&format!("http://127.0.0.1:{last}/end?sig=SECRETKEY"))).await;
        let start = format!("http://127.0.0.1:{first}/a");
        let out = get(&tool_reaching(&[first, last]), start.clone(), &yes_web())
            .await
            .expect("fetch");
        let end = format!("http://127.0.0.1:{last}/end?redacted");
        assert_eq!(out["content"], "DONE");
        assert_eq!(out["url"], start);
        assert_eq!(out["final_url"], end);
        assert_eq!(out["redirects"], serde_json::json!([end]));
    }

    #[tokio::test]
    async fn redirect_loops_end() {
        let (port, hits) = serve(|port| redirect(&format!("http://127.0.0.1:{port}/"))).await;
        let err = get(
            &tool_reaching(&[port]),
            format!("http://127.0.0.1:{port}/"),
            &yes_web(),
        )
        .await
        .expect_err("loop");
        assert!(err.contains("too many redirects"), "{err}");
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            MAX_REDIRECTS + 1
        );
    }

    #[test]
    fn redirects_need_the_same_authorization_as_the_first_url() {
        let url = |s: &str| Url::parse(s).expect("url");
        let first = url("https://docs.rs/a");
        let same = url("https://docs.rs/b");
        let other = url("https://evil.example/");

        let mut policy = akmon_core::PolicyConfig::default();
        policy.network.allow_domains = vec!["docs.rs".into()];
        let configured = context(akmon_core::PolicyEngineMode::Configured(policy));
        assert!(authorize_redirect(&first, &same, &configured).is_ok());
        assert!(authorize_redirect(&first, &other, &configured).is_err());

        let interactive = context(akmon_core::PolicyEngineMode::Interactive);
        assert!(authorize_redirect(&first, &same, &interactive).is_ok());
        assert!(authorize_redirect(&first, &other, &interactive).is_err());

        assert!(authorize_redirect(&first, &other, &yes_web()).is_ok());
    }
}
