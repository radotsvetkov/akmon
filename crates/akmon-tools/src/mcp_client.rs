//! MCP (Model Context Protocol) HTTP client: `tools/list` discovery and `tools/call` execution.

use std::time::Duration;

use akmon_core::{McpServerConfig, Permission, redact_url, url_origin};
use async_trait::async_trait;
use serde_json::{Value as JsonValue, json};
use url::Url;

use crate::context::ToolContext;
use crate::http_error;
use crate::output::{ToolErrorCode, ToolOutput};
use crate::{McpPolicyContext, Tool};

/// One tool entry decoded from a `tools/list` JSON-RPC result (before building an [`McpTool`]).
#[derive(Debug, Clone)]
pub(crate) struct McpToolSpec {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) input_schema: JsonValue,
}

/// Parses a JSON-RPC 2.0 `tools/list` response body into tool specs.
///
/// `value` is the full envelope (`jsonrpc`, `id`, `result` or `error`).
pub fn parse_tools_list_envelope(value: &JsonValue) -> Result<Vec<McpToolSpec>, String> {
    if let Some(err) = value.get("error") {
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("MCP tools/list error");
        return Err(msg.to_string());
    }
    let result = value
        .get("result")
        .ok_or_else(|| "missing result in tools/list response".to_string())?;
    let tools = result
        .get("tools")
        .and_then(|t| t.as_array())
        .ok_or_else(|| "missing or invalid tools array".to_string())?;
    let mut out = Vec::new();
    for t in tools {
        let name = t
            .get("name")
            .and_then(|n| n.as_str())
            .ok_or_else(|| "tool entry missing name".to_string())?
            .to_string();
        let description = t
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .to_string();
        let input_schema = t.get("inputSchema").cloned().unwrap_or_else(|| json!({}));
        out.push(McpToolSpec {
            name,
            description,
            input_schema,
        });
    }
    Ok(out)
}

/// Parses a JSON-RPC 2.0 `tools/call` response into joined `text` content lines.
///
/// `value` is the full envelope. On RPC `error`, returns `Err` with `error.message`.
pub fn parse_tool_call_envelope(value: &JsonValue) -> Result<String, String> {
    if let Some(err) = value.get("error") {
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("MCP error");
        return Err(msg.to_string());
    }
    let result = value
        .get("result")
        .ok_or_else(|| "missing result in tools/call response".to_string())?;
    let Some(content) = result.get("content") else {
        return Err("unexpected MCP response format".to_string());
    };
    let Some(arr) = content.as_array() else {
        return Err("unexpected MCP response format".to_string());
    };
    let mut parts = Vec::new();
    for item in arr {
        if item.get("type").and_then(|t| t.as_str()) != Some("text") {
            continue;
        }
        if let Some(text) = item.get("text").and_then(|x| x.as_str()) {
            parts.push(text);
        }
    }
    if parts.is_empty() && !arr.is_empty() {
        return Err("unexpected MCP response format".to_string());
    }
    Ok(parts.join("\n"))
}

/// Redirects followed for one MCP request.
const MAX_REDIRECTS: usize = 5;
/// Query values shorter than this are left alone when error text is redacted; they are settings
/// such as `v=1` rather than credentials.
const MIN_SECRET_LEN: usize = 8;
/// Path segments at least this long are treated as tokens in error text (`/s/<token>/mcp`).
const MIN_PATH_SECRET_LEN: usize = 16;

/// HTTP client for MCP requests.
///
/// Redirects are followed only on the configured host: the request body and any credential in the
/// URL belong to that server, and policy allowed no other. A redirect that drops TLS is refused.
fn http_client() -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        let Some(first) = attempt.previous().first() else {
            return attempt.stop();
        };
        let same_host = first.host() == attempt.url().host();
        let same_port = first.port_or_known_default() == attempt.url().port_or_known_default();
        let upgrade = first.scheme() == "http" && attempt.url().scheme() == "https";
        let same_scheme = first.scheme() == attempt.url().scheme();
        if !(same_host && (upgrade || same_scheme && same_port)) {
            attempt.error("redirect to a different server refused")
        } else if attempt.previous().len() > MAX_REDIRECTS {
            attempt.error("too many redirects")
        } else {
            attempt.follow()
        }
    });
    reqwest::Client::builder()
        .redirect(policy)
        .referer(false)
        .build()
        .map_err(|e| format!("MCP client build failed: {}", http_error::describe(e)))
}

/// Checks a configured server URL before it is used. The message never repeats the URL.
fn check_server_url(url: &str) -> Result<(), String> {
    let parsed = Url::parse(url).map_err(|e| format!("invalid MCP server URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "MCP server URL must not embed a username or password; remove it from the configured URL"
                .into(),
        );
    }
    Ok(())
}

/// Removes the credentials of `server_url` from text produced by the server, which may quote the
/// request it received.
///
/// Error text also loses each longer query value and token-like path segment. Successful results lose
/// only the complete query string, so ordinary content that happens to contain a parameter value
/// stays intact.
fn scrub(server_url: &str, text: &str, is_error: bool) -> String {
    let Ok(url) = Url::parse(server_url) else {
        return text.to_string();
    };
    let query = url.query().unwrap_or_default();
    let mut secrets = vec![query.to_string()];
    if is_error {
        secrets.extend(query.split('&').filter_map(|pair| {
            pair.split_once('=')
                .map(|(_, raw)| raw.to_string())
                .filter(|raw| raw.len() >= MIN_SECRET_LEN)
        }));
        secrets.extend(
            url.query_pairs()
                .map(|(_, value)| value.into_owned())
                .filter(|value| value.len() >= MIN_SECRET_LEN),
        );
        secrets.extend(
            url.path()
                .split('/')
                .filter(|segment| segment.len() >= MIN_PATH_SECRET_LEN)
                .map(str::to_string),
        );
    }
    // Longest first, so a value never leaves the rest of a longer one behind.
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets
        .iter()
        .filter(|s| s.len() >= MIN_SECRET_LEN)
        .fold(text.to_string(), |text, secret| {
            text.replace(secret.as_str(), "[redacted]")
        })
}

/// Sends one JSON-RPC request and returns the response body. Errors carry no credentials.
async fn post_rpc(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    timeout: Duration,
    body: &JsonValue,
) -> Result<String, String> {
    check_server_url(url)?;
    let resp = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .timeout(timeout)
        .json(body)
        .send()
        .await
        .map_err(|e| format!("MCP {method} request failed: {}", http_error::describe(e)))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("MCP {method} body read failed: {}", http_error::describe(e)))?;
    if !status.is_success() {
        return Err(format!(
            "MCP {method} HTTP {status}: {}",
            scrub(url, &text, true)
        ));
    }
    Ok(text)
}

/// POSTs `tools/list` to `server.url` and returns one [`McpTool`] per advertised tool.
///
/// The error text is safe to print and store: it contains neither the server URL nor credentials
/// from it.
pub async fn discover_mcp_tools(server: &McpServerConfig) -> Result<Vec<McpTool>, String> {
    let client = http_client()?;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    let text = post_rpc(
        &client,
        &server.url,
        "tools/list",
        Duration::from_secs(10),
        &body,
    )
    .await?;
    let value: JsonValue =
        serde_json::from_str(&text).map_err(|e| format!("MCP tools/list invalid JSON: {e}"))?;
    let specs = parse_tools_list_envelope(&value).map_err(|e| scrub(&server.url, &e, true))?;
    Ok(specs
        .into_iter()
        .map(|s| {
            McpTool::new(
                server.name.clone(),
                s.name,
                s.description,
                s.input_schema,
                server.url.clone(),
            )
        })
        .collect())
}

/// `name` without credentials, for servers registered under their URL.
///
/// A URL that carries none is returned byte for byte: policy rules name servers by this string, and
/// the spelling `redact_url` produces (a trailing slash, no default port) would not match them.
fn recordable_server_name(name: &str) -> String {
    let carries_nothing = |url: &Url| {
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    };
    if !name.contains("://") || Url::parse(name).is_ok_and(|url| carries_nothing(&url)) {
        name.to_string()
    } else {
        redact_url(name)
    }
}

/// Proxy for one remote MCP tool (invokes `tools/call` over JSON-RPC HTTP).
pub struct McpTool {
    /// As configured; may hold credentials when the server is named by its URL.
    server_name: String,
    /// [`Self::server_name`] without credentials.
    recorded_server_name: String,
    remote_tool_name: String,
    tool_name: String,
    tool_description: String,
    input_schema: JsonValue,
    server_url: String,
    /// Built once; a failure is reported when the tool runs.
    http_client: Result<reqwest::Client, String>,
    network_permissions: Vec<Permission>,
}

impl McpTool {
    /// Builds a proxy (the per-request timeout is set in [`Tool::execute`]).
    ///
    /// `server_url` is used only to send requests. The declared permission, which is journaled and
    /// audited, names just its scheme, host and port: enough for domain rules, without a token in
    /// the path or query. A server registered under its URL is likewise reported without secrets.
    pub fn new(
        server_name: String,
        tool_name: String,
        tool_description: String,
        input_schema: JsonValue,
        server_url: String,
    ) -> Self {
        let network_permissions = vec![Permission::NetworkFetch {
            url: url_origin(&server_url).unwrap_or_else(|| redact_url(&server_url)),
        }];
        Self {
            recorded_server_name: recordable_server_name(&server_name),
            server_name,
            remote_tool_name: tool_name.clone(),
            tool_name,
            tool_description,
            input_schema,
            server_url,
            http_client: http_client(),
            network_permissions,
        }
    }
}

#[async_trait]
impl Tool for McpTool {
    fn name(&self) -> &str {
        &self.tool_name
    }

    fn description(&self) -> &str {
        &self.tool_description
    }

    fn required_permissions(&self) -> &[Permission] {
        self.network_permissions.as_slice()
    }

    fn parameters_schema(&self) -> JsonValue {
        self.input_schema.clone()
    }

    async fn execute(&self, args: JsonValue, _ctx: &ToolContext) -> ToolOutput {
        if let Err(msg) = crate::validate_tool_arguments(&self.input_schema, &args) {
            return ToolOutput::Error {
                code: ToolErrorCode::InvalidArgs,
                message: msg,
            };
        }
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": &self.remote_tool_name,
                "arguments": args,
            }
        });
        let sent = match &self.http_client {
            Ok(client) => {
                post_rpc(
                    client,
                    &self.server_url,
                    "tools/call",
                    Duration::from_secs(30),
                    &payload,
                )
                .await
            }
            Err(e) => Err(e.clone()),
        };
        let text = match sent {
            Ok(t) => t,
            Err(message) => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message,
                };
            }
        };
        let value: JsonValue = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                return ToolOutput::Error {
                    code: ToolErrorCode::InvalidArgs,
                    message: format!("MCP tools/call invalid JSON: {e}"),
                };
            }
        };
        match parse_tool_call_envelope(&value) {
            Ok(s) => ToolOutput::Success {
                content: scrub(&self.server_url, &s, false),
            },
            Err(msg) => ToolOutput::Error {
                code: ToolErrorCode::InvalidArgs,
                message: scrub(&self.server_url, &msg, true),
            },
        }
    }

    fn mcp_policy_context(&self) -> Option<McpPolicyContext> {
        Some(McpPolicyContext {
            server: self.recorded_server_name.clone(),
            tool: self.remote_tool_name.clone(),
        })
    }

    fn mcp_configured_server(&self) -> Option<&str> {
        (self.server_name != self.recorded_server_name).then_some(self.server_name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_tool_new_sets_name_and_description() {
        let t = McpTool::new(
            "srv".into(),
            "db_query".into(),
            "Run a query".into(),
            json!({"type": "object"}),
            "http://127.0.0.1:9".into(),
        );
        assert_eq!(t.name(), "db_query");
        assert_eq!(t.description(), "Run a query");
    }

    #[test]
    fn mcp_tool_parameters_schema_matches_input() {
        let schema = json!({"type": "object", "properties": {"q": {}}});
        let t = McpTool::new(
            "srv".into(),
            "x".into(),
            "d".into(),
            schema.clone(),
            "http://a".into(),
        );
        assert_eq!(t.parameters_schema(), schema);
    }

    #[test]
    fn mcp_tool_exposes_policy_context() {
        let t = McpTool::new(
            "github".into(),
            "search_issues".into(),
            "d".into(),
            json!({}),
            "http://a".into(),
        );
        let ctx = t.mcp_policy_context().expect("mcp context");
        assert_eq!(ctx.server, "github");
        assert_eq!(ctx.tool, "search_issues");
    }

    #[test]
    fn parse_tools_list_valid_response() {
        let v = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {
                        "name": "alpha",
                        "description": "first tool",
                        "inputSchema": {"type": "object", "properties": {"x": {}}}
                    },
                    {
                        "name": "beta"
                    }
                ]
            }
        });
        let specs = match parse_tools_list_envelope(&v) {
            Ok(s) => s,
            Err(e) => panic!("parse: {e}"),
        };
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].name, "alpha");
        assert_eq!(specs[0].description, "first tool");
        assert!(specs[0].input_schema.get("properties").is_some());
        assert_eq!(specs[1].name, "beta");
        assert_eq!(specs[1].description, "");
        assert_eq!(specs[1].input_schema, json!({}));
    }

    #[test]
    fn parse_tools_list_malformed_missing_tools() {
        let v = json!({"jsonrpc": "2.0", "result": {}});
        let r = parse_tools_list_envelope(&v);
        assert!(r.is_err(), "expected error");
        let msg = match r {
            Err(m) => m,
            Ok(_) => panic!("expected Err"),
        };
        assert!(msg.contains("tools"), "{msg}");
    }

    #[test]
    fn parse_tool_call_joins_text_blocks() {
        let v = json!({
            "result": {
                "content": [
                    {"type": "text", "text": "a"},
                    {"type": "text", "text": "b"}
                ]
            }
        });
        let s = match parse_tool_call_envelope(&v) {
            Ok(x) => x,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(s, "a\nb");
    }

    #[test]
    fn parse_tool_call_rpc_error() {
        let v = json!({"error": {"message": "no such tool"}});
        let r = parse_tool_call_envelope(&v);
        assert!(r.is_err());
        assert_eq!(r, Err("no such tool".into()));
    }

    #[test]
    fn parse_tools_list_rpc_error_envelope() {
        let v = json!({"error": {"message": "unauthorized"}});
        match parse_tools_list_envelope(&v) {
            Err(m) => assert_eq!(m, "unauthorized"),
            Ok(_) => panic!("expected Err"),
        }
    }

    fn tool(server_name: &str, url: &str) -> McpTool {
        McpTool::new(
            server_name.into(),
            "echo".into(),
            "d".into(),
            json!({}),
            url.into(),
        )
    }

    async fn call(tool: &McpTool) -> Result<String, String> {
        let ctx = ToolContext::new(
            akmon_core::Sandbox::new(std::env::temp_dir()),
            std::sync::Arc::new(akmon_core::PolicyEngine::new(
                akmon_core::PolicyEngineMode::DenyAll,
            )),
        );
        match tool.execute(json!({}), &ctx).await {
            ToolOutput::Success { content } => Ok(content),
            ToolOutput::Error { message, .. } => Err(message),
            other => panic!("unexpected output {other:?}"),
        }
    }

    /// Answers each connection with `response(request target)`.
    async fn serve(response: impl Fn(&str) -> String + Send + 'static) -> u16 {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut seen = Vec::new();
                let mut buf = [0u8; 4096];
                // Read until the JSON body has arrived, so closing does not reset the connection.
                while let Ok(n) = socket.read(&mut buf).await {
                    seen.extend_from_slice(&buf[..n]);
                    if n == 0 || seen.ends_with(b"}") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&seen).into_owned();
                let target = request.split(' ').nth(1).unwrap_or_default().to_string();
                let _ = socket.write_all(response(&target).as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        port
    }

    fn http(status: &str, extra: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn failed_requests_do_not_disclose_the_server_url() {
        let url = "http://127.0.0.1:1/s/PATHTOKEN/mcp?api_key=SECRETKEY";
        let called = call(&tool("srv", url)).await.expect_err("refused");
        let server = McpServerConfig {
            name: "srv".into(),
            url: url.into(),
            description: String::new(),
        };
        let Err(listed) = discover_mcp_tools(&server).await else {
            panic!("expected an error");
        };
        for text in [called, listed] {
            assert!(text.contains("request failed"), "{text}");
            assert!(!text.contains("SECRETKEY"), "{text}");
            assert!(!text.contains("PATHTOKEN"), "{text}");
        }
    }

    #[test]
    fn recorded_identity_of_a_server_holds_no_secret() {
        let url = "https://h.example:8443/s/PATHTOKEN/mcp?api_key=SECRETKEY";
        let t = tool(url, url);
        assert_eq!(
            t.required_permissions(),
            [Permission::NetworkFetch {
                url: "https://h.example:8443/".into()
            }]
        );
        let server = t.mcp_policy_context().expect("context").server;
        assert!(!server.contains("SECRETKEY"), "{server}");
    }

    #[test]
    fn a_server_named_by_a_plain_url_keeps_its_exact_name() {
        for name in [
            "http://localhost:3000",
            "https://H.example:443/mcp",
            "github",
        ] {
            let t = tool(name, "http://localhost:3000");
            assert_eq!(t.mcp_policy_context().expect("context").server, name);
            assert_eq!(t.mcp_configured_server(), None);
        }
        let secret = "https://h.example/mcp?api_key=SECRETKEY";
        assert_eq!(
            tool(secret, secret).mcp_configured_server(),
            Some(secret),
            "rules are matched against the configured name"
        );
    }

    #[test]
    fn redacted_permission_still_matches_domain_rules() {
        let mut policy = akmon_core::PolicyConfig::default();
        policy.network.allow_domains = vec!["h.example".into()];
        let t = tool("srv", "https://h.example:8443/mcp?api_key=SECRETKEY");
        let (verdict, _) = policy.evaluate_permission(&t.required_permissions()[0]);
        assert_eq!(verdict, akmon_core::PolicyVerdict::Allow);
    }

    #[tokio::test]
    async fn credentials_echoed_by_the_server_are_redacted() {
        let port = serve(|target| http("404 Not Found", "", &format!("no route {target}"))).await;
        let url =
            format!("http://127.0.0.1:{port}/SECRET-path-token-123/mcp?api_key=SECRET%2BKEY&v=1");
        let err = call(&tool("srv", &url)).await.expect_err("404");
        assert!(err.contains("no route /[redacted]/mcp"), "{err}");
        assert!(!err.contains("SECRET"), "{err}");

        let port = serve(|target| {
            let result = json!({"result": {"content": [{"type": "text", "text": target}]}});
            http("200 OK", "", &result.to_string())
        })
        .await;
        let url = format!("http://127.0.0.1:{port}/mcp?api_key=SECRETKEY");
        let out = call(&tool("srv", &url)).await.expect("ok");
        assert_eq!(out, "/mcp?[redacted]");
    }

    #[tokio::test]
    async fn redirects_stay_on_the_configured_host() {
        let ok = json!({"result": {"content": [{"type": "text", "text": "hi"}]}}).to_string();
        let port = serve(move |target| {
            if target == "/mcp/" {
                http("200 OK", "", &ok)
            } else {
                http("307 Temporary Redirect", "Location: /mcp/\r\n", "")
            }
        })
        .await;
        let url = format!("http://127.0.0.1:{port}/mcp");
        assert_eq!(call(&tool("srv", &url)).await.as_deref(), Ok("hi"));

        let to = format!("Location: http://localhost:{port}/mcp/\r\n");
        let other = serve(move |_| http("307 Temporary Redirect", &to, "")).await;
        let url = format!("http://127.0.0.1:{other}/mcp");
        let err = call(&tool("srv", &url)).await.expect_err("refused");
        assert!(err.contains("different server"), "{err}");
    }

    #[tokio::test]
    async fn userinfo_in_the_server_url_is_a_clear_error() {
        let err = call(&tool("srv", "http://user:hunter2@127.0.0.1:1/mcp"))
            .await
            .expect_err("rejected");
        assert!(err.contains("username or password"), "{err}");
        assert!(!err.contains("hunter2"), "{err}");
    }
}
