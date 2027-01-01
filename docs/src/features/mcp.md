# MCP integration guide

MCP (Model Context Protocol) lets the bundled agent call tools that run on another server: databases, issue trackers, internal APIs.

Akmon speaks MCP over HTTP. It sends JSON-RPC `tools/list` and `tools/call` requests to a URL. It does not start local (stdio) servers, so a server that only offers stdio needs an HTTP bridge in front of it.

## Add a server

```bash
akmon config mcp add internal https://mcp.example.com/rpc
akmon config mcp list
akmon config mcp disable internal
akmon config mcp remove internal
```

This writes an entry to `~/.akmon/config.toml`:

```toml
[[mcp]]
name = "internal"
url = "https://mcp.example.com/rpc"
enabled = true
scope = "user"
```

For one run, pass the URL instead: `akmon --mcp-server https://mcp.example.com/rpc`.

## Allow the tools

**MCP calls are denied unless a policy allows them.** This holds in every mode, also on a terminal. A call passes four checks:

| Rule | Must allow |
| --- | --- |
| `[mcp.servers]` | the server name |
| `[mcp.tools]` | the tool name |
| `[tools]` | the tool name, when the policy has `[tools]` rules; the built-in profiles do |
| `[network]` | the host of the server |

A policy pack for the server above and a tool called `search_issues`:

```toml
[mcp.servers]
allow = ["internal"]

[mcp.tools]
allow = ["search_issues"]

[tools]
allow = ["search_issues"]

[network]
allow_domains = ["mcp.example.com"]
```

```bash
akmon --policy-profile dev --policy-pack .akmon/policy-packs/mcp.toml
```

Notes on the rules:

- Anything not on an allow list is denied already. Do not add `deny = ["*"]`: deny wins over allow, so it blocks the allowed entries too.
- Write the server name exactly as it is configured. A server given by `--mcp-server` is named by its URL.
- A call is denied when the same tool name comes from more than one server.

## URLs and credentials

- A URL with a username or password (`https://user:pass@host/`) does not work. Akmon refuses it.
- A query string such as `?token=...` is sent as configured. Akmon hides it in everything it prints, including `akmon config mcp list --json`, `config mcp show` and `config show --json`. The full URL is in `~/.akmon/config.toml`.
- Redirects to another host or port, or from `https` to `http`, are refused.

Give each server its own narrowly scoped credential. What a tool returns is recorded in the session and ends up in the sealed bundle.

## A small server to test with

```python
#!/usr/bin/env python3
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

TOOLS = [{
    "name": "hello_company",
    "description": "Returns an internal greeting",
    "inputSchema": {"type": "object", "properties": {}},
}]


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        reply = {"jsonrpc": "2.0", "id": request.get("id")}
        if request["method"] == "tools/list":
            reply["result"] = {"tools": TOOLS}
        elif request["method"] == "tools/call" and request["params"]["name"] == "hello_company":
            reply["result"] = {"content": [{"type": "text", "text": "hello from internal system"}]}
        else:
            reply["error"] = {"code": -32601, "message": "unknown method or tool"}
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
```

Run it, then:

```bash
akmon config mcp add hello http://127.0.0.1:8765/
```

`add` reports how many tools the server listed. To let the agent call the tool, allow the server `hello`, the tool `hello_company` and the domain `127.0.0.1`. The built-in profiles deny `127.0.0.1`, so use a policy file of your own with `--policy-override` and no profile.

## Audit fields

Policy and tool rows in the legacy [audit log](./audit-log.md) carry `mcp_server`, `mcp_tool` and, for policy rows, `decision_reason`.

## Troubleshooting

- **A call is denied:** the message in `tool_calls` or the audit row names the check that refused it. Work through the four rules above.
- **The tool is missing:** check that the server is enabled and that `akmon config mcp add` listed tools.
- **`akmon config mcp test` reports a status such as 501:** the test sends a plain request, and a server that answers `POST` only may refuse it. Calls can still work.
- **Slow responses:** return smaller payloads from the server.
