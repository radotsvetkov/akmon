# Security model

Documented for Akmon `3.1.3`.

Akmon is an evidence and verification layer for AI agents. Its security model has two halves, and they are deliberately separate.

The first half is the verification layer, which is the product. A third party can check a signed AGEF bundle offline with `agef-verify`, and its signature with plain `openssl`. The check relies on a public key you already hold. It shows that the record has not changed since it was signed and which key signed it. It cannot show that the producer recorded everything, or recorded it truthfully.

The second half is the runtime control surface of Akmon's own reference agent. When you run the bundled agent, side effects pass through typed permissions, sandbox boundaries, and policy. They do not apply to an imported third-party trace. An OpenTelemetry import records what the trace contained, and is marked `full`, `partial` or `structural` by how much content it carried.

This page covers both halves. Read it as: what a verifier can rely on without trusting you, then what the reference agent enforces at runtime.

## What the verification layer guarantees

These checks work the same way whoever produced the session.

- Integrity. AGEF objects are SHA-256 content-addressed and the event chain is hash-linked. Any change to any recorded byte changes the head, and the head is what gets signed. `akmon bundle verify` and the standalone `agef-verify` recompute the chain and reject a bundle that does not match.
- Authorship. An optional offline Ed25519 signature (`akmon bundle sign`) covers the session head through the canonical `AGEF-SIG-v1` statement. A verifier checks it against a public key supplied out of band. No network, no Akmon install required for the math: `akmon bundle prove-openssl` emits the exact bytes and the `openssl pkeyutl -verify` command.
- Accountability. An optional operator attestation (`akmon bundle attest`) records a separately signed `AGEF-OPERATOR-v1` claim about the accountable person. Verification attaches trust to the attesting key, never to the self-asserted `operator_id`, `role`, or `org` strings. A name is only as trustworthy as the key that signed it, and that key trust is established out of band.
- Time. An optional RFC 3161 timestamp (`akmon bundle timestamp`) shows that a signature or session head existed no later than the time a timestamp authority states. It counts when it verifies against that authority's CA certificate, which you supply with `--tsa-ca`. See [Trusted timestamps](../guides/trusted-timestamps.md).

None of these proves that everything was recorded. No tool can. See [Trust model](../concepts/trust-model.md).

### Trust attaches to keys, not to strings

The `operator_id`, `role`, and `org` fields in an attestation are self-asserted strings carried verbatim. The only trust signal is whether a distinct attestation verifies against a key you supplied with `--operator-key`. A session attested with no trusted key on hand reports an unverified status, which is not a failure on its own, just an absence of established trust. You decide which keys to trust, and you do that through your own out-of-band process.

### Offline and producer-independent

A signature check needs three inputs: the signed statement bytes, the detached signature, and a public key the verifier already trusts. `akmon bundle prove-openssl` writes all three to a directory and prints the `openssl` command. Stock OpenSSL 3.x verifies it. That checks the signature. `agef-verify` also checks that the bundle's contents match what was signed, so run both.

## Capture level

The capture level says how much content a record holds.

- A reference-agent session, run by Akmon's own bundled agent, records `full` capture and can be replayed in the journal where it was recorded.
- An OpenTelemetry import (`akmon otel import` or `akmon seal <trace.json>`) records what the trace carried. It is labelled `full` only when every content slot is real; otherwise it is `partial` or `structural`, and `akmon bundle verify --require-capture full` fails on it. `akmon replay` refuses an import at any level: it is a record, not a replayable execution.
- A record whose configuration is missing, redacted or unrecognised has the level `unknown`. Redacted content is listed in every report.

`unknown` and any redacted content also fail `--require-capture full`.

`--require-capture full` is the gate to use when a workflow must reject anything weaker than a full recording. Capture level is part of the record, so a verifier sees it and decides whether it is enough. `full` means every recorded call has its content. It does not mean every call was recorded. See [Capture levels](../concepts/capture-levels.md).

## The reference agent runtime: side-effect control

The rest of this page concerns Akmon's own reference agent. The risk it manages is not model output text. The risk is model-triggered side effects:

- writing files,
- running shell commands,
- accessing network resources,
- mutating git state.

The reference agent mediates each of these through sandboxing, typed permissions, and policy, and records every decision in the audit chain. None of it applies to imported third-party traces, which carry only what the producing agent emitted.

## Sandbox boundaries

File operations are constrained to project boundaries. Path traversal attempts are blocked. This prevents prompt-driven writes to unrelated filesystem locations in normal operation.

## Permission classes

| Class | Typical actions | Default posture |
| --- | --- | --- |
| Read | list/read/search | easier to auto-approve (`--yes`) |
| Write | write/edit/patch | requires explicit confirmation/policy allow |
| Shell | command execution | allowlisted/confirmed paths |
| Network | web fetch, MCP calls | web fetch asks or follows policy; MCP needs policy rules |
| Git mutating | add/commit/restore/etc. | confirmed or explicitly policy-approved |

When nobody can answer (with `--output json`, or without a terminal), a request that needs approval is denied. The denial is listed in the run report as `unattended_denials`. See [Headless mode](../usage/headless.md).

Under a configured policy, a tool that declares no permissions is denied, except `ask_followup`.

## Diff-first approvals

For file changes, Akmon can present unified diffs before final approval. This gives human review at the moment side effects happen, not only at the end.

For automation and CI, file-modifying tools also expose `dry_run` validation:

- run `patch` / `apply_patch` / `edit` / `write_file` with `dry_run: true`,
- inspect the returned `file_change_set` (`mode: "dry_run"`, `summary`, `risk`, per-file `changes`),
- execute the same tool call without `dry_run` only when risk and diffs are acceptable.

## Policy-as-code (`Configured`)

`Configured` policy mode supports declarative allow/deny rules for:

- filesystem read/write paths,
- shell command prefixes,
- network domains,
- tool names,
- MCP server names and MCP tool names.

Evaluation is deterministic: explicit deny wins, and the most specific matching rule is selected within each rule list.

### MCP governance hardening (fail-closed)

MCP tool calls are governed by dedicated policy dimensions:

- `mcp.servers.allow` / `mcp.servers.deny`
- `mcp.tools.allow` / `mcp.tools.deny`

Execution posture is fail-closed:

- missing MCP context (server/tool) denies,
- ambiguous MCP context denies,
- parent policy modes without configured MCP rules deny,
- explicit deny rules win over allow matches.

MCP calls still pass normal permission checks after MCP policy approval. There is no bypass path.

## Enterprise policy profiles and packs

Akmon supports reusable policy governance inputs for org rollout:

- built-in profiles (`dev`, `staging`, `prod`),
- policy packs loaded from `.akmon/policy-packs/*.toml|json`,
- a project-local policy file (`.akmon/policy.toml` or `.akmon/policy.json`),
- an optional CLI override (`--policy-override`).

Precedence is explicit and deterministic:

`profile < packs < project-local < CLI override`

This enables staged hardening from development to production without changing the underlying permission classes. See [Policy profiles and packs](./policy-profiles.md) for the full rollout model, and for [where policies apply](./policy-profiles.md#where-policies-apply). Rules that come with a project can take permissions away, but not grant any. In 3.1.2 and earlier they could allow actions in `akmon --task`.

Recommended posture:

- `dev`: fast local iteration with controlled side effects.
- `staging`: tighter shell/network/tool posture for pre-prod automation.
- `prod`: explicit-deny heavy posture with minimal mutation surface.

The run report and the legacy evidence file hold a hash of the effective policy (`policy_hash`), so CI can see when the policy changed. The hash is not in the signed bundle.

## Network and SSRF posture

`web_fetch` refuses private, loopback, link-local, shared and reserved addresses, including the IPv6 forms that carry an IPv4 address. It checks the addresses a name resolves to when it connects. Behind an HTTP proxy, the proxy resolves the name, so that last check does not cover it.

Redirects are followed one at a time, at most five, and each hop is checked again. A redirect to another host needs its own approval unless a policy or `--yes-web` allows it.

## Files and git

**Akmon's own files stay in the project.** Some files are read and written without a question: `AKMON.md`, the files in `.akmon`, and instruction files of other tools that `akmon init` can use. A project from someone else can contain symbolic links at these names, so since 3.1.3:

- Akmon reads through a link only if it leads to another instruction file in the same project, such as `AKMON.md → AGENTS.md`. A manifest such as `package.json` may lead to another file of the same name in the project. `akmon --task` stops with exit code `2` if `AKMON.md` leads elsewhere. The terminal UI says so and starts without it.
- Akmon never writes through a link at the file name. It replaces the link.
- `.akmon` and its `audit`, `evidence`, `plans` and `specs` folders may be links only if they stay inside the project and out of `.git`. Otherwise Akmon does not start, and says which path is the problem. This also applies to `--audit-log` and `--evidence-path` inside the project. Paths outside the project are your choice.

These links are followed whatever your read rules say about the target. Your rules decide what the model can reach with its tools.

`search` skips `.git` and environment files such as `.env`, `.envrc` and `.env.local` unless you name them or a policy decides. The `git` tool keeps files that policy denies reading out of its output, and [runs no programs of the repository](./git.md#programs-in-the-git-configuration) while it only reads.

Shell rules are weaker than they look. They compare text. A policy that allows `git log` can still print a committed file that is denied by name, for example through a whole-tree diff. Use the `git` tool where read rules matter, and keep shell allow rules narrow. See [Git integration](./git.md) and [Policy profiles](./policy-profiles.md).

## Secrets handling

Operational guidance:

- the session journal and bundles hold prompts, tool output and file contents in clear text. Remove secrets with [`akmon redact`](../reference/redact.md) before you share a bundle,
- a new journal is created readable by its owner only (directory `0700`, database `0600` on unix). The same modes apply to `~/.akmon` and its saved conversations since 3.1.2, and `0600` to `~/.akmon/config.toml`,
- files that Akmon writes into the project's `.akmon` folder follow your umask. Exported transcripts, plans and the handoff note hold text of the conversation,
- keep keys in environment variables or secured config paths,
- never paste production credentials into prompts,
- rotate credentials immediately if leakage is suspected,
- store signing keys (the `.pk8` files from `akmon bundle keygen`) the way you would store any private signing material. Akmon writes them `0600` on unix, but their security after that is your custody process.

## What `--yes` is and is not

`--yes` is a productivity flag, not a blanket "do anything" bypass. It approves reads. Writes and shell commands still need your approval on a terminal, and are denied when nobody can be asked, unless a policy allows them.

## Reliability metrics are observability only

Run and evidence reliability counters (tool success rates, denials, retries, timeouts) are for operational visibility only. They do not grant permissions and do not bypass policy enforcement.

## Common mistakes and troubleshooting

- Mistake: treating a `partial` or `structural` OTEL import as if it were a full recording.
  - Fix: gate strict workflows with `agef-verify --require-capture full`, and use replay only on reference-agent sessions.
- Mistake: trusting an operator name because it appears in a bundle.
  - Fix: trust the attesting key. Verify with `--operator-key` and establish key trust out of band.
- Mistake: enabling broad shell access in unattended workflows.
  - Fix: restrict with precise allow patterns in a `prod` profile or pack.
- Mistake: assuming audit logs replace code review.
  - Fix: use logs plus normal review and CI controls.
- Mistake: storing sensitive logs or signing keys in version control.
  - Fix: keep `.akmon/` artifacts and key material out of source control unless policy requires it.

## See also

- [Audit log](./audit-log.md)
- [Evidence artifact](./evidence.md)
- [Policy profiles and packs](./policy-profiles.md)
- [Security policy](../security.md)
