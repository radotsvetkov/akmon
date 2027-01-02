# Audit log

Documented for Akmon `3.1.3`.

The audit log is the hash-linked decision trail of a reference-agent session. When Akmon's own bundled agent runs, it writes a per-session JSONL audit log where each row is hash-linked to the row before it. Policy decisions and tool outcomes are recorded in order.

This is a legacy, producer-side artifact of the reference agent. It is not signed. The record to hand to a third party is the sealed session bundle (`akmon seal <session-id> --key signer.pk8`). OpenTelemetry imports do not produce this log.

## Why this matters

When an AI agent changes something, "it changed some files" is not enough to put in front of a reviewer or an auditor. The audit log answers the operational questions:

- what the model requested,
- what the policy allowed, denied, or prompted on,
- what commands and files were executed,
- when and why a session stopped.

The hash chain shows accidental damage and simple edits. It is not signed, so anyone who can write the file can rebuild the whole chain. A third party needs the signed bundle.

## Log location

Typical path:

```text
.akmon/audit/<session-id>.jsonl
```

The session id is shown in the UI and in the run output.

`--audit-log <PATH>` chooses another file. In the terminal UI that file gets the first session that records something. Later sessions, after `/reset` or `/model` for example, use the default path, and the transcript names it.

A path inside the project must not lead out of it through a symbolic link. Akmon then stops before the run, with exit code `2`. See [Files and git](./security.md#files-and-git).

## Verification

```bash
akmon audit verify .akmon/audit/<session-id>.jsonl
akmon --output json audit verify .akmon/audit/<session-id>.jsonl
```

`akmon audit verify` is deprecated in 3.0.0: it still works, prints a warning, and is hidden from `--help`. For evidence you hand over, verify the sealed bundle with [`akmon bundle verify`](../reference/bundle-verify.md) or [`agef-verify`](../reference/agef-verify.md).

Exit codes:

- `0`: chain valid
- `1`: invalid, missing, or tampered audit file

## Typical event categories

- policy decisions (`allow`, `deny`, `prompted`),
- tool lifecycle (requested, executed, completed, failed),
- usage and cost-related summaries,
- session lifecycle transitions (start, done, error).

Each JSONL row also includes tamper-evident chain metadata:

- `schema_version` (`"audit_chain.v1"`),
- `event_index`,
- `prev_hash`,
- `event_hash`,
- an optional `session_final_hash` on the final row.

Example lines:

```json
{"schema_version":"audit_chain.v1","event_index":0,"event_hash":"...","event_kind":"policy_evaluation","timestamp":"2026-04-06T14:23:11Z","permission":"write_file","path":"src/main.rs","verdict":"allow","reason":"user confirmed"}
{"schema_version":"audit_chain.v1","event_index":1,"prev_hash":"...","event_hash":"...","session_final_hash":"...","event_kind":"tool_call","timestamp":"2026-04-06T14:23:15Z","tool":"shell","args":{"command":"cargo check"},"result":"ok"}
```

Downstream parsers should deserialize each line as `AuditChainRecord` and read the original event payload from `.event` (flattened fields like `event_kind` remain present in JSON).

## How the audit log relates to the verification layer

The audit chain is the runtime ledger. The evidence artifact and the AGEF bundle are the portable, signable records built on top of it.

- For replay workflows, pair this audit chain with the CLI JSON `replay_metadata` hashes (`policy_hash`, `config_hash`, `tool_registry_hash`, and the optional `prompt_assembly_hash`) to validate run prerequisites before replaying.
- Akmon [evidence artifacts](./evidence.md) (`.akmon/evidence/<session-id>.json`) include the linked `audit_log_path`, the audit validation result, and the final chain hash, so CI can verify replay, audit, and tool/file outcomes together.
- A signed AGEF bundle then carries the whole session head under an offline Ed25519 signature, so the integrity the audit chain establishes locally can be checked by a third party offline. See [Evidence artifact](./evidence.md) and [Security model](./security.md).

## Migration note

If you previously parsed each line as a plain `AuditEvent`, migrate to `AuditChainRecord` and validate:

- `schema_version == "audit_chain.v1"`,
- monotonic `event_index`,
- `prev_hash`/`event_hash` chain integrity,
- `session_final_hash` only on the final record.

## Useful queries

```bash
# show only denied actions
jq 'select(.verdict? == "deny")' .akmon/audit/*.jsonl

# list all file-write decisions
jq 'select(.permission? == "write_file")' .akmon/audit/*.jsonl
```

## Retention and operations

- treat audit logs as operational artifacts,
- check your retention duties before you delete any ([Retention and archiving](../guides/retention.md)),
- avoid committing logs to git unless policy requires it.

To list logs older than a year, for review:

```bash
find .akmon/audit -type f -mtime +365
```

## Common mistakes and troubleshooting

- Missing logs: confirm audit logging is enabled in your workflow or config, and that the run was a reference-agent session (OTEL imports do not produce this chain).
- Unparsable lines: use a line-by-line JSON parser (`jq -c`) and detect malformed rows early.
- Chain verification failure: a line was modified, reordered, or truncated. Re-export the original audit artifact and verify with the same file bytes.
- Secrets concern: logs should not contain API keys. If they appear, rotate keys and report immediately.

See also [Security model](./security.md), [Evidence artifact](./evidence.md), and [Cost transparency](./cost.md).
