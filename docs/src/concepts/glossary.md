# Glossary

Documented for Akmon `3.1.3`.

## Who this is for

Readers who want consistent terminology across Akmon tutorials, references, and review workflows.

## What you will have at the end

- Canonical meanings for Akmon terms used in docs and CI policy discussions.

## Prerequisites

- None.

## Trust and evidence terms

- **AGEF**: the Agent Governance Evidence Format, an open format for portable AI-agent session evidence. SHA-256 content-addressed objects, a hash-linked event chain, and a portable `tar.zst` bundle. Akmon writes AGEF v0.1.3 bundles and the optional timestamps of v0.1.4. The format is the interoperability layer; Akmon is one reference implementation. See the [AGEF specification](https://github.com/radotsvetkov/agef).
- **Bundle**: a portable `.akmon` archive (AGEF `tar.zst`) containing the manifest, the event stream, and the referenced objects, suitable for transport, import, and offline verification. A bundle is the unit you sign, ship, and verify.
- **Head**: the terminal event hash of a session, the single value that commits to the entire hash-linked chain. Because every event links to the prior one, the head fixes the whole record. Signatures are taken over the head, not over individual events.
- **Signature**: an offline Ed25519 signature over the session head, recorded in `manifest.signatures[]` (AGEF v0.1.2). The signed payload is the canonical `AGEF-SIG-v1` statement. It is produced by `akmon bundle sign` with a key from `akmon bundle keygen`, and is verifiable by `akmon bundle verify`, `agef-verify`, or plain `openssl` after `akmon bundle prove-openssl`. It answers who attested to the session, a property internal tamper-evidence alone cannot provide.
- **Operator attestation**: a separately signed `AGEF-OPERATOR-v1` claim recorded in `manifest.operator_attestations[]` (AGEF v0.1.3) that binds the session head to operator identity fields (id, display name, role, org), produced by `akmon bundle attest`. Verification attaches trust to the key, never to the self-asserted string; trust in the name is established out of band. An attested bundle verified without a trusted key reports `unverified_no_key`, which is not a failure on its own.
- **Capture level**: how much of a session's content was recorded: `full`, `partial`, `structural`, or `unknown`. It is part of the signed record. See [Capture levels](./capture-levels.md).
- **Full capture**: every recorded provider request and response and every recorded tool input and output holds real content. Sessions from the bundled reference agent, and OpenTelemetry traces with content capture enabled. Passes `--require-capture full`.
- **Partial capture**: some content slots hold content, some do not. Fails `--require-capture full`.
- **Structural capture**: no content, only the shape of the session (calls, tools, order, timing, outcomes). Typical for OpenTelemetry traces with default settings. Fails `--require-capture full`.
- **Unknown capture**: the capture record is missing, redacted or not recognized. Fails `--require-capture full`.
- **Known omissions**: gaps that the source telemetry or the importer reported, such as skipped operations or spans with a missing parent. An empty list does not prove completeness.
- **Sentinel**: the marker `akmon redact` puts in place of a redacted object. It records the original hash and the reason, and verifiers count it.
- **Seal**: the one-step flow `akmon seal` runs: import or select a session, export, verify, sign, optionally attest and timestamp, and self-verify.
- **Session window**: the first and last event times in a bundle, from the producer's clock. Covered by the head, but not a trusted time. For an imported trace it is the **import window**: when the trace was imported, not when the agent ran.
- **Activity window**: for an imported trace, when the first call started and the last one ended, according to the source telemetry.
- **Unsigned metadata**: manifest fields no signature covers (`created_at`, `ended_at`, producer name and version). Anyone holding the file can edit them.
- **Trusted timestamp**: an RFC 3161 token in `manifest.timestamps[]` (AGEF v0.1.4). It shows that a signature or a head existed no later than a given time, according to a time-stamping authority. Added by `akmon bundle timestamp` or `akmon seal --tsa-url`. See [Trusted timestamps](../guides/trusted-timestamps.md).
- **TSA**: time-stamping authority, the service that issues trusted timestamps. Verifiers need its CA certificate.

## Runtime and review terms

- **Session**: one run context identified by a UUID and recorded as linked events.
- **Artifact**: an output file produced by a run (for example evidence JSON, audit JSONL, or a `.akmon` bundle).
- **Evidence artifact**: the bundled agent's legacy `evidence.v1` JSON run summary. Not signed; the signed evidence is the sealed `.akmon` bundle.
- **Verify**: an integrity check. `akmon verify` validates the on-disk journal hash chain and session invariants; `akmon bundle verify` and `agef-verify` validate a portable bundle, optionally its signature, operator attestation, capture level and timestamp.
- **Replay**: running a recorded session's loop again from its recorded model responses, tool results and permission decisions, and comparing the outcome (`akmon replay`). No model is called and no tool runs. Only sessions from the bundled reference agent replay, and only in the journal where they were recorded, not after import from a bundle; OpenTelemetry imports are refused at any capture level.
- **Policy**: an allow and deny control layer over tool, file, network, and shell actions, including profile and pack merging.
- **Capability**: an action class available to the runtime and model through registered tools and commands.
- **Audit log**: a JSONL chain capturing auditable events for a session (`.akmon/audit/<session-id>.jsonl`).
- **Policy profile**: a built-in baseline policy (`dev`, `staging`, `prod`) selectable by CLI or config.
- **Policy pack**: an operator-maintained TOML or JSON policy layer merged on top of profile defaults.

## Verification

Use this glossary as the canonical reference when terms differ between teams or review templates.

## Troubleshooting

- If a term is missing, check the reference pages first and then update this glossary in the same PR as the feature or docs change.
