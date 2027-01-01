# How Akmon works

Documented for Akmon `3.1.0`.

## Who this is for

Engineers and architects who want a clear picture of how Akmon records an AI agent session, how the
trust layer attaches without changing that record, and how a third party verifies it offline. This
page describes the model. For the security boundaries, read
[Trust and threat model](./trust-model.md).

## The producer-agnostic model

Akmon is an evidence and verification layer that sits on top of whatever agent you run. There are two
ways a session becomes an Akmon record, and they differ in fidelity. Akmon labels the difference
honestly with a `capture_level` so a reader is never misled.

| Producer | How it enters Akmon | `capture_level` | Replayable | Notes |
| --- | --- | --- | --- | --- |
| Akmon bundled reference agent | Run directly under Akmon | `full` | Yes, deterministically | The full-capture reference producer. |
| Any agent via OpenTelemetry | `akmon seal <trace.json>` or `akmon otel import <trace.json>` | `full`, `partial`, or `structural`, depending on the trace's content | No (`replay` refuses it) | An evidence record of the trace, not an execution. |

The bundled coding agent is the reference producer, not the headline. The point of Akmon is that the
record and its verification are the same regardless of who produced the session. A regulator or
auditor verifies a bundle the same way whether it came from Akmon's own agent or from an imported
trace. What changes is only how much the record can claim, and that claim is carried in
`capture_level`.

The OpenTelemetry importer reads OTLP/JSON GenAI traces in the structured form (semantic conventions
v1.37 up to the standalone GenAI conventions v0.1.0) and the legacy v1.36-and-earlier message-event
form. Input can be one document or JSON Lines, with spans and log records. It counts which content
slots hold content, records the [capture level](./capture-levels.md), and lists what it had to leave out.

## The AGEF substrate

Every session, from either producer, lands on the same substrate: the AGEF format.

- **Events.** The session is a sequence of events. Each event commits to its predecessor, forming a
  hash-linked chain.
- **Object store.** Events and their payloads are stored as content-addressed objects, each named by
  its SHA-256 digest. The name is a commitment to the bytes.
- **Head.** The head is the hash of the terminal event. Because the chain is hash-linked, the head
  commits to the entire directed acyclic graph of objects reachable from it. One value pins the whole
  record.
- **Portable bundle.** A session exports to a single `tar.zst` `.akmon` file containing the manifest,
  the event stream, and the referenced objects. The bundle is self-contained and moves between
  machines, organizations, and air-gapped environments without any Akmon service.
- **Manifest.** The manifest describes the bundle and carries the head plus the optional trust-layer
  fields described next.

## The additive trust layers

Provenance, accountability and time are layered on top of the AGEF substrate without touching it. This is
the important property: adding or checking trust never changes the event chain or the head.

- **`manifest.signatures[]` (AGEF v0.1.2).** Zero or more Ed25519 detached signatures over the
  domain-separated `AGEF-SIG-v1` statement (which commits to the head). Added by
  [`akmon bundle sign`](../reference/bundle-sign.md) or [`akmon seal`](../reference/seal.md). The signing key is created by
  [`akmon bundle keygen`](../reference/bundle-keygen.md), which produces an Ed25519 PKCS#8 v2 key that
  the `ring` crate accepts.
- **`manifest.operator_attestations[]` (AGEF v0.1.3).** Zero or more separately-signed
  `AGEF-OPERATOR-v1` operator-identity claims, each binding the head and session id to self-asserted
  identity fields. Added by [`akmon bundle attest`](../reference/bundle-attest.md).

- **`manifest.timestamps[]` (AGEF v0.1.4).** Zero or more RFC 3161 tokens from a time-stamping
  authority, each over one signature or over the head statement. Added by
  [`akmon bundle timestamp`](../reference/bundle-timestamp.md) or `akmon seal --tsa-url`.

All three fields are optional. A bundle with none of them still verifies for integrity. Because they are
additive metadata, an intermediary can strip them, so a verifier that requires them must say so with
the require flags and supply trusted keys. See [Trust and threat model](./trust-model.md).

Bundles declare AGEF v0.1.3. The timestamp field comes from v0.1.4 and is recognized by its presence.
Ed25519 is provided by the `ring` crate.

## The verification chain

Verification runs as a sequence of independent stages. A later stage does not compensate for an
earlier failure, and each stage trusts only the keys and requirements you supply.

1. **Integrity.** Re-hash every object and rewalk the event chain to reproduce the head. This is the
   foundation. If it fails, stop.
2. **Head signature.** Check `manifest.signatures[]` against a trusted signer public key. With
   `--require-signature` a missing or unverifiable signature is a hard failure.
3. **Operator attestation.** Check `manifest.operator_attestations[]` against a trusted operator
   public key. With `--require-operator` or `--require-operator-key` a missing or unverifiable
   attestation is a hard failure. "Verified" attaches to the key, not the self-asserted name.
4. **Capture level.** With `--require-capture full`, a `partial`, `structural` or `unknown` session
   fails, and so does one with redacted content.
5. **Trusted time.** Check `manifest.timestamps[]` against a TSA's CA certificate (`--tsa-ca`). With
   `--require-timestamp` a missing or unproven time is a hard failure.

These stages are exposed by [`akmon bundle verify`](../reference/bundle-verify.md) and
[`agef-verify`](../reference/agef-verify.md).

## The standalone verifier and the openssl path

Verification does not require a full Akmon install, and the strongest form does not require Akmon at
all.

- **`agef-verify`.** A standalone binary that performs the bundle integrity, signature, operator,
  capture and timestamp checks without the full Akmon CLI. Install it on its own (Homebrew tap or release binary).
  See [agef-verify](../reference/agef-verify.md).
- **Plain `openssl`.** [`akmon bundle prove-openssl`](../reference/bundle-prove-openssl.md) writes the
  exact signed statement bytes, the raw signature, and the public key in PEM form, plus the precise
  `openssl pkeyutl -verify` command. A third party then verifies the Ed25519 signature with stock
  `openssl` alone: no Akmon binary, no cloud, no need to trust the producer. This step needs OpenSSL
  3.x; the macOS LibreSSL `openssl` cannot verify Ed25519.

The OpenSSL path shows that the key holder signed head H. Tying H to the bundle's contents is what the
hash-chain check in `agef-verify` does.

## Crate layout

The workspace has 13 crates:

| Crate | Role |
| --- | --- |
| `akmon-journal` | Content-addressed object store and hash-linked session journal (redb). |
| `akmon-bundle` | AGEF bundle format: export, import, verification, signing, attestation, reports. |
| `agef-verify` | The standalone verifier binary. Depends only on `akmon-bundle` and `akmon-journal`. |
| `akmon-otel` | OpenTelemetry GenAI importer. |
| `akmon-replay` | Deterministic replay of reference-agent sessions. |
| `akmon-diff` | Structural and field-level session comparison. |
| `akmon-cli` | The `akmon` binary: argument parsing and command wiring. |
| `akmon-core` | Shared primitives: permissions, policy engine, sandbox, secrets, legacy audit chain. |
| `akmon-config` | `~/.akmon/config.toml`. |
| `akmon-models` | Model provider clients (reference agent). |
| `akmon-tools` | Agent tools: filesystem, shell, git, web fetch, MCP (reference agent). |
| `akmon-query` | The agent session loop (reference agent). |
| `akmon-tui` | The interactive terminal UI (reference agent). |

The evidence path (`akmon-journal`, `akmon-bundle`, `agef-verify`, `akmon-otel`) does not depend on
the agent crates.

## See also

- [Trust and threat model](./trust-model.md)
- [Verifying evidence (for auditors)](./verifying-evidence.md)
- [Compliance and evidence](./compliance.md)
- [Glossary](./glossary.md)
- [akmon bundle verify](../reference/bundle-verify.md)
- [agef-verify](../reference/agef-verify.md)
- [akmon bundle prove-openssl](../reference/bundle-prove-openssl.md)
