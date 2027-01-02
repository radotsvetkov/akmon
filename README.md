<div align="center">

<pre>
            ✦        ✦        ✦

           ▓▓▓
           ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
         ▒▒▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▒▒
         ▒▒▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▒▒
           ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
             ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
               ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
                   ▓▓▓▓▓▓▓▓▓▓▓▓
                    ▓▓      ▓▓
                    ▓▓      ▓▓
                 ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
               ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
             ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
           ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
</pre>

</div>

# Akmon

**Prove what your AI agent did, to someone who doesn't trust you.**

Akmon takes a trace or session you already have and seals it into **one signed file**. You hand over that file. A stranger checks it **offline**, on their own machine, and sees:

- **who signed it**, by the key that verified and not by a label in the file;
- **by when it existed**, if you added a trusted timestamp;
- **what was not captured**, as far as the trace itself shows it.

It reads OpenTelemetry GenAI traces, so it works with agents that emit them, and with sessions from Akmon's own bundled agent. The stranger needs the small `agef-verify` binary. To check only the signature and the timestamp, stock OpenSSL 3 is enough.

Website: [radotsvetkov.github.io/akmon](https://radotsvetkov.github.io/akmon/) · Handbook: [radotsvetkov.github.io/akmon/docs](https://radotsvetkov.github.io/akmon/docs/) · Current release: **v3.1.3** ([release notes](docs/src/releases/v3.1.3.md))

> **Using 3.1.2 or earlier? Upgrade.** 3.1.3 fixes security bugs in the bundled agent that a project from someone else can use. 3.1.0 to 3.1.2 also fix the verifier, so ask the people who verify your bundles to use 3.1.2 or later. See [what was affected](CHANGELOG.md#313---2027-01-02).

[![CI](https://github.com/radotsvetkov/akmon/actions/workflows/ci.yml/badge.svg)](https://github.com/radotsvetkov/akmon/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)

## Quickstart

**You seal:**

```bash
# Once: make a signing key. Keep signer.pk8 secret, hand out signer.pub.
akmon bundle keygen --out signer.pk8 --public-out signer.pub

# Seal an OTLP/JSON trace file, or the id of a recorded Akmon session.
akmon seal trace.json --key signer.pk8 --output audit.akmon
# sealed: /path/to/audit.akmon
#   capture level: full
#   integrity: OK | signature: verified | self-verify: passed
```

**They verify,** with no Akmon install and no network:

```bash
agef-verify audit.akmon --verify-key signer.pub --require-signature
# verified bundle: integrity OK; signature verified by key_id=c452d258…: /path/to/audit.akmon

# The same result as a plain-language report:
agef-verify audit.akmon --verify-key signer.pub --require-signature --format markdown > report.md
```

Send the public key over a **separate, trusted channel**. If an attacker can swap both the bundle and the key, the signature proves nothing. `akmon seal` also writes `audit.akmon.pub`. That is a copy for you to send, not a key to trust because it arrived with the bundle.

**Optional: add a trusted timestamp.** A time-stamping authority (TSA) that you choose signs a hash with its own clock time:

```bash
akmon bundle timestamp audit.akmon --tsa-url https://tsa.example/tsr --tsa-ca tsa-ca.pem

# The verifier uses their own copy of the TSA's CA certificate:
agef-verify audit.akmon --verify-key signer.pub --require-signature \
  --tsa-ca tsa-ca.pem --require-timestamp
```

Replace the example address with your TSA. We tested [two public ones](docs/src/guides/trusted-timestamps.md#two-public-tsas-we-tested), and the guide shows where to get their CA certificates. `akmon seal` takes the same two options, so you can do it in one step.

**Optional: check the signature with OpenSSL alone.** Run `akmon bundle prove-openssl audit.akmon --verify-key signer.pub --out-dir proof`, or add `--proof-dir proof` to `akmon seal`. Then:

```bash
openssl pkeyutl -verify -pubin -inkey proof/pubkey.pem -rawin \
  -in proof/statement.bin -sigfile proof/signature.bin
# Signature Verified Successfully
```

This shows that the key holder signed one session head, a hash. `agef-verify` ties that hash to the contents. You need OpenSSL 3. The `openssl` that ships with macOS is LibreSSL and cannot do this check (`brew install openssl@3`).

The [walkthrough](docs/src/tutorials/otel-to-openssl-walkthrough.md) does all of this step by step with a sample trace.

## Install

**Homebrew** (macOS, Linux):

```bash
brew tap radotsvetkov/akmon
brew install akmon          # the CLI
brew install agef-verify    # the standalone verifier, all an auditor needs
```

The tap is updated by hand and can lag a release. Check with `akmon --version`. If it is behind, use the binaries below.

**Prebuilt binaries.** Each GitHub release has `akmon` and `agef-verify` for Linux x86_64 and macOS (arm64, x86_64), plus `SHA256SUMS` and a CycloneDX SBOM (`akmon.cdx.json`):

```bash
base=https://github.com/radotsvetkov/akmon/releases/latest/download
curl -fL -O "$base/akmon-linux-x86_64" -O "$base/agef-verify-linux-x86_64" -O "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS      # macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
chmod +x akmon-linux-x86_64 agef-verify-linux-x86_64
mkdir -p ~/bin
mv akmon-linux-x86_64 ~/bin/akmon && mv agef-verify-linux-x86_64 ~/bin/agef-verify
```

On macOS the names end in `-darwin-arm64` (Apple silicon) or `-darwin-x86_64` (Intel).

**From source** (Rust 1.88+). The package `akmon-cli` installs the `akmon` binary:

```bash
cargo install --locked --git https://github.com/radotsvetkov/akmon akmon-cli
cargo install --locked --git https://github.com/radotsvetkov/akmon agef-verify
```

## What a pass proves, and what it doesn't

| `agef-verify … --verify-key K --require-signature` proves | It does **not** prove |
| --- | --- |
| **Integrity.** Every event and object hashes into the signed session head. Nothing was changed, added, removed or reordered after that head was computed. | **Completeness.** No tool can prove that everything the agent did was recorded. |
| **Who signed.** The holder of key *K* signed that exact head. | **Who holds *K*.** Tying a key to a person or company is your job. |
| **Operator sign-off,** with `--operator-key`. A second key signed a statement naming a person and role. | **That the name and role are true.** They are self-declared text. Only the key is checked. |
| **By when it existed,** with `--tsa-ca` and `--require-timestamp`. A TSA you trust says the signature existed no later than a given time. | **When the agent ran.** Event times come from the producer. A timestamp sets a latest time for the signature and nothing else. |
| **What was recorded as missing.** The capture level and any known gaps are inside the signed record. | **That the agent behaved correctly,** or that a legal duty is met. |

Without `--require-signature`, a pass means **integrity only**. Anyone can build a consistent unsigned bundle. If the key you supply did not sign the bundle, the headline says `KEY MISMATCH`, but the exit code is still `0`. In scripts, always pass `--require-signature`.

### Capture levels and gaps

| Level | Meaning |
| --- | --- |
| `full` | Every recorded model call and tool call has its content. It does **not** mean that the trace is complete. |
| `partial` | Some content is there and some is missing. |
| `structural` | No message content. Only calls, times, token counts and errors. This is common, because many OpenTelemetry SDKs leave content capture off by default. |
| `unknown` | The bundle does not say how it was captured in a form Akmon recognises, or that record is missing or was redacted. |

`--require-capture full` rejects the other three, and any bundle with redacted content. The level describes the original recording, so a redacted copy can still say `full`. If the trace points to spans that are not in the file, or the importer skipped something, `akmon seal` and the report list it. Redacted objects are listed too.

### Trusted timestamps

- Akmon has no default TSA and no built-in trusted roots. You choose the TSA. The verifier supplies its CA certificate, obtained from the TSA and not from your bundle.
- Only `--tsa-url` uses the network. It sends a hash, a random nonce and a request for the TSA's certificate. For a machine with no network, use `--query-out` and `--token`.
- Revocation is not checked.
- Akmon never says that a timestamp is *qualified*. If you need an EU qualified timestamp, use a qualified provider. [Implementing Regulation (EU) 2025/1929](https://eur-lex.europa.eu/eli/reg_impl/2025/1929/oj/eng) names the reference standards.

## Commands

| Command | What it does |
| --- | --- |
| `akmon seal <trace.json \| session-id> --key k.pk8` | Import or select, check, sign and verify again, in one step. Can also attest, timestamp and write OpenSSL files. |
| `akmon otel import <trace.json>` | Turn an OTLP/JSON or JSON Lines trace into a session. Reads GenAI conventions from core v1.37 to GenAI v0.1.0, and the older message events. |
| `akmon bundle keygen` | Make an Ed25519 signing key. |
| `akmon bundle export` / `bundle import` | Move a session between the local journal and a `.akmon` file. |
| `akmon bundle sign` / `bundle attest` | Add a signature, or a signed operator statement. |
| `akmon bundle timestamp` | Add an RFC 3161 timestamp from a TSA you choose. |
| `akmon bundle verify` | The same checks as `agef-verify`. Output as `human`, `json` or `markdown`. |
| `akmon bundle prove-openssl` | Write the files for a check with stock `openssl`. |
| `akmon redact <session-id> --object <hash> --reason "…" --output r.akmon` | Write a copy with chosen objects removed. It still verifies, and the report lists what was removed. Sign and timestamp the copy again. The journal and the original bundle still hold the data. |
| `akmon inspect`, `diff`, `replay` | Read a session, compare two, or play back a session from the bundled agent. Imported traces and imported bundles cannot be replayed, so keep the journal if you need replay. |

Exit codes: `0` passed, `1` verification failed or refused, `2` usage or bad input, `3` I/O or environment, `4` no usable timestamp from the TSA. After a `4`, `akmon seal` has still written the signed bundle, and `akmon bundle timestamp` has changed nothing.

## EU rules (as of 1 January 2027)

Akmon **helps produce evidence**. It does not make a system compliant, and this is not legal advice. AI Act dates follow the [consolidated text of Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng/html), as amended by [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj).

- **Logging duties for high-risk AI come later.** Art. 12 (automatic logs) and Arts. 19 and 26(6) (keep logs for a period that suits the purpose, at least six months) apply from **2 December 2027** for Annex III systems and **2 August 2028** for Annex I systems.
- **Already applying under the AI Act:** the prohibitions, including two added from 2 December 2026, and Art. 50 transparency. The extra time for older generative systems to add machine-readable marking ended on 2 December 2026. Akmon does not do that marking.
- **Product liability.** [Directive (EU) 2024/2853](http://data.europa.eu/eli/dir/2024/2853/oj) covers software, including AI, placed on the market after 9 December 2026. Courts can order a defendant to disclose evidence (Art. 9), and failing to do so leads to a rebuttable presumption that the product was defective (Art. 10). Intact records help you respond. They can also help the claimant. National laws differ, and courts decide what a record is worth.
- **Where a sealed bundle can help:** records in the style of Art. 12; Annex IV point 2(g), which asks for test logs "dated and signed by the responsible persons"; and keeping records intact after a serious incident (Art. 73). Add a trusted timestamp if the date matters.
- **Standards.** EN 18286 (quality management) has been [cited in the Official Journal](http://data.europa.eu/eli/dec_impl/2026/2274/oj) since 14 October 2026. It does not cover Art. 12 logging, and we did not find a harmonised standard that does. ISO/IEC 24970 (AI logging) is [reported](https://genorma.com/en/standards/iso-iec-24970) as under publication. The European logging draft prEN 18229-1 is [reported](https://docs.modulos.ai/frameworks/eu-ai-act/harmonized-standards/en-18229-3) as renumbered prEN 18229-3 and not yet final.
- **Other rules with log duties today:** [DORA RTS 2024/1774](https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj) Art. 12 for financial entities, and [NIS2 Regulation 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj) point 3.2 for the digital providers it lists.

Details and limits are on the [compliance page](docs/src/concepts/compliance.md).

## How it compares (as of 1 January 2027)

Signed, hash-chained agent records that verify offline are no longer unusual. Look at the alternatives:

- **[Microsoft Agent Governance Toolkit](https://microsoft.github.io/agent-governance-toolkit/tutorials/33-offline-verifiable-receipts/)** documents Ed25519-signed, hash-chained receipts for MCP tool calls and an offline verifier. Both are in its v4.1.0 release of June 2026. Our 3.0.0 README said we had found neither. **That was wrong.** The difference is what is recorded. A receipt covers one policy decision with a hash of the arguments. An Akmon bundle holds the whole session, with content where it was captured. Its [command-line verifier](https://raw.githubusercontent.com/microsoft/agent-governance-toolkit/main/agent-governance-python/agentmesh-integrations/mcp-receipt-governed/scripts/verify_receipts.py) checks each receipt against the key inside that receipt and has no option to pin the signer's key. Its library does.
- **[Azure Confidential Ledger](https://learn.microsoft.com/en-us/azure/confidential-ledger/verify-write-transaction-receipts)** gives strong signed receipts. The documented check is standard cryptography on the receipt and the service certificate, so as we read it, the check itself does not need Azure. Issuing a receipt does, and the ledger knows nothing about agents.
- **Other projects that sign agent records:** [NovaFabric](https://github.com/MSKazemi/novafabric), [TRACE](https://github.com/agentrust-io/trace-spec), [Asqav](https://github.com/jagmarques/asqav-sdk), [Pipelock](https://github.com/pipelab-org/pipelock), [Chainloop](https://github.com/chainloop-dev/chainloop) and [Erebus](https://github.com/Encapsul/erebus). Several have more GitHub stars than Akmon.

In the projects we read, we did not find one that seals an existing trace file, after the fact, into one signed file with its content and with a capture level that the verifier can enforce. We read documentation and did not run every tool. The [comparison page](docs/src/comparison.md) has more.

## The bundled agent

Akmon ships a terminal agent (`akmon chat`, `akmon --task "…"`). Its job is to record sessions completely enough to replay and compare them. You don't need it to seal another agent's trace.

```bash
akmon --yes --output json --task "list the files and describe the project" > run.json
akmon seal "$(jq -r .session_id run.json)" --key signer.pk8 --output run.akmon
```

`--yes` approves reads. With `--output json` nobody is asked, so writes and shell commands are denied unless a policy allows them. The run can still exit `0`. [Headless mode](docs/src/usage/headless.md) has the check to put in CI.

## The file format

A `.akmon` file follows the open [AGEF specification](https://github.com/radotsvetkov/agef): a `tar.zst` archive with `manifest.json`, `events.bin` and `objects/<sha256>`. Signatures, operator statements and timestamps sit in the manifest, outside the hash chain, so integrity can be checked without any key. New bundles declare AGEF v0.1.3. Timestamps are an [optional addition in v0.1.4](https://github.com/radotsvetkov/agef/blob/main/SPEC.md#21-trusted-timestamps-v014-optional). Older verifiers ignore them and still check the rest.

## Documentation

- [Quickstart](docs/src/getting-started/quickstart.md) and [introduction](docs/src/introduction.md)
- For auditors: [what verification proves](docs/src/concepts/verifying-evidence.md), [trust model](docs/src/concepts/trust-model.md), [`agef-verify`](docs/src/reference/agef-verify.md)
- For producers: [seal a trace](docs/src/guides/seal-otel-trace.md), [hand it over](docs/src/guides/hand-to-auditor.md), [timestamps](docs/src/guides/trusted-timestamps.md), [retention](docs/src/guides/retention.md)
- Changes: [v3.1.3](docs/src/releases/v3.1.3.md) and [v3.1.0](docs/src/releases/v3.1.0.md) release notes, and the [changelog](CHANGELOG.md)
- Code retired in 3.0 is under [`archive/`](archive/README.md)

## Contributing, security, license

- [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [SECURITY.md](SECURITY.md) (please report vulnerabilities privately)
- Apache-2.0. See [LICENSE](LICENSE).

*Akmon* (ἄκμων) is Greek for anvil.
