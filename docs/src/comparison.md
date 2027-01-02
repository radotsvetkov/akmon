# Akmon and other tools

Documented for Akmon `3.1.2`. Market checked on 1 January 2027.

Signed, offline-verifiable records of AI agent activity are no longer rare. This page compares Akmon with the projects closest to it, including the points where they do more.

**How we checked.** We read each project's public README, documentation and, in some cases, source code on 1 January 2027. We did not run the tools, and we did not survey closed commercial audit products. "None found" means we did not find it in what we read. It does not mean it does not exist. These projects move fast, so check the linked source before you decide. If a cell is wrong, please [open an issue](https://github.com/radotsvetkov/akmon/issues).

## Short answer

Akmon fits when you already have a trace, or a session from its reference agent, and need **one file with the actual content** that someone else can check offline, without your systems.

Look at another tool first if you need:

- to **block** actions before they happen: a policy gateway such as Microsoft's toolkit or Pipelock;
- **continuous collection** from a live telemetry stream: OpenWright or Tellproof;
- evidence tied to **commits and builds** in the in-toto and Sigstore world: Chainloop;
- protection against the operator **dropping whole records**, through checkpoints held by someone else: halo-record.

None of the projects below proves that every action was captured. Neither does Akmon.

## What is recorded, and who signs it

| Project | What is recorded | Who signs | Check by a third party |
| --- | --- | --- | --- |
| **Akmon** 3.1.2 | A whole session: model requests and responses, tool inputs and outputs, as far as the trace holds them. The capture level is in the signed record. | The holder of an Ed25519 key you create. Optional separate signature by an operator. | Offline, with `agef-verify` and a public key the verifier supplies. The signature and timestamps can be checked with OpenSSL. |
| [Microsoft Agent Governance Toolkit](https://microsoft.github.io/agent-governance-toolkit/tutorials/33-offline-verifiable-receipts/) | One hash-chained receipt per MCP tool call: the policy decision and a hash of the arguments. | The toolkit's receipt signer (Ed25519). An external authorizer is optional. | Offline, with a [Python script](https://raw.githubusercontent.com/microsoft/agent-governance-toolkit/main/agent-governance-python/agentmesh-integrations/mcp-receipt-governed/scripts/verify_receipts.py). The script checks each receipt against the key inside it and has no option to pin the receipt signer. The library accepts trusted keys. |
| [TRACE](https://raw.githubusercontent.com/agentrust-io/trace-spec/main/README.md) | A signed summary per run: model, platform, policy, data class, transcript hash and call count. Not the events. | The producer of the record. | Offline, with the public key. |
| [NovaFabric](https://raw.githubusercontent.com/MSKazemi/novafabric/HEAD/README.md) | A whole run with prompts and replies, with replay, diff and redaction. | The exporter of the signed evidence ZIP. | Offline, with `sha256sum` and an Ed25519 verifier, without NovaFabric. |
| [Asqav](https://raw.githubusercontent.com/jagmarques/asqav-sdk/HEAD/README.md) | One receipt per action. In cloud mode, hashes only. | Asqav's commercial signing service (ML-DSA-65), or a local key (Ed25519, ES256). | Offline, with a snapshot of the keys. |
| [Pipelock](https://raw.githubusercontent.com/pipelab-org/pipelock/HEAD/README.md) | What its network and MCP proxy decided. | The operator of the proxy. | Offline. |
| [Chainloop](https://raw.githubusercontent.com/chainloop-dev/chainloop/HEAD/README.md) | Coding-agent sessions, attested on `git push`. | Sigstore keyless, or your own keys. | With standard in-toto and Sigstore tools. |
| [halo-record](https://raw.githubusercontent.com/bkuan001/halo-record/HEAD/README.md) | Hash-chained records with redacted summaries. | Checkpoints are [not signed](https://raw.githubusercontent.com/bkuan001/halo-record/HEAD/LIMITS.md). Trust comes from a witness outside the operator. | Against a checkpoint the witness holds. |
| [Trail](https://raw.githubusercontent.com/varmax2511/trail/HEAD/README.md) | OpenTelemetry GenAI spans of a session. | One Ed25519 signature per session. | Offline, from its exported JSONL and the public key. |
| [OpenWright](https://raw.githubusercontent.com/allthingsN/openwright/HEAD/README.md) | Hashes of agent activity in a Merkle log, mapped to controls. | Ed25519 checkpoints. | Offline, with a report and a public key. Has a browser build of the verifier. |
| [Tellproof](https://raw.githubusercontent.com/Lumetrix-Advanced-Technologies/tellproof/HEAD/HOW-IT-WORKS.md) | Hourly batches of counts. Message content is dropped. | Ed25519, chained and numbered batches. | Offline, for its hosted evidence packs. |
| [Erebus](https://raw.githubusercontent.com/Encapsul/erebus/HEAD/README.md) | Hash-chained receipts in an evidence ZIP. | Signed checkpoints and envelopes that cosign can read. | Offline, against pinned keys. |
| [Obsigna (Agent Receipts)](https://raw.githubusercontent.com/agent-receipts/obsigna/HEAD/README.md) | One receipt per action, through an MCP proxy, a hook or an SDK. | A separate signing daemon that holds the key. | Three SDKs that verify each other's receipts. |

## Time, omissions, input and maturity

The omissions column says what shows that something was removed after it was recorded, or never handed over. The same rule applies to every project, Akmon included: a hash chain or one signature over a whole record reveals a removal from inside it. It does not reveal a cut-off end or a record that was never shown, unless the table names something that does.

| Project | Trusted time | Help against omissions | OpenTelemetry input | Maturity (1 January 2027) |
| --- | --- | --- | --- | --- |
| **Akmon** | RFC 3161, optional, stored in the bundle and checked offline against a CA the verifier supplies. Revocation is not checked. | Removing anything from a sealed session breaks the signed head. Reports gaps it can see in the trace, such as missing parents. **No external checkpoint, and no numbering across sessions.** | Yes: a trace file you already have (OTLP/JSON). **No live collector.** | 37 stars |
| Microsoft toolkit | None found | Hash-chained receipts: removing one from the middle is detected. We found nothing for a cut-off end | None found | v4.1.0, 6,886 stars |
| TRACE | Anchoring is a field the producer fills in | Call count in the record | None found | Developer preview, v0.11.0, 49 stars, Linux Foundation project |
| NovaFabric | RFC 3161, optional. Sealing is marked experimental | Signed digests of the exported bundle. A Merkle log for its seals, marked experimental | Records and emits GenAI spans. We did not find a way to seal someone else's trace | Formats before 1.0, v0.129.0, 10 stars |
| Asqav | Independent witnesses | Hash-chained receipts | None found | Commercial service, source-available SDK, 618 stars |
| Pipelock | Optional anchoring of checkpoints in Rekor | Hash-chained log with signed checkpoints. Its evidence report has a completeness score, with the limits stated | None found (it can send events as OTLP) | v3.10.0, 1,081 stars |
| Chainloop | Timestamp authority, optional | None found | None found | v1.144.1, 636 stars |
| halo-record | RFC 3161, optional | Hash-chained records, and external checkpoints with a record count | Yes, an adapter for GenAI spans | v0.2.47, 86 stars |
| Trail | None found | One signature over a Merkle root: spans removed from a signed session are detected. We found nothing for a missing session | Records through OpenTelemetry itself. We did not find an import for finished traces | v1.0.1, 4 stars |
| OpenWright | None found | Merkle log with checkpoints | Yes, a [live collector](https://raw.githubusercontent.com/allthingsN/openwright/HEAD/docs/ARCHITECTURE.md) | No GitHub release, 2 stars |
| Tellproof | None found | Numbered batches, and a coverage figure against billed usage. It says that deleting the newest batches cannot be seen from the local log alone | Yes, live or from a file | v0.5.2, 2 stars |
| Erebus | RFC 3161 | Hash-chained receipts, transparency log and inclusion proofs | None found | v0.6.3, 6 stars |
| Obsigna | None found | Numbered, chained receipts. It documents that a cut-off end of an open chain cannot be detected | None found | v0.32.0, 23 stars |

## Where Akmon is behind

- **Dropped sessions.** If the operator never seals a session, or deletes a bundle, Akmon gives no sign of it. halo-record (external checkpoints), Erebus (transparency log), Tellproof (numbered batches) and Obsigna (numbered receipts) each address part of this.
- **No prevention.** Akmon records and proves. It does not sit between your agent and its tools, and it does not stop an action. The policy engine in Akmon applies to its own reference agent.
- **No live collection.** You export a trace file and seal it. Until then, whoever holds the trace can change it.
- **One verifier implementation.** `agef-verify` and `akmon` share their code. OpenSSL covers signatures and timestamps, but not the hash chain. Obsigna tests three SDKs against each other, and OpenWright offers a browser build.
- **No in-toto, COSE or SCITT output.** AGEF is an open format, but it comes from one project. Chainloop and NovaFabric use in-toto attestations, and Erebus writes envelopes cosign can read.
- **No key service.** There is no revocation list, key directory or keyless signing. You distribute public keys yourself.
- **Adoption.** Akmon is small and young. Microsoft's toolkit, Pipelock, Chainloop and Asqav have far more users, judging by GitHub stars.

## What we did not find elsewhere

This rests on the reading described above, so treat it as a starting point:

- Sealing an OpenTelemetry trace file **you already have**, from any agent, into one signed session file that includes the content. Tellproof reads such files but keeps counts. halo-record reads existing telemetry but keeps redacted summaries. OpenWright takes in a live stream and keeps hashes.
- A capture level (`full`, `partial`, `structural`) inside the signed record that a verifier can require.
- The combination of a small standalone native verifier, a key the verifier supplies, an OpenSSL check of the signature, a separate operator attestation, and redacted copies that still verify.

Ed25519 signatures, hash chains, offline checks, an open format, replay and diff are each available in other projects too.

## Microsoft's tools in more detail

An earlier version of this page said we had found no asymmetric signatures and no offline verifier in Microsoft's toolkit. That was wrong. [Tutorial 33](https://microsoft.github.io/agent-governance-toolkit/tutorials/33-offline-verifiable-receipts/) documents both, and they are part of v4.1.0, released on 9 June 2026.

- **Agent Governance Toolkit.** It governs agents at run time and records decisions. Its receipts prove that a policy decision was made about a tool call; an Akmon bundle holds the content of a session. The main audit log is signed with an HMAC, and the project's own [design record](https://raw.githubusercontent.com/microsoft/agent-governance-toolkit/main/docs/adr/0032-agt-emits-trace-v01-trust-records.md) says that only the operator can verify that kind of log. To address this, the main branch can write one Ed25519-signed TRACE record per session. That was not in v4.1.0. Its [SOC 2 self-assessment](https://microsoft.github.io/agent-governance-toolkit/compliance/soc2-mapping/) rates processing integrity as partial.
- **Azure Confidential Ledger.** A general ledger service with signed receipts. Once you hold a receipt and the service certificate, the [documented check](https://learn.microsoft.com/en-us/azure/confidential-ledger/verify-write-transaction-receipts) is ordinary Merkle, signature and certificate verification. Writing entries needs Azure, and the ledger has no model of an agent session. You could store the head of an Akmon bundle in it.
- **Microsoft Foundry tracing.** Its [documentation](https://learn.microsoft.com/en-us/azure/ai-foundry/observability/concepts/trace-agent-concept) says traces go to Application Insights. We did not find a signed export on that page.

These fit together. Govern and observe in your platform, then seal the sessions that have to leave it.

## Standards

Several groups are drafting formats for agent evidence, among them [draft-birkholz-verifiable-agent-conversations](https://www.ietf.org/archive/id/draft-birkholz-verifiable-agent-conversations-01.txt) (session records signed with COSE, since replaced by a vCon extension draft) and [draft-emirdag-scitt-ai-agent-execution](https://www.ietf.org/archive/id/draft-emirdag-scitt-ai-agent-execution-01.txt). The IETF drafts we checked are individual submissions, and none was adopted by a working group as of January 2027. AGEF does not implement any of them.

## See also

- [Trust model](./concepts/trust-model.md)
- [What verification proves](./concepts/verifying-evidence.md)
- [Compliance crosswalk](./concepts/compliance.md)
