# Assemble a signed evidence pack for a regulated release

Documented for Akmon `3.1.0`.

## Who this is for

A release or compliance owner who must hand a reviewer or auditor a record they can check of the AI-assisted work that went into a regulated release. This page walks the full assembly: gather the relevant sessions, seal them with operator sign-off, and verify with the requirements your obligation actually needs. The reviewer can check the pack offline.

## What you end up with

- One signed `.akmon` bundle per relevant session, sealed with an Ed25519 head signature.
- An operator attestation on each bundle recording who approved it, backed by a key.
- A verification result that holds the signature present and, where required, the capture level full.
- A pack a reviewer can verify with Akmon or the standalone `agef-verify`, and whose signatures they can check with plain `openssl`.

## Before you start

Create a signing key once and publish the public half to reviewers out of band.

```bash
akmon bundle keygen --out signer.pk8 --public-out signer.pub
```

Keep `signer.pk8` secret. The reviewer trusts the public key, not your machine, so the channel you use to hand over `signer.pub` is what gives the signature meaning.

## Steps

1. Produce or import the relevant sessions.

For work done by Akmon's own reference agent, run the task and note the session id. The recording is at `full` capture.

```bash
akmon --policy-profile dev --shell-allow "cargo *" --yes --output json \
  --task "implement and test the release change" | tee run.json
SESSION_ID="$(jq -r '.session_id' run.json)"
```

The policy is needed: with `--output json` Akmon never asks, and denies writes and commands that no policy allows. The run can still exit `0`, so check `policy_denials_total` and `tool_calls_failure` in `run.json`. A command refused by `--shell-allow` is only in the second. See [Headless mode](../usage/headless.md).

For work done by another agent that is OpenTelemetry-instrumented, export its trace as OTLP/JSON. Its capture level (`full`, `partial`, or `structural`) depends on whether the instrumentation recorded message content.

2. Seal each session with the signing key and the approver's operator key. `akmon seal` exports, signs, attests, and verifies in one step, and writes the public keys next to the bundle. `akmon seal` does not create parent directories, so create the output directory first.

```bash
mkdir -p release

akmon seal "${SESSION_ID}" \
  --key signer.pk8 \
  --operator-key operator.pk8 --operator-id approver@example.com --role approver \
  --output "release/${SESSION_ID}.akmon"

akmon seal /path/to/trace.json \
  --key signer.pk8 \
  --operator-key operator.pk8 --operator-id approver@example.com --role approver \
  --output release/other-agent.akmon
```

3. If the reviewer needs to know when a bundle was sealed, add a trusted timestamp. Either pass `--tsa-url` and `--tsa-ca` to `akmon seal` in step 2, or add one afterwards:

```bash
akmon bundle timestamp "release/${SESSION_ID}.akmon" --tsa-url "$TSA_URL" --tsa-ca tsa-ca.pem
```

This needs network access to the authority. [Two public authorities we tested](../guides/trusted-timestamps.md#two-public-tsas-we-tested) are in the guide. Exit code `4` means there is no usable timestamp. Keep the CA certificate with your records.

See [Record who approved an AI change](./operator-sign-off.md) for the operator key setup and its limits: the attestation proves the holder of the operator key approved the session, not that the named person did. Trust attaches to the key, established out of band.

4. Verify the pack with the requirements the obligation needs. Require a present, valid signature, and require full capture only where the obligation calls for a complete recording.

```bash
akmon bundle verify "release/${SESSION_ID}.akmon" \
  --verify-key signer.pub --require-signature \
  --operator-key operator.pub --require-operator-key operator.pub \
  --require-capture full
```

A reference-agent session passes `--require-capture full`. An imported trace passes only if it carried all message content; a `partial` or `structural` import fails, as it should. For those, drop `--require-capture full` and present the bundle at its recorded capture level. With timestamps, add `--tsa-ca tsa-ca.pem --require-timestamp`.

## What the reviewer receives and how they check it

Hand the reviewer the signed `.akmon` bundles and the public keys (`signer.pub`, and `operator.pub` if accountability matters). Send the public keys over a separate, trusted channel, not in the same package as the bundles: the `.pub` files `akmon seal` writes next to each bundle are convenience copies for you to send that way. The reviewer establishes key trust through their own process, and verifies with the keys they received out of band (never a `.pub` that arrived with the bundle):

- With Akmon: `akmon bundle verify <bundle> --verify-key signer.pub --require-signature`.
- Without the full agent: `agef-verify <bundle> --verify-key signer.pub --require-signature`.
- The signature alone, with openssl: you emit `akmon bundle prove-openssl <bundle> --verify-key signer.pub --out-dir proof`, and the reviewer runs the printed `openssl pkeyutl -verify ...` command (OpenSSL 3.x; macOS LibreSSL cannot verify Ed25519).

The full reading guide for outcomes (verified, invalid, `unverified_no_key`, unattributed, structural versus full) is in [Verify evidence on an air-gapped machine](./air-gapped-audit.md).

## What the pack does not prove

A verified pack shows that the records were not altered since they were sealed, and that the holders of the named keys sealed and approved them. It does not prove that everything was recorded, that the agent was correct, that any person holds a key, or that any regulatory obligation was met. Akmon helps you produce evidence for obligations such as the EU AI Act's logging and documentation requirements (Art. 12 and Annex IV point 2(g), applicable to high-risk systems from 2 December 2027 or 2 August 2028), NIST AI RMF, and SOC 2, but it is not a certification and does not make anything compliant. Require the capture level your obligation actually needs, and validate any regulatory use with your own legal and compliance teams. See the [Compliance crosswalk](../concepts/compliance.md) for the precise boundary. Keep the pack in immutable storage for as long as your obligations require ([Retention and archiving](../guides/retention.md)).

## See also

- [Compliance crosswalk](../concepts/compliance.md)
- [Regulated reviewer flow](../concepts/reviewer-flow.md)
- [akmon bundle export](../reference/bundle-export.md)
- [akmon seal](../reference/seal.md)
- [akmon bundle attest](../reference/bundle-attest.md)
- [akmon bundle verify](../reference/bundle-verify.md)
- [Record who approved an AI change](./operator-sign-off.md)
- [Verify evidence on an air-gapped machine](./air-gapped-audit.md)
