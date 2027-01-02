# Verify evidence on an air-gapped machine

Documented for Akmon `3.1.3`.

## Who this is for

An auditor, regulator, or counterparty who received a `.akmon` bundle and a public key and needs to check it independently. You may be on an air-gapped machine, and you may not run Akmon. This page shows three ways to verify and how to read the outcome.

## What you should have

- The `.akmon` bundle file.
- The signer's public key as 64 hex characters, and, if accountability matters, the operator's public key, both obtained through a channel you trust. Key trust is out of band; Akmon does not distribute keys.
- If the time of sealing matters, the CA certificate of the timestamp authority as a PEM file, obtained from that authority and not from the bundle.

## Three ways to verify

The first two check the whole bundle. The third checks signatures without any Akmon code, but does not look at the contents.

### 1. Akmon's own verifier

If you have Akmon installed, this runs every stage of the chain in one command.

```bash
akmon bundle verify /path/to/session.akmon \
  --verify-key signer.pub \
  --require-signature \
  --operator-key operator.pub \
  --require-operator \
  --tsa-ca tsa-ca.pem \
  --require-timestamp \
  --require-capture full
```

Drop the require flags you do not need. Without `--require-signature`, an unsigned bundle still passes, and so does one that your key did not sign. The headline then starts with `KEY MISMATCH`, but the exit code is `0`. With the flag, both fail. The same applies to the operator, timestamp and capture requirements.

### 2. The standalone verifier

`agef-verify` is a minimal binary that performs the bundle integrity, signature, operator, and capture checks without the full Akmon agent. Install it on its own (Homebrew tap or release binary). Use this when you want to verify without bringing in the whole agent.

```bash
agef-verify /path/to/session.akmon \
  --verify-key signer.pub \
  --require-signature
```

It accepts the operator, timestamp and capture flags with the same meaning as `akmon bundle verify`. Add `--format markdown > report.md` for a report you can file.

To bring `agef-verify` onto the air-gapped machine, download the release binary and `SHA256SUMS` on a connected machine, compare the checksum, and carry both across. The binary makes no network calls.

### 3. Plain openssl, no Akmon at all

Verify the Ed25519 signature with stock `openssl` and nothing else. This shows that the key signed the session head. It does not show that the bundle's contents match that head, so also run method 1 or 2. Someone with Akmon (the producer, or you on a connected machine) first emits the proof artifacts; the artifacts then travel to the air-gapped machine, where only `openssl` is needed.

```bash
akmon bundle prove-openssl /path/to/session.akmon \
  --verify-key signer.pub \
  --operator-key operator.pub \
  --out-dir ./proof
```

That writes `statement.bin` (the exact signed bytes), `signature.bin` (the raw 64-byte signature), and `pubkey.pem` (the signer's public key in PEM form), plus the operator equivalents (`operator_statement.bin`, `operator_signature.bin`, `operator_pubkey.pem`) when `--operator-key` is given. Then verify the head signature:

```bash
openssl pkeyutl -verify -pubin -inkey ./proof/pubkey.pem -rawin -in ./proof/statement.bin -sigfile ./proof/signature.bin
```

A valid signature prints a success line and exits `0`. To check the operator attestation, run the same command against `operator_pubkey.pem`, `operator_statement.bin`, and `operator_signature.bin`. The exact commands are also printed by `prove-openssl`. If the bundle has timestamps, it also writes each token and prints the `openssl ts -verify` command for it.

OpenSSL 3.x note: you need OpenSSL 3.x for this step. The macOS system `openssl` is LibreSSL and cannot verify Ed25519; it lacks `-rawin` and cannot load the key. Use an OpenSSL 3.x build.

## How to read the outcome

A verification result is not a single yes or no. Read each signal for what it actually says.

- Verified. Integrity holds, and any provenance or accountability you required checked out against a key you supplied. You can conclude the record was not altered since it was sealed, and that the holders of the named keys sealed it and, if attested, claimed it. You cannot conclude that everything was recorded, that the agent was correct, or that any particular person holds the key.
- Invalid (hard fail). Integrity failed, or a check you required did not pass. Do not rely on the record. If integrity failed, the bytes were altered or corrupted and nothing downstream is trustworthy. Stop here.
- Unverified, no key (`unverified_no_key`). The bundle carries a signature or attestation, but you did not supply a matching trusted key, so provenance is not yet established. If you did supply a key, the headline says `KEY MISMATCH`. This is not a failure on its own. Obtain the right key out of band and re-run, or require it explicitly if its absence should fail.
- Unattributed. No operator attestation is present, or none verifies against a key you trust. The record may still have integrity and a valid head signature, but no operator key has claimed accountability. If you need a named, key-backed claim, treat this as insufficient and require it.
- Capture level `full`, `partial`, `structural` or `unknown`. It says how much of the session content was recorded, and it is part of the signed record. If your evidence needs full message content, require it with `--require-capture full`; every other level fails that check, and so does a bundle with redacted content. `full` means each recorded call has its content, not that every call was recorded. See [Capture levels](../concepts/capture-levels.md).
- Omissions and redactions. Reports list what the importer knows it left out, and every redacted object with its reason. Read both before you rely on the record.
- Time. Event times are claims by the producer. A timestamp that verifies under `--tsa-ca` shows that the signature or head existed no later than the stated time. It does not show when the session ran. See [Trusted timestamps](../guides/trusted-timestamps.md).

## A note on stripped trust metadata

Signatures, operator attestations and timestamps are additive manifest fields. An intermediary who controls the file can remove them, and the remaining record still verifies for integrity. Cryptography cannot prove that something absent was once present. If provenance or accountability matters, do not rely on a signature merely being present in a bundle you happened to receive. Require it with the flags above and supply the trusted keys, so a stripped or unknown-key bundle fails rather than passes quietly.

## See also

- [Verifying evidence (for auditors)](../concepts/verifying-evidence.md)
- [Trust and threat model](../concepts/trust-model.md)
- [akmon bundle verify](../reference/bundle-verify.md)
- [agef-verify](../reference/agef-verify.md)
- [akmon bundle prove-openssl](../reference/bundle-prove-openssl.md)
- [Record who approved an AI change](./operator-sign-off.md)
