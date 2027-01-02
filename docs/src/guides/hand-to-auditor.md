# Hand evidence to an auditor

Documented for Akmon `3.1.3`.

You have a sealed bundle. This page covers what to send, how to send it, and what to tell the person who checks it.

## What to send

| Item | How to send it | Why |
| --- | --- | --- |
| `audit.akmon` | Any channel: email, file share, ticket attachment. | The evidence. Changes to it show up at verification. |
| The signer public key (`audit.akmon.pub` or `signer.pub`) | A **separate, trusted** channel: your website, a signed email, a key registered in their system, or read out on a call. | If the bundle and key travel together, whoever can replace one can replace both. |
| The operator public key, if you attested | Same as the signer key. | Lets them check who approved. |
| The name of the TSA, if you timestamped | In the cover note. | They download the TSA's CA certificate themselves. Do not send it with the bundle. |
| `proof/` directory (optional) | With the bundle. | Lets them check the signature and timestamps with OpenSSL. |

For a long-running relationship, register your signer public key with the auditor once, and send only bundles afterwards.

## What to tell them

A short cover note is enough:

> Attached is `audit.akmon`, a signed record of the agent session for change 1234. Our signing key's fingerprint (key_id) is `327f8f3b…771f`; the public key is published at our usual location. To verify, install `agef-verify` (Homebrew `radotsvetkov/akmon` tap, or the release binary with `SHA256SUMS`) and run:
>
> `agef-verify audit.akmon --verify-key signer.pub --require-signature --format markdown > report.md`
>
> The session's capture level is `full`. The importer reported no omissions. The bundle carries a trusted timestamp from Example TSA; to check it, download their CA certificate and add `--tsa-ca example-tsa-ca.pem --require-timestamp`. No network access is needed for verification.

The key_id is printed by `akmon bundle keygen` and `akmon seal`. Giving it in the note lets the auditor confirm they hold the right key.

If the report lists known omissions or redacted objects, say so in the note and explain them. The auditor will see them anyway.

## What the auditor does

```bash
agef-verify audit.akmon --verify-key signer.pub --require-signature
```

- Exit `0` with a headline starting `verified bundle: integrity OK; signature verified by key_id=…` means the bundle is intact and your key signed it.
- `--format markdown` produces a report with a verdict, a checks table, and plain-language "What this proves" and "What this does not prove" sections they can attach to their file.
- If they do not want to run any Akmon software, they run the OpenSSL command from the `proof/` directory. That proves the key signed head H; `agef-verify` is what ties H to the contents.

Point them to [What verification proves](../concepts/verifying-evidence.md) so the result is not over-read: it does not prove when the session ran, who holds the key, that everything was recorded, or that the agent was right. A trusted timestamp shows that the signature existed no later than a given time.

## If the bundle contains sensitive content

A `full` capture contains prompts and responses. Before sending outside your organization:

1. Create a redacted derivative with [`akmon redact`](../reference/redact.md). Redacted objects are replaced by sentinels that record the reason. The structure stays verifiable, and the verifier's report lists what was redacted.
2. Sign the derivative (`akmon bundle sign`), since it has a new head. Attest and timestamp it again if you need that; redaction drops signatures, attestations and timestamps.
3. Keep the original sealed bundle under retention, so you can produce it to an authority if required.
4. Check what is left. For an imported trace, the session's config object holds call metadata, and it can hold message variants and exception stack traces. It cannot be redacted. If it contains something you may not send, clean the trace and import it again.

## Recipe: a disclosure pack

Use this when a court, an authority or the other party asks for records, and the reader is not technical. EU product liability law, for example, lets courts ask for evidence in an accessible and understandable form, and lets you protect trade secrets ([Directive (EU) 2024/2853](http://data.europa.eu/eli/dir/2024/2853/oj), Art. 9). Let your lawyers decide what goes in.

```bash
mkdir pack

# 1. The redacted derivative, signed and timestamped again.
#    The same text can be in several objects: pass --object for each, and check the result
#    (see the redact reference).
akmon redact <session-id> --object <object-hash> --reason "trade secret" \
  --output pack/session-redacted.akmon
akmon bundle sign pack/session-redacted.akmon --key signer.pk8
akmon bundle timestamp pack/session-redacted.akmon \
  --tsa-url "$TSA_URL" --tsa-ca tsa-ca.pem

# 2. A report a person can read
agef-verify pack/session-redacted.akmon --verify-key signer.pub --require-signature \
  --tsa-ca tsa-ca.pem --require-timestamp --format markdown > pack/report.md

# 3. Files for a check without Akmon
akmon bundle prove-openssl pack/session-redacted.akmon \
  --verify-key signer.pub --out-dir pack/proof
```

Add a one-page note: which session this is, what was redacted and why, the key_id, the TSA, and the commands to repeat the check. Keep the sealed original ready. If the redactions are disputed, a court or an agreed expert can compare the two: every sentinel names the hash of the object it replaced.

## See also

- [Verify on an air-gapped machine](../use-cases/air-gapped-audit.md)
- [agef-verify](../reference/agef-verify.md)
- [Retention and archiving](./retention.md)
