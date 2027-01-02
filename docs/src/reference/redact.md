# akmon redact

Documented for Akmon `3.1.3`.

## Who this is for

Teams generating sanitized derivative bundles for external review without exposing sensitive object content.

## What you will have at the end

- A derivative `.akmon` bundle with selected objects replaced by redaction sentinels. Verifiers see how many objects were redacted, and the reason you gave.
- A reproducible command trail with explicit rationale (`--reason`).

## Prerequisites

- Source session UUID.
- Object hashes to redact (find them with `akmon inspect <session-id> --verbose --resolve`; the full 64 characters are needed).
- Your signing key, because the derivative has to be signed again.
- Writable destination path for `--output`.

## Steps

```bash
akmon redact <session-id> [OPTIONS]
```

```bash
akmon redact <session-id> \
  --output <path> \
  --object <hash> [--object <hash> ...] \
  --reason <text> \
  [--journal <path>] \
  [--format <human|json>]
```

1. Find the objects that hold the text. **The same text is often stored in more than one object.** A user's question, for example, is in the user turn, in the request of every later model call, and perhaps in a tool input. Export the session, unpack it and search. Each file name in `objects` is the full hash that `--object` needs:

```bash
akmon bundle export <session-id> --output original.akmon
mkdir original
zstd -dc original.akmon | tar -xf - -C original
(cd original/objects && grep -rlF "text to remove" . | sed 's|^\./||')
```

This also searches objects that `akmon inspect` shows as binary. Text inside JSON can be escaped (quotes, line breaks), so search for short, plain pieces of it. Delete `original` and `original.akmon` when you are done, because they hold the sensitive text.

To see which event and field an object belongs to, ask `inspect` for JSON. This lists the readable objects that contain the text:

```bash
akmon inspect <session-id> --resolve --format json | jq -r --arg text "text to remove" '
  .events[] | .sequence as $n | .kind | .. | objects | . as $o
  | to_entries[]
  | select((.key | endswith("_text")) and (.value | type == "string" and contains($text)))
  | (.key | rtrimstr("_text")) as $field
  | "\($o[$field + "_hash"])  event \($n)  \($field)"'
```

The default text output of `inspect` shortens hashes to 8 characters, and `--object` does not accept those. It also leaves out model requests and responses.

2. Create sanitized derivative bundle:

```bash
akmon redact <session-id> \
  --output sanitized.akmon \
  --object <object-hash> \
  --reason "PII removal"
```

Repeat `--object` for every hash you found in step 1.

3. Check that the text is really gone:

```bash
mkdir check
zstd -dc sanitized.akmon | tar -xf - -C check
grep -rlF "text that must not be there" check && echo "STILL PRESENT"
```

4. Sign the derivative, add a timestamp if the date matters, and verify it:

```bash
akmon bundle sign sanitized.akmon --key signer.pk8
agef-verify sanitized.akmon --verify-key signer.pub --require-signature
```

The derivative is a new record with a new head. Signatures, operator attestations and timestamps of the original do not carry over.

## What cannot be redacted

A `--reason` longer than 16 KiB is refused (`reason_too_long`, exit `2`).

The session's **config object** is refused (`config_object_protected`, exit `2`). It says how the session was captured, and without it a verifier could not tell a full recording from an empty one. For imported traces it can also hold sensitive data: differing copies of messages (`content_variants`), stack traces (`calls[].exceptions`) and links. If you need those gone, clean the trace and import it again.

## What verifiers see

- The headline says how many objects were redacted, and the report lists each one with your reason. Do not put the sensitive text into `--reason`.
- The capture level stays what it was at capture, but `--require-capture full` fails when content was redacted.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Derivative bundle written successfully |
| `1` | Reserved (not currently emitted by `redact`) |
| `2` | Usage error (output exists, invalid hash format, object not in session, the protected config object, missing required flag) |
| `3` | I/O or environment error (journal/session not found, write failure, unreadable referenced object) |

## Verification

```bash
akmon redact <session-id> --output sanitized.akmon --object <object-hash> --reason "compliance" --format json | jq '.objects_redacted_count'
```

Expected result: positive redacted-object count and exit `0`.

## Sentinel format

Redacted objects are replaced by canonical-CBOR sentinel objects with this payload:

```json
{
  "akmon_redacted": true,
  "original_hash": "<hex of original>",
  "original_size": 1024,
  "reason": "<text from --reason>",
  "redacted_at": "<RFC3339 timestamp>"
}
```

## Personal data: what redaction does and does not do

`akmon redact` produces a redacted **derivative** bundle. It can support data-minimisation or erasure handling, for example sharing a copy with personal data removed. It does not settle your data protection duties by itself:

- The source journal session and the original bundle are unchanged and still hold the data. Any copies already handed out do too. Handle them separately under your own retention and erasure process.
- Each sentinel keeps the original object's `original_hash` and `original_size`. A hash of personal data may itself still be personal data, so treat the derivative bundle accordingly. Short or guessable content can be confirmed from its hash.

## Troubleshooting

- If output path exists, choose a new `--output` target.
- If `--object` is rejected, check that it is the full 64-character hash and that the session references it. `akmon inspect <session-id> --verbose` prints full hashes; without `--verbose` they are shortened.
- Redaction does not verify source integrity automatically; run `akmon verify <session-id>` first when required.

## See also

- [akmon verify](./verify.md)
- [akmon inspect](./inspect.md)
- [akmon bundle export](./bundle-export.md)
- [akmon bundle import](./bundle-import.md)
- [AGEF specification](https://github.com/radotsvetkov/agef)
