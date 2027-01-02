# akmon bundle import

Documented for Akmon `3.1.3`.

## Who this is for

Teams validating and ingesting portable `.akmon` bundles into local journals.

## What you will have at the end

- A verified bundle (`--verify-only`) or imported session.
- Clear handling for collisions and archive validation failures.

## Prerequisites

- Path to a `.akmon` bundle file.
- Write access to target journal if ingesting.

## Steps

```bash
akmon bundle import <bundle-path> [OPTIONS]
```

```bash
akmon bundle import <bundle-path> \
  [--journal <path>] \
  [--format <human|json>] \
  [--verify-only] \
  [--allow-extra-files] \
  [--rename-to <NEW_UUID>]
```

1. Validate bundle only (no local writes):

```bash
akmon bundle verify /path/to/audit.akmon
```

(`akmon bundle import … --verify-only` is a legacy alias with identical behavior.)

2. Import into journal:

```bash
akmon bundle import /path/to/audit.akmon
```

3. Resolve session-id collisions with rename:

```bash
akmon bundle import /path/to/audit.akmon --rename-to <new-uuid>
```

4. Use JSON output in CI:

```bash
akmon bundle import /path/to/audit.akmon --verify-only --format json
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Bundle imported successfully (or verified successfully with `--verify-only`) |
| `1` | Validation failed (integrity or structure violation), including a malformed, corrupt, truncated, or oversized archive |
| `2` | Usage error: session id collision without `--rename-to`, or the target journal uses a different hash algorithm (`hash_algorithm_mismatch`, checked before anything is written) |
| `3` | I/O or environment error (bundle not found, unwritable journal) |

A journal created by the import is readable by its owner only (directory `0700`, database `0600` on Unix).

## Verification

```bash
akmon bundle import /path/to/audit.akmon --verify-only --format json | jq '.passed'
```

Expected result: `true` for valid bundle, otherwise `false` with violations and exit `1`.

## What you can do with an imported session

You can verify, inspect, compare, redact and export it again. **You cannot replay it**, even if it is a full recording from the bundled agent. Bundles do not carry the raw model stream that [`akmon replay`](./replay.md#keep-the-journal-if-you-want-to-replay-later) needs. Replay works only in the journal where the session was recorded.

## Validation checks (AGEF alignment)

Import validation aligns with AGEF structural/integrity requirements, including:

- Manifest parse/schema-required fields
- `events.bin` frame decoding (length-prefixed canonical CBOR events)
- Event hash-chain integrity
- Object closure (all referenced hashes present, no unreferenced objects)
- Object byte re-hash (bytes match hash key)
- Head consistency (`manifest.session.head` matches terminal event hash)
- Session boundary invariants (`SessionStart` first, `SessionEnd` terminal)
- Sequence continuity (`0..n-1`)
- No data after the end of the archive, and no extra text in tar headers
- Strict unknown-content handling by default (unknown event tags/statuses/extra archive files rejected unless flags permit)

## Troubleshooting

- An imported session can be verified, inspected and sealed, but not replayed: a bundle does not carry the raw stream chunks. Run `akmon replay` on the journal that recorded the session.
- If import exits `2` for collision, rerun with `--rename-to <NEW_UUID>`.
- If verify-only exits `1`, inspect JSON `violations` categories.
- If `akmon replay` fails on an imported session, use the original journal.
- If import exits `3`, check bundle path, journal permissions, and disk availability.

## See also

- [akmon bundle verify](./bundle-verify.md)
- [agef-verify](./agef-verify.md): standalone bundle verifier (no Akmon CLI)
- `akmon bundle export`: [./bundle-export.md](./bundle-export.md)
- `akmon verify`: [./verify.md](./verify.md)
- `akmon inspect`: [./inspect.md](./inspect.md)
- [AGEF specification](https://github.com/radotsvetkov/agef)
