# akmon replay

Documented for Akmon `3.1.0`.

## Who this is for

Engineers replaying sessions recorded by the bundled reference agent to detect divergences and regressions.

Replay needs a full recording of every provider response and tool output, so it only works on reference-agent sessions. Sessions imported from OpenTelemetry are evidence records, not executions; replaying one is refused with exit `2` (`otel_import_not_replayable`).

**A session imported from a bundle cannot be replayed.** Bundles do not carry the raw stream chunks of the model responses, so replay stops with exit `3` (`missing_stream_chunks`). Replay it from the journal that recorded it.

## What replay does

Replay runs the agent loop again with everything that came from outside taken from the record:

- Model responses and tool results are the recorded ones. No model is called and no tool runs, so nothing on your machine changes and nothing is committed to git.
- Recorded permission decisions are played back. Replay does not check your current policy. It shows that the recorded session is consistent, not that the policy would allow it today.
- The working directory is the recorded one, so you can replay from any directory.

Replay then compares the events. A divergence means that this version of the agent would handle the same inputs differently.

Journals from 3.0.0 and earlier, which lack token counts in the recorded stream, still replay.

## What you will have at the end

- A replay pass/fail report (`default` or `strict` mode).
- Optional persisted replay session in a target journal.

## Prerequisites

- Source session UUID.
- Journal access to source session.

## Steps

```bash
akmon replay <session-id> [OPTIONS]
```

```bash
akmon replay <session-id> \
  [--journal <path>] \
  [--mode <default|strict>] \
  [--persist --persist-to <path>] \
  [--format <human|json>]
```

1. Run default replay:

```bash
akmon replay <session-id>
```

2. Use strict mode if you want tighter mismatch handling:

```bash
akmon replay <session-id> --mode strict
```

3. Use JSON in CI:

```bash
akmon replay <session-id> --format json
```

4. Persist replay output only with explicit target:

```bash
akmon replay <session-id> --persist --persist-to /path/to/replay-journal
```

`--persist-to` must be a different directory from the source journal (aliases and symlinks to it included); otherwise replay exits `2` with category `usage`. Without `--persist`, replay works in a random scratch directory that is always cleaned up.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Replay completed with no divergences (`passed: true`) |
| `1` | Replay completed with divergences (`passed: false`) |
| `2` | Usage error (invalid arguments, invalid flag combinations, `--persist-to` pointing at the source journal, or an OpenTelemetry-imported source session) |
| `3` | I/O or environment error: `session_not_found`, `journal_not_found`, `journal_locked` (another `akmon` process is using the journal), `missing_stream_chunks` (the session was imported from a bundle), malformed source, unwritable persist target |

## Verification

```bash
akmon replay <session-id> --format json | jq '.passed'
```

Expected result: `true` for equivalent replay; `false` if divergences are detected.

## Examples

### 1) Replay a session with default mode

```bash
$ akmon replay 550e8400-e29b-41d4-a716-446655440000
```

### 2) Replay in strict mode

```bash
$ akmon replay 550e8400-e29b-41d4-a716-446655440000 --mode strict
```

### 3) JSON output for CI

```bash
$ akmon replay 550e8400-e29b-41d4-a716-446655440000 --format json | jq '.passed'
```

### 4) Persist replay output in a target journal

```bash
$ akmon replay 550e8400-e29b-41d4-a716-446655440000 \
  --persist \
  --persist-to ./replay-journal
```

### 5) Replay from a non-default journal

```bash
$ akmon replay 550e8400-e29b-41d4-a716-446655440000 --journal /custom/journal
```

## Troubleshooting

- If `--persist` fails, ensure `--persist-to` is provided and writable.
- If replay cannot load source data, validate `--journal` path and source session UUID.
- If replay fails with divergences, inspect JSON `divergences` for event-level mismatch details.
- For integrity-first workflow, run `akmon verify <session-id>` before replay.

## See also

- [akmon verify](./verify.md)
- [akmon inspect](./inspect.md)
- [akmon bundle import](./bundle-import.md)
- [CLI Reference](./cli.md)
- [AGEF specification](https://github.com/radotsvetkov/agef)
