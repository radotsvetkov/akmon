# Capture levels

Documented for Akmon `3.1.1`.

Every Akmon session records how much of the original session it actually contains. The level comes from the session record itself, so it cannot be raised after sealing without breaking the signature.

## The levels

Akmon counts **content slots**: the request and the response of every provider (model) call, and the input and the output of every tool call.

| Level | Meaning | Typical source |
| --- | --- | --- |
| `full` | Every slot holds real captured content. | The bundled reference agent; an OpenTelemetry trace with message content enabled. |
| `partial` | Some slots hold content and some do not, or a recorded call or an unrecognized operation had content that could not be imported. | A trace where content was captured for some calls, or cut off. |
| `structural` | No slot holds content. The record shows which models and tools were called, in what order, when, and with what outcome. | An OpenTelemetry trace with default settings (content capture off). |
| `unknown` | The record of how the session was captured is missing, redacted or not recognized. | A bundle from another producer, or one whose capture record was redacted. |

Message content is opt-in in the OpenTelemetry GenAI conventions, so many production traces are `structural`. That is still evidence of what the agent did. It is not evidence of what it said.

Embeddings calls never count as full, because their output is a vector, not message content.

## What `full` does not mean

`full` means that every **recorded** call has its content. It does not mean that every call was recorded. A trace that was cut in half can still be `full` if both halves of each remaining call are there.

No tool can prove that everything an agent did was recorded. Verification reports say so, and list the omissions Akmon could detect.

### What lowers a trace to `partial`

- A call without its request, response, input or output.
- A message or message part that was recorded without its content, for example `"parts": []`, `"content": null`, a text part with no `content`, or a tool response that is `null`. An empty string counts as recorded content.
- Message or tool JSON that is cut off or cannot be read. The fragment is kept, but it does not count as content.
- An operation Akmon does not recognize that carried message content.
- Content the source reports as dropped, or content that could not be recorded.
- Content that is stored elsewhere and only referenced by a link (`gen_ai.*_ref`).

### What is reported without changing the level

- Spans whose parent is not in the input. The trace may be cut off.
- Operations that Akmon knows and skips, by name and count, for example an agent wrapper span or a speech recording. **This holds even when the skipped span carried content.** The import warning and the report then say how many of the skipped spans had content.
- Attributes or events the source says it dropped.
- Log records that match no imported call.

So a `full` bundle can still lack content that the importer saw. Read the known omissions as well as the level.

These appear as warnings on import and seal, in `known_omissions` in the JSON output of `akmon seal`, and under "known omissions" in verification reports. They are part of the signed record.

### What cannot be detected

- An action the instrumentation never recorded.
- A span removed before import, if no remaining span names it as its parent.
- Plain text that was cut off. Broken JSON can be recognized; a shortened sentence cannot.

## Where to see it

- `akmon otel import` prints the level and the slot count, for example `capture level: full (4/4 content slots captured)`.
- `akmon seal` prints the level and the known omissions. In its JSON output they are `capture_level` and `known_omissions`.
- `agef-verify` and `akmon bundle verify` show both in human and Markdown output. In JSON, read `capture_origin` (`native`, `otel_import` or `unknown`) and `capture.level`. Sessions from the reference agent have no `capture` object in JSON; the text output says `FULL (native Akmon capture)`, `capture_origin` is then `native`, and the recording is full.

## Requiring a level

```bash
agef-verify audit.akmon --verify-key signer.pub --require-signature --require-capture full
```

`--require-capture full` fails on `partial`, `structural` and `unknown`. It also fails when content was redacted, for reference-agent sessions too. The reported level stays what it was at capture, so a redacted copy can still show `FULL`. The headline and the list of redacted objects say what was removed.

Decide up front which kinds of evidence need full content, and gate on it.

## Full capture is not replay

Replay (`akmon replay`) needs every provider response and tool output as recorded by Akmon itself, so it works for sessions from the bundled reference agent, in the journal where they were recorded. A session imported from a bundle does not replay, because bundles do not carry the raw model stream. It still passes `--require-capture full`. An imported trace, even at `full`, is a record and not an execution. Replay refuses it.

## See also

- [akmon otel import](../reference/otel-import.md)
- [akmon redact](../reference/redact.md)
- [What verification proves](./verifying-evidence.md)
