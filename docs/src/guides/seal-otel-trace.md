# Seal an OpenTelemetry trace from any agent

Documented for Akmon `3.1.0`.

If your agent emits OpenTelemetry GenAI traces, Akmon can seal a session from it without touching the agent. This guide covers getting the trace out, sealing it, and deciding how much content to capture.

## 1. Get the trace as OTLP/JSON

Akmon reads OTLP/JSON, the format an OTLP/HTTP JSON exporter sends. Common ways to get a file:

- **OpenTelemetry Collector.** Add a `file` exporter to the traces pipeline. It writes one JSON document per line. If your instrumentation puts messages in log records, export the logs pipeline too.
- **SDK exporters.** Some SDKs can write OTLP/JSON to a file or stdout directly.
- **Your observability backend**, if it can export a trace in OTLP/JSON.

**Pass the whole file.** A Collector often spreads one trace over several lines. Akmon joins them. If you cut out a single line, you may seal half a trace. If traces and logs are in separate files, put them together first:

```bash
cat traces.jsonl logs.jsonl > trace.jsonl
```

If the file holds several traces, pick one with `--trace-id`.

Supported conventions: semantic conventions v1.37 up to the standalone GenAI conventions v0.1.0, and the legacy message events of v1.36 and earlier. See [akmon otel import](../reference/otel-import.md) for the details and the input rules.

## 2. Decide on content capture

OpenTelemetry instrumentations do not record prompts and responses unless you turn that on. The setting depends on the instrumentation, so check its documentation:

- The GenAI conventions v0.1.0 describe `OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT`, with `NO_CONTENT` (default), `SPAN_ONLY`, `EVENT_ONLY` and `SPAN_AND_EVENT`. With `EVENT_ONLY` the messages are in log records, so export those too.
- Older instrumentations use `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT`.

The choice sets the [capture level](../concepts/capture-levels.md):

- Content off: `structural`. The bundle proves which models and tools were called, in what order, and with what outcome, but not what was said.
- Content on: `full` (or `partial` if some calls lack content). The bundle also contains the messages.

Full capture makes stronger evidence and a more sensitive file. If a bundle must leave your organization, plan for [redaction](../reference/redact.md) and for who may read it.

## 3. Seal it

```bash
akmon bundle keygen --out signer.pk8 --public-out signer.pub   # once
akmon seal trace.json --key signer.pk8 --output audit.akmon
```

`akmon seal` prints the capture level and any known omissions, writes `audit.akmon` and `audit.akmon.pub`, and prints the commands to give your verifier. `audit.akmon.pub` is a convenience copy of the signer public key: send it (or `signer.pub`) to the verifier over a separate, trusted channel, and tell them to verify with the key they received that way, never with a `.pub` that arrived next to the bundle. Add `--proof-dir proof` if the verifier wants to check the signature with OpenSSL alone, `--tsa-url … --tsa-ca …` for a [trusted timestamp](./trusted-timestamps.md), and `--operator-key … --operator-id …` to record who approved the session.

To keep the imported session in a specific journal (for example one per project), pass `--journal <DIR>`.

## 4. Check what you sealed

```bash
agef-verify audit.akmon --verify-key signer.pub --require-signature
```

Check against `signer.pub`, the public key you generated and hold, rather than the copy written next to the bundle.

Read three things in the output:

- **`capture:`** If it says `STRUCTURAL` and you expected content, the instrumentation did not record it, or the messages are in log records you did not include.
- **`known omissions`** A warning about a missing parent span usually means the file is cut off. Export the trace again after it has finished, with all its lines.
- **`activity window`** This is when the calls ran, according to the trace. Check that it is the run you meant.

No omissions listed does not prove that the trace is complete. Akmon cannot see an action that was never recorded.

## Automating it

In CI or a collector-side job, seal each trace as it is exported. `akmon seal` does not create parent directories, so create the output directory first:

```bash
mkdir -p evidence
akmon seal "$TRACE" --key "$SIGNER_KEY" --output "evidence/$(basename "$TRACE" .json).akmon" --format json
```

`--format json` prints a single object with `session_id`, `bundle`, `capture_level`, and `verify_command`. Exit codes: `0` sealed, `1` verification failure, `2` bad input, `3` I/O error, `4` sealed but without the timestamp you asked for. Check `known_omissions` too if your pipeline should stop on an incomplete trace.

## See also

- [Walkthrough: a metadata-only OTEL trace to an OpenSSL proof](../tutorials/otel-to-openssl-walkthrough.md)
- [akmon seal](../reference/seal.md)
- [Hand evidence to an auditor](./hand-to-auditor.md)
