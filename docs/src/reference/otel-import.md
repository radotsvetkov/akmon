# akmon otel import

Documented for Akmon `3.1.0`.

Import one OpenTelemetry GenAI trace (OTLP/JSON or JSON Lines) into a new AGEF session in the local journal. [`akmon seal`](./seal.md) runs this step for you; use `otel import` directly when you want to inspect the session before sealing it.

## Usage

```bash
akmon otel import trace.json
akmon otel import trace.json --journal ~/audit/journal
akmon otel import batch.json --trace-id 4bf92f3577b34da6a3ce929d0e0e4736
akmon otel import trace.json --format json
```

In human mode the new session id is printed alone on stdout. Details and warnings go to stderr, so this works:

```bash
sid=$(akmon otel import trace.json --journal ./j)
akmon bundle export "$sid" --journal ./j --output "$sid.akmon"
```

## Options

| Option | Meaning |
| --- | --- |
| `--journal <DIR>` | Journal directory. Default: the per-user journal (`$XDG_STATE_HOME/akmon/journal`). |
| `--trace-id <HEX>` | Import only this trace. Required when the file holds spans from more than one trace. |
| `--max-bytes <BYTES>` | Refuse larger trace files. Default `268435456` (256 MiB). |
| `--format human\|json` | Output format. Default `human`. |

## What it reads

The file holds one OTLP/JSON document, or several: one per line (JSON Lines, as the Collector's `file` exporter writes them) or one after another. Pass the whole file. Documents can hold spans (`resourceSpans`) and log records (`resourceLogs`). Log records are matched to spans by trace id and span id, whatever their order.

Supported conventions:

- **Structured form**: semantic conventions v1.37 up to the standalone GenAI conventions **v0.1.0**. Messages come from `gen_ai.input.messages`, `gen_ai.output.messages` and `gen_ai.system_instructions`, as span attributes or on a `gen_ai.client.inference.operation.details` event or log record.
- **Legacy message events**, v1.36 and earlier: `gen_ai.system.message`, `gen_ai.user.message`, `gen_ai.assistant.message`, `gen_ai.tool.message`, `gen_ai.choice`, as span events or log records.

The GenAI conventions are still marked as in development, so attribute names can change. The version the producer declared (its schema URL) is recorded as `source_semconv`, or `undeclared`.

## What becomes what

| In the trace | In the session |
| --- | --- |
| `chat`, `text_completion`, `generate_content`, `realtime_inference`, `fetch_response`, `embeddings` | A provider call with request and response |
| `execute_tool`, and MCP `tools/call` spans | A tool call with input and output |
| Retrieval, memory and plan spans | Structural entries with their attributes. They are not calls and have no content slots. |
| Other `gen_ai.*` events, such as evaluation results | Structural entries |
| Agent and workflow spans, speech, unrecognized operations | Not imported. Counted by name, with a note if they carried message content. |

**One tool call, several spans.** A framework, an MCP client and an MCP server may each record the same call. Nested spans of the same tool whose name, call id, arguments, result and outcome do not contradict each other become one tool call that lists every span id. Spans that differ stay separate calls.

**Failures.** Span status `ERROR`, `error.type`, or an exception event marks the call as failed.

**Per-call facts.** Model, parameters, token usage, finish reasons, ids, tool definitions and times are kept for each call in the session's config object, which the signature covers.

**Conflicting records.** When a trace records the same content twice and the copies differ, one is used for the call and the other is kept as a content variant in the config object.

## Capture levels and omissions

GenAI message content is opt-in in OpenTelemetry, so many traces carry metadata without messages. The importer counts content slots: the request and response of every provider call, and the input and output of every tool call.

| Level | Meaning |
| --- | --- |
| `full` | Every slot holds real captured content. |
| `partial` | Some slots do, or a recorded call or an unrecognized operation had content that could not be imported. |
| `structural` | None do: the shape of the session (calls, tools, timing, models) without content. |

`full` is about the calls that were imported. It does not say that the trace was complete. Known operations that Akmon skips, such as speech, do not lower the level, even when they carried content. They are listed as omissions, so read those too. [Capture levels](../concepts/capture-levels.md) explains what lowers a level, what is reported as an omission, and what cannot be detected.

The importer prints a warning on stderr when something is missing, for example a span whose parent is not in the input. The same facts go into the signed record and appear in verification reports.

## Timestamps

- **Import time.** Each event is stamped when it is written to the journal. Verification reports call this the import window.
- **Source times.** The start and end of each call come from the trace. Reports show them as the activity window.

Both are part of the record, so the signature covers them: nobody can change them afterwards unnoticed. Neither is a trusted time. One comes from the clock of the importing machine, the other from the source telemetry. To show when evidence existed, add a [trusted timestamp](../guides/trusted-timestamps.md).

## Input rules

- One trace per import. Use `--trace-id` when the file holds several.
- Identical duplicate spans are dropped; differing spans with the same id are refused.
- Imported spans must carry valid start and end timestamps.
- A trace without any provider call or tool call is refused.
- The whole trace is validated before anything is written. A refused trace leaves no session behind.
- Very large traces are limited: 256 MiB of input by default, 100,000 calls, 256 KiB for one metadata value. What does not fit is counted and reported.

## Sensitive data

Importing keeps more than the messages. All `gen_ai.*` and `mcp.*` attributes of the imported spans are sealed as they are. That can include signed URLs in `gen_ai.*_ref` attributes, session ids, error messages and stack traces. Most of this sits in the session's config object, which [`akmon redact`](./redact.md) cannot remove. Clean the trace before you import it if it holds secrets.

Journals that `otel import` and `seal` create are readable by their owner only (directory `0700`, database `0600` on Unix).

## JSON output

`--format json` prints one report. Main fields:

| Field | Meaning |
| --- | --- |
| `session_id`, `journal_path`, `next_command` | The new session, where it is, and how to export it. |
| `capture_level`, `content_slots_real`, `content_slots_total` | The level and the count behind it. |
| `capture_lowered` | `true` when all slots had content but the level was lowered to `partial` because other content is missing. |
| `provider_calls`, `tool_calls`, `failed_calls` | What was imported. |
| `spans_skipped`, `skipped_operations[]` | What was not imported: `operation`, `spans`, `with_content`. |
| `unresolved_parent_spans` | Spans whose parent is not in the input. |
| `dropped_attributes`, `dropped_events` | Losses reported by the source. |
| `unparseable_content_slots`, `referenced_content_slots` | Content that was cut off or unreadable, and content that is stored elsewhere. |
| `log_records_joined`, `unjoined_log_records`, `other_trace_log_records`, `duplicate_log_records_dropped` | What happened to log records. |
| `tool_spans_merged`, `duplicate_spans_dropped` | Spans that described the same thing. |
| `content_variants_recorded`, `content_variants_omitted` | Differing copies of content, kept or too large to keep. |
| `structural_spans_recorded`, `structural_events_recorded` | Entries without a call. |
| `oversized_values_omitted`, `config_entries_omitted`, `unrecorded_items` | What exceeded a limit or has no place in the record. |
| `notices[]` | The warnings, as text. |
| `semconv_version` | The newest conventions this importer supports: `genai-0.1.0`. |
| `source_semconv`, `source_form`, `trace_id` | What the trace declared, which forms were found, and its id. |

Error categories with exit `2`: `parse_error`, `multiple_traces`, `trace_id_not_found`, `duplicate_span_id`, `no_genai_spans`, `invalid_timestamp`, `trace_too_large`, `legacy_semconv_unsupported`, `empty_trace`. I/O and journal errors exit `3`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Trace imported. |
| `2` | Input refused (unparseable, too large, unrecognized legacy event, several traces without `--trace-id`, duplicate span ids, no GenAI spans, invalid timestamps, empty trace). |
| `3` | I/O or environment error. |

## See also

- [Seal an OpenTelemetry trace](../guides/seal-otel-trace.md)
- [akmon seal](./seal.md)
- [akmon bundle export](./bundle-export.md)
