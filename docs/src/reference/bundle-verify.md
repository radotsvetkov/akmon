# akmon bundle verify

Documented for Akmon `3.1.2`.

Verify a `.akmon` bundle without touching the local journal. It runs the same checks as the standalone [`agef-verify`](./agef-verify.md) and takes the same flags.

## Usage

```bash
akmon bundle verify audit.akmon
akmon bundle verify audit.akmon --verify-key signer.pub --require-signature
akmon bundle verify audit.akmon --verify-key signer.pub --format markdown > report.md
akmon bundle verify audit.akmon --format json
akmon bundle verify audit.akmon --verify-key signer.pub --require-signature \
  --tsa-ca tsa-ca.pem --require-timestamp
```

## What it checks

- Manifest schema, event framing, and that every object re-hashes to its name.
- The hash chain from the first event to the session head, and that the manifest head matches.
- Object closure: every referenced object is present, and no unreferenced object is (`unreferenced_object`).
- Provider-call invariants inside events (`event_invariant`).
- Archive strictness: duplicate entries, badly named objects, and (by default) any file outside `manifest.json`, `events.bin`, and `objects/<hex>` fail verification. So does data after the end of the archive, and extra text in tar headers such as user names.
- Redaction sentinels: which objects were replaced, and the reason given.
- With `--verify-key`: each signature in `manifest.signatures[]` against the keys you trust.
- With `--operator-key`: each operator attestation against the operator keys you trust.
- With `--tsa-ca`: each RFC 3161 token in `manifest.timestamps[]` against the CA certificates you trust.

**Without `--require-signature`, a pass means integrity only.** Anyone can build an internally consistent bundle. Authorship needs a key you trust. A `--verify-key` that matches no signature does not fail the run by itself; the headline says that the signature was not verified.

## Options

| Option | Meaning |
| --- | --- |
| `--verify-key <HEX_FILE>` | Trusted signer public key (64 hex chars in a file). Repeatable. |
| `--require-signature` | Fail unless at least one signature verifies against a `--verify-key`. |
| `--operator-key <HEX_FILE>` | Trusted operator public key. Repeatable. |
| `--require-operator` | Fail unless at least one operator attestation verifies against an `--operator-key`. |
| `--require-operator-key <HEX_FILE>` | Fail unless this specific key attested. Repeatable; also trusts the key. |
| `--require-capture full` | Fail unless every recorded call has its content. Rejects `partial`, `structural` and `unknown`, and any redacted content. |
| `--tsa-ca <PEM>` | CA certificate of a time-stamping authority you trust, obtained from the TSA. Repeatable. There are no built-in roots. |
| `--tsa-cert <PEM>` | Extra TSA certificate, for tokens that do not carry their own. Helps to build the chain and is not trusted by itself. Repeatable. |
| `--require-timestamp` | Fail unless at least one trusted timestamp is established. |
| `--allow-extra-files` | Tolerate unknown files and extra tar header data. Default is strict reject. |
| `--max-decoded-bytes <BYTES>` | Decompression limit. Default `1073741824` (1 GiB). It also bounds memory: a hostile bundle can use somewhat more than this. Set a lower value, such as `67108864`, for files from strangers. |
| `--max-events <N>` | Refuse bundles with more events (`too_many_events`). Default `1000000`. |
| `--format human\|json\|markdown` | `human` on stderr (default), `json` on stdout, or a Markdown auditor report on stdout. |

## Reading the result

The human headline states exactly what was established:

| Headline | Meaning |
| --- | --- |
| `verified bundle: integrity OK; signature verified by key_id=<id>` | Contents match the head, and a trusted key signed it. |
| `KEY MISMATCH: the supplied --verify-key did NOT sign this bundle; integrity OK; …` | You supplied a key, and it did not sign this bundle. The exit code is still `0` unless you pass `--require-signature`. The same applies to `--operator-key`. |
| `verified bundle: integrity OK; signature present but NOT verified (…integrity only)` | Signed, but you supplied no key. |
| `verified bundle: integrity OK; UNSIGNED (integrity only)` | No signature at all. |
| `bundle verification FAILED` | Something does not match, or a requirement is not met. The headline names the first reason; the violations list has all of them. |

The headline gets a suffix when objects were redacted or when omissions are known. The wording can change between releases. For automation use the exit code or JSON.

The body shows the head, the capture level with known omissions, redacted objects, signatures, operators and trusted timestamps. For times it shows:

- the **session window**: first and last event times from the producer's clock;
- for an imported trace, the **import window** instead (when it was imported), and the **activity window** (when the calls ran, as reported by the source telemetry).

None of these is a trusted time. The body also shows the **unsigned metadata** (`created_at`, `ended_at`, producer). That metadata is not covered by any signature. If it disagrees with the event timestamps you get a warning, not a failure.

`--format markdown` writes the same result as a report with a verdict, a checks table, and "What this proves" and "What this does not prove" sections. Text from the bundle is escaped. In human and Markdown output, anything but a plain identifier is also put in double quotes, and a quote inside it is written `\"`. **Words in quotes are claims from the file, not findings of the verifier.**

## JSON output

`--format json` prints `BundleVerifyReportV1`. Main fields:

| Field | Meaning |
| --- | --- |
| `passed` | The overall verdict, including any `--require-*` flags. |
| `integrity_ok` | The hash chain, objects, and head are consistent. |
| `signature_verified` | At least one signature verified against a trusted key. Read it together with `integrity_ok` and `passed`. |
| `operator_key_verified` | At least one operator attestation verified against a trusted key. |
| `timestamp_verified` | At least one trusted timestamp was established. |
| `head`, `hash_algorithm` | The session head and its algorithm. |
| `session_window` | `first_event_at` and `last_event_at`, from the producer's clock. For an import this is the import time. |
| `activity_window` | For imports: `start`, `end` and `source`, as reported by the telemetry. Otherwise `null`. |
| `capture_origin` | `native` (reference agent), `otel_import` or `unknown`. |
| `capture` | `null` for native sessions. For imports: `level`, `source_semconv`, per-call facts in `calls[]`, and the omission counters listed below. |
| `redacted_objects` | `count`, `content_count`, `malformed_count` and `objects[]` with hash, size and reason. |
| `signatures[]` | `scheme`, `outcome`, `key_id` and `claimed_key_id`. |
| `operators[]` | The same, plus the self-asserted `operator_id`, `display_name`, `role` and `org`. |
| `timestamps[]` | `scheme`, `target`, `key_id`, `outcome`, `accepted`, `gen_time` or `claimed_gen_time`, `accuracy_seconds`, `serial_number`, `tsa_certificate_sha256`, `revocation` (always `not_checked`), and `detail` when there is something to explain. |
| `unsigned_metadata` | `created_at`, `ended_at`, `producer_name`, `producer_version`. Not signed. |
| `completeness_note` | A fixed sentence: no tool can prove that everything was recorded. |
| `warnings[]` | Each with a `category`. Warnings never fail verification. |
| `violations[]` | Why verification failed, each with a `category`. At most 1000 integrity violations are listed. |
| `violations_total`, `violations_truncated` | How many there were, and whether the list was cut. |

**Key ids.** For a verified entry, `key_id` is the id of the key that checked it. `claimed_key_id` is what the file says. That label is not signed, so a difference gives the warning `key_id_mismatch`.

**Omission counters in `capture`.** `skipped_operations[]` (operation, spans, with_content), `unresolved_parent_spans`, `dropped` (attributes and events), `unparseable_content_slots`, `referenced_content_slots` and `unjoined_log_records`. A counter that is zero is left out.

### Categories

| List | Category | Meaning |
| --- | --- | --- |
| `violations` | `signature_requirement_unmet` | `--require-signature` was not met: unsigned, no key given, or no key matched. |
| | `signature_invalid` | A signature by a key you trust does not verify. |
| | `operator_requirement_unmet`, `operator_attestation_invalid` | The same for operator attestations. |
| | `capture_requirement_unmet` | The capture level is too low, unknown, or content was redacted. |
| | `timestamp_requirement_unmet` | `--require-timestamp` was not met. |
| | `timestamp_invalid` | A token from a CA you trust fails a check. |
| | others, such as `object_hash_mismatch` | The contents do not match the head. |
| `warnings` | `unknown_manifest_field` | The manifest has fields that this version does not know. No signature covers them and nothing checked them, so do not rely on them. The bundle can still pass. |
| | `key_id_mismatch`, `key_id_malformed` | The unsigned key label is wrong. |
| | `verify_key_did_not_sign`, `operator_key_did_not_sign` | You supplied a key, and it did not sign this bundle. |
| | `manifest_created_at_mismatch`, `manifest_ended_at_mismatch` | Unsigned metadata disagrees with the events. |
| | `activity_window_mismatch`, `import_record_field_ignored` | The import record is odd or has fields that could not be read. |
| | `malformed_redaction_sentinel` | An object looks like a sentinel but is not a valid one. |
| | `timestamp_before_last_event`, `timestamp_in_future` | The trusted time does not fit the event times or your clock. |

Errors that stop verification before a report exists (unreadable file, bad key file) use the shared error object `{tool, akmon_version, passed: false, error, category}`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Passed: integrity plus any `--require-*` requirements. Also on `KEY MISMATCH` without `--require-signature`. |
| `1` | Failed, including a malformed, corrupt, truncated, or oversized archive. |
| `2` | Usage error. |
| `3` | I/O or environment error, for example a missing bundle, an invalid key file, or a `--tsa-ca` file without a CA certificate. |

## Repacked bundles

Do not unpack a bundle and pack it again with `tar`. Ordinary `tar` adds user names and other data that strict verification refuses. Send the file as Akmon wrote it.

## Operator identity

"Verified" attaches to the key, never to the name. The `operator_id`, `role`, and `org` strings are whatever the signer typed. Binding a key to a real person is something you establish out of band. See [Operator sign-off](../use-cases/operator-sign-off.md).

## See also

- [agef-verify](./agef-verify.md)
- [What verification proves](../concepts/verifying-evidence.md)
- [akmon bundle prove-openssl](./bundle-prove-openssl.md)
- [akmon bundle timestamp](./bundle-timestamp.md)
- [akmon bundle import](./bundle-import.md) (`--verify-only` runs the same checks)
