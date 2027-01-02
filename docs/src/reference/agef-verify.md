# agef-verify

Documented for Akmon `3.1.2`.

`agef-verify` is a small, standalone verifier for `.akmon` bundles. It is what you give an auditor. It does not include the agent or any network code, and it runs offline.

## Install

```bash
brew tap radotsvetkov/akmon
brew install agef-verify
```

or download the `agef-verify-*` binary from a GitHub release and check it against `SHA256SUMS` ([Install](../getting-started/installation.md)).

## Usage

```bash
agef-verify audit.akmon --verify-key signer.pub --require-signature
agef-verify audit.akmon --verify-key signer.pub --require-signature --format markdown > report.md
agef-verify audit.akmon --format json

# also require a trusted time; tsa-ca.pem comes from the time-stamping authority
agef-verify audit.akmon --verify-key signer.pub --require-signature \
  --tsa-ca tsa-ca.pem --require-timestamp
```

## Options

The same verification flags as [`akmon bundle verify`](./bundle-verify.md):

| Option | Meaning |
| --- | --- |
| `--verify-key <HEX_FILE>` | Trusted signer public key (64 hex chars in a file). Repeatable. |
| `--require-signature` | Fail unless a signature verifies against a `--verify-key`. |
| `--operator-key <HEX_FILE>` | Trusted operator public key. Repeatable. |
| `--require-operator` | Fail unless an operator attestation verifies. |
| `--require-operator-key <HEX_FILE>` | Fail unless this specific key attested. Repeatable. |
| `--require-capture full` | Fail unless every recorded call has its content. Rejects `partial`, `structural`, `unknown` and redacted content. |
| `--tsa-ca <PEM>` | CA certificate of a time-stamping authority you trust. Repeatable. There are no built-in roots. |
| `--tsa-cert <PEM>` | Extra TSA certificate for tokens that do not carry their own. Not trusted by itself. Repeatable. |
| `--require-timestamp` | Fail unless a trusted timestamp is established. |
| `--allow-extra-files` | Tolerate unknown files in the archive. |
| `--max-decoded-bytes <BYTES>` | Decompression limit. Default `1073741824` (1 GiB). It also bounds memory: a hostile bundle can use somewhat more than this. Set a lower value, such as `67108864`, for files from strangers. |
| `--max-events <N>` | Refuse bundles with more events. Default `1000000`. |
| `--format human\|json\|markdown` | `human` on stderr (default), `json` on stdout, or a Markdown auditor report on stdout. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Passed. Without `--require-signature` this means **integrity only**, also when your `--verify-key` did not sign the bundle (headline `KEY MISMATCH`). Check `signature_verified` in JSON. |
| `1` | Failed, including a malformed, corrupt, truncated, or oversized archive. |
| `2` | Usage error. |
| `3` | I/O or environment error: bundle, key or CA file missing or unreadable, invalid key file, or a `--tsa-ca` file without a CA certificate. |

## Output

The human headline, the JSON report (`BundleVerifyReportV1`), and the Markdown report are the same as `akmon bundle verify`; see [Reading the result](./bundle-verify.md#reading-the-result). `akmon_version` in the JSON is the `agef-verify` version.

Errors use the shared error object:

```json
{
  "tool": "agef-verify",
  "akmon_version": "3.1.2",
  "passed": false,
  "error": "<message>",
  "category": "io_error"
}
```

Match on `category` and the exit code. The text in `error` can change between releases.

## See also

- [Hand evidence to an auditor](../guides/hand-to-auditor.md)
- [Verify on an air-gapped machine](../use-cases/air-gapped-audit.md)
- [akmon bundle prove-openssl](./bundle-prove-openssl.md)
