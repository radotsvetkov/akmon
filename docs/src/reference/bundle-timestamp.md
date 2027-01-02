# akmon bundle timestamp

Documented for Akmon `3.1.3`.

Adds an RFC 3161 trusted timestamp to a bundle. A time-stamping authority (TSA) signs a hash together with its own clock reading, so a verifier who trusts that TSA can check that the signature, or the session head, existed no later than that time.

For when and why to use it, see [Trusted timestamps](../guides/trusted-timestamps.md).

## Synopsis

```bash
akmon bundle timestamp <BUNDLE> --tsa-url <URL>            [--tsa-ca <CA.pem>]...
akmon bundle timestamp <BUNDLE> --token <RESPONSE_OR_DER>  [--tsa-ca <CA.pem>]...
akmon bundle timestamp <BUNDLE> --query-out <REQUEST.tsq>
```

Give exactly one of `--tsa-url`, `--token` and `--query-out`.

## Options

| Option | Meaning |
| --- | --- |
| `--tsa-url <URL>` | Ask this TSA for a token and store it. Uses the network. There is no default TSA. |
| `--token <FILE>` | Store a token you already have: a TSA response (`.tsr`) or a bare DER token. Offline. |
| `--query-out <FILE>` | Write a timestamp request to send from another machine, and change nothing in the bundle. Offline. Refuses to overwrite a file. |
| `--tsa-ca <PEM>` | Check the token against this CA certificate before storing it. Repeatable. Get it from the TSA. |
| `--target signature\|head-statement` | What to stamp. Default `signature`. |
| `--key-id <HEX>` | Which signature to stamp. Needed when the bundle has signatures by several keys. |
| `--output <PATH>` | Write the result here. By default the bundle is replaced in place. |
| `--format human\|json` | Output format. Default `human`. |

Without `--tsa-ca` the token is stored after structural checks, but nothing is said about its time. The verifier decides with their own `--tsa-ca`.

## What is sent, and what is stored

The TSA receives a SHA-256 hash, a random nonce and a request to include its certificate. It does not receive the bundle, the session id or any content.

What is hashed depends on `--target`:

- **`signature`** (default). A short text that names the AGEF version, hash algorithm, session id, head, key_id and the signature itself. It starts with the line `AGEF-TIMESTAMP-v1`. This dates the signature, and through it the head. The timestamp counts at verification if the signature it covers verifies with `--verify-key`.
- **`head-statement`**. The same `AGEF-SIG-v1` statement that signatures cover. This dates the head, and also works on an unsigned bundle.

The token goes into `manifest.timestamps[]`. Events, objects, the head and existing signatures do not change. You can add several timestamps, for example from two TSAs, and co-sign the bundle later; earlier timestamps stay valid. Limits: 16 timestamps per bundle and 64 KiB per token.

The bundle still declares AGEF v0.1.3. Verifiers recognize a timestamp by the field, not by the version number.

## Example

```bash
# Online
akmon bundle timestamp audit.akmon --tsa-url "$TSA_URL" --tsa-ca tsa-ca.pem

# Offline: carry the request out and the response back
akmon bundle timestamp audit.akmon --query-out audit.tsq
curl -sS -H 'Content-Type: application/timestamp-query' \
  --data-binary @audit.tsq -o audit.tsr "$TSA_URL"
akmon bundle timestamp audit.akmon --token audit.tsr --tsa-ca tsa-ca.pem
```

To seal and timestamp in one step, use [`akmon seal --tsa-url`](./seal.md).

## JSON output

```json
{
  "tool": "akmon",
  "akmon_version": "3.1.3",
  "bundle_path": "/work/audit.akmon",
  "session_id": "c94d9d46-7553-48f8-a524-5b1d883a21e5",
  "target": "signature",
  "key_id": "fed8a5be26f8fa2ab6fc379bb51de09d0eb394f3cdef0235b291c7b2b9e3b665",
  "gen_time": "2027-01-01T15:08:43Z",
  "tsa_verified": true,
  "signature_checked": false,
  "revocation": "not_checked",
  "timestamp_count": 1
}
```

- `tsa_verified` is `true` when the token was verified against a CA you gave with `--tsa-ca`.
- `signature_checked` is `false` for the target `signature`: this command does not check the signature itself. Run `agef-verify` with `--verify-key` for that.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The timestamp was stored, or the request was written. |
| `1` | Refused. The bundle does not verify, or the token does not fit it or does not verify under `--tsa-ca`. |
| `2` | Usage error. For example an unsigned bundle with the default target, several signing keys without `--key-id`, or an existing `--query-out` file. |
| `3` | I/O error, or a CA file that cannot be read or holds no CA certificate. |
| `4` | The TSA could not be reached or gave no usable token. |

On any failure the bundle is left unchanged.

## Limits

- Revocation of the TSA certificate is not checked.
- The CA must have been valid at the time in the token.
- Some valid tokens use features this build cannot check, for example an ECDSA P-384 key with SHA-512. Akmon reports them as `unsupported`. With `--tsa-ca` such a token is refused; without it, the token is stored and can be checked with OpenSSL. See [Tokens Akmon cannot check](../guides/trusted-timestamps.md#tokens-akmon-cannot-check).
- Akmon makes no statement about whether a timestamp is qualified under eIDAS.

## See also

- [Trusted timestamps](../guides/trusted-timestamps.md)
- [agef-verify](./agef-verify.md)
- [akmon bundle prove-openssl](./bundle-prove-openssl.md)
