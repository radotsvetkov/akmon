# Tutorial: CI headless governance flow

Documented for Akmon `3.1.0`.

Time estimate: 20-30 minutes  
Complexity: Intermediate

## Who this is for

Platform and release teams running the bundled agent non-interactively in CI who want the pipeline to fail unless the run produced a signed bundle that verifies against the team's published key.

## What you will have at the end

- A headless run with a budget cap and an explicit policy.
- A sealed `.akmon` bundle per run, self-verified by `akmon seal` and gated by `agef-verify --require-signature`.
- The bundle and public key uploaded as build artifacts a reviewer can verify offline.

## Prerequisites

1. The CI runner has `akmon` and `agef-verify` installed.
2. Provider credentials (for example `ANTHROPIC_API_KEY`) or a local model.
3. A signing key stored as a CI secret. Generate it once with `akmon bundle keygen --out signer.pk8 --public-out signer.pub`, store `signer.pk8` in your secret store, and commit or publish `signer.pub`.

## Steps

1. Run the agent headless with JSON output and a budget cap.

```bash
akmon --policy-profile dev --shell-allow "cargo *" \
  --yes --output json \
  --max-budget-usd 2.00 \
  --task "run cargo test and summarize failures" \
  | tee run.json
SESSION_ID="$(jq -r '.session_id' run.json)"
```

Nobody can approve anything in CI, so Akmon denies whatever the policy does not allow. `--policy-profile dev` allows `cargo` commands, and `--shell-allow` switches the shell tool on.

A refused request does not fail the run: the exit code is still `0`. Fail the job yourself:

```bash
jq -e '.status == "success"
  and .reliability_metrics.policy_denials_total == 0
  and .reliability_metrics.tool_calls_failure == 0' run.json
```

You need both counts. A command that no `--shell-allow` pattern matches, or any command when `--shell-allow` is missing, is **not** a policy denial. It only counts as a failed tool call. The gate is strict: one failed tool call of any kind, such as reading a file that does not exist, fails the job. `.tool_calls[]` in the report says what failed.

The gate does not show that a command succeeded. A command that ran and exited with an error still has `"success": true`; its exit code is inside `message`. If the job depends on the tests passing, run them in a CI step of their own.

2. Check the session in the local journal.

```bash
akmon verify "${SESSION_ID}"
```

3. Seal the session. `akmon seal` exports, verifies, signs, and verifies again with the derived public key; it exits non-zero if any step fails.

```bash
akmon seal "${SESSION_ID}" --key signer.pk8 --output session.akmon --format json
```

4. The governance gate: verify against the **published** key, not the one `seal` just wrote, so a wrong or swapped CI key fails the build.

```bash
agef-verify session.akmon --verify-key signer.pub --require-signature --require-capture full
```

Exit `0` means the bundle is intact, signed by the trusted key, and holds the content of every recorded call. It does not prove that everything was recorded. A missing or stripped signature is a hard failure (exit `1`). Exit `3` is an I/O or environment error.

5. Wire it into CI.

```yaml
- name: Run Akmon headless
  run: |
    akmon --policy-profile dev --shell-allow "cargo *" --yes --output json \
      --max-budget-usd 2.00 --task "run cargo test and summarize failures" | tee run.json
    jq -e '.status == "success"
      and .reliability_metrics.policy_denials_total == 0
      and .reliability_metrics.tool_calls_failure == 0' run.json

- name: Extract session ID
  run: echo "SESSION_ID=$(jq -r '.session_id' run.json)" >> $GITHUB_ENV

- name: Seal the session
  run: |
    printf '%s' "${AKMON_SIGNING_KEY_B64}" | base64 -d > signer.pk8
    akmon seal "${SESSION_ID}" --key signer.pk8 --output session.akmon
    rm -f signer.pk8

- name: Gate on a signed, verified bundle
  run: agef-verify session.akmon --verify-key signer.pub --require-signature --require-capture full

- name: Upload the evidence
  uses: actions/upload-artifact@v4
  with:
    name: akmon-evidence
    path: |
      session.akmon
      session.akmon.pub
      run.json
```

`AKMON_SIGNING_KEY_B64` is the base64 of `signer.pk8`, stored as a CI secret. The private key exists on disk only for the sealing step.

To record when the bundle was sealed, add `--tsa-url <URL> --tsa-ca <FILE>` to `akmon seal`. Exit code `4` then means the bundle is signed but has no usable timestamp. See [Trusted timestamps](../guides/trusted-timestamps.md).

CI artifact storage usually expires after a few weeks or months. If the bundles are evidence you must retain, copy them to immutable storage ([Retention and archiving](../guides/retention.md)).

## How a reviewer validates this

1. Download `session.akmon` and obtain `signer.pub` from your published location, not from the artifact.
2. Run `agef-verify session.akmon --verify-key signer.pub --require-signature --format markdown > report.md`.
3. Confirm the verdict is PASSED and the capture level is `FULL`.

See [Verify evidence on an air-gapped machine](../use-cases/air-gapped-audit.md).

## Troubleshooting

- If CI fails before Akmon starts, check provider credentials in the runner environment.
- If `akmon seal` rejects the key, regenerate it with `akmon bundle keygen`; `openssl genpkey` emits PKCS#8 v1, which Akmon rejects.
- If `agef-verify --require-signature` fails but `seal` succeeded, the CI secret does not match the published `signer.pub`.
- If the gate in step 1 fails, look for the cause in `run.json`:
  - `unattended_denials` lists requests that needed an approval. Allow them in the profile or a pack.
  - Denials by a policy rule count in `policy_denials_total`. The message in `tool_calls` names the rule.
  - `command not in allowlist` or `tool not found: shell` in `tool_calls` means that `--shell-allow` is missing or too narrow. Neither appears in the two fields above.

## See also

- [akmon seal](../reference/seal.md)
- [agef-verify](../reference/agef-verify.md)
- [Assemble a signed evidence pack for a release](../use-cases/release-evidence-pack.md)
- [Regulated reviewer flow](../concepts/reviewer-flow.md)
