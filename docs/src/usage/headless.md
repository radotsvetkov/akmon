# Headless mode

Documented for Akmon `3.1.3`.

Headless mode is for CI and scripted runs.

## Basic run

A read-only task needs no policy:

```bash
akmon \
  --model claude-haiku-4-5-20251001 \
  --yes \
  --max-budget-usd 2.00 \
  --output json \
  --task "review src/auth and list missing input checks"
```

Default artifacts:

- journal session: the source of the signed record; seal it with `akmon seal <session-id>`
- audit (legacy): `.akmon/audit/<session-id>.jsonl`
- evidence summary (legacy): `.akmon/evidence/<session-id>.json`

## Answering a prompt in text mode

On a terminal, Akmon prints the request, then a preview whose rows start with `|`, then the request again. It asks once the keyboard has been quiet for half a second. What you typed before that is discarded.

`y` allows once and `Y` allows the same request for the session. Anything else denies.

## Nobody is there to approve

`--yes` approves reads only. Writes and shell commands need an approval or a policy rule.

With `--output json`, or when standard input is not a terminal, Akmon never asks. It denies the request and carries on. An approval piped in with `echo y |` is not read.

To let a run write files or run commands, give it a policy:

```bash
akmon --policy-profile dev --shell-allow "cargo *" \
  --yes --max-budget-usd 2.00 --output json \
  --task "run cargo clippy and fix warnings"
```

- `--policy-profile dev` allows writes to `src/`, `tests/`, `docs/` and a few project files, and shell commands such as `cargo`. See [Policy profiles](../features/policy-profiles.md).
- `--shell-allow <PATTERN>` switches the `shell` tool on. Without it the model has no shell, whatever the policy says.
- **Name the policy files of your project** with `--policy-pack` or `--policy-override`. Files in `.akmon` that you do not name can only take permissions away. See [Where policies apply](../features/policy-profiles.md#where-policies-apply).

**A refused request does not fail the run.** The model is told about it and may finish without doing the work. The exit code is then `0` and `status` is `success`. Check the report:

```bash
jq -e '.status == "success"
  and .reliability_metrics.policy_denials_total == 0
  and .reliability_metrics.tool_calls_failure == 0' run.json
```

| What happened | `unattended_denials` | `policy_denials_total` | `tool_calls_failure` |
| --- | --- | --- | --- |
| Needed an approval, and nobody could be asked | listed, with the reason | counted | counted |
| Denied by a policy rule | no | counted | counted |
| Command matches no `--shell-allow` pattern, or `--shell-allow` is missing | no | **no** | counted |
| Command ran and exited with an error | no | no | **no** |

`tool_calls_failure` also counts harmless failures, such as reading a file that does not exist, so this gate is strict. For a command that ran, the exit code is inside `message` of its `tool_calls` entry. To be sure that tests pass, run them in a CI step of their own.

## CI governance flow

```bash
# run
akmon --policy-profile dev --shell-allow "cargo *" --yes --output json \
  --task "run cargo test and summarize failures" | tee run.json
# put the jq check from above here
SESSION_ID="$(jq -r '.session_id' run.json)"

# seal the session into a signed bundle and self-verify it
akmon seal "${SESSION_ID}" --key signer.pk8 --output "${SESSION_ID}.akmon"

# gate: the bundle must verify against the trusted key, at full capture
agef-verify "${SESSION_ID}.akmon" --verify-key signer.pub --require-signature --require-capture full
```

Archive the bundle and its `.pub` file as a build artifact. See [CI headless governance flow](../tutorials/ci-headless-governance.md).

## JSON report fields

Headless JSON includes:

- lifecycle fields (`status`, `exit_reason`, `result`),
- `unattended_denials`, present when a request was denied because nobody could approve it,
- `resumed_session_id` after `--continue` or `--session`, and `planner_session_id` with `--architect`,
- usage/cost fields,
- additive `replay_metadata`,
- additive `reliability_metrics`.

Gate CI on the exit code, `status`, `policy_denials_total` and `tool_calls_failure` together.

## Continuing a conversation

`--continue` picks up the most recent conversation in this project, including one from the terminal UI. `--session <id>` names one. Both record a **new** session with a new id. The earlier session stays closed and can still be verified. Seal each session you want to keep.

If the conversation cannot be loaded, or belongs to another project, Akmon stops before it calls the model.

The new session records which one it continues, so the link is inside the sealed bundle and covered by the signature. It is the field `akmon_continues_session` in the session's config object. Verification reports do not print it. `run.json` has the same id as `resumed_session_id`. To read it from a bundle:

```bash
mkdir -p unpacked
zstd -dc session.akmon | tar -xf - -C unpacked
grep -rahoE 'akmon_continues_session.{2}[0-9a-f-]{36}' unpacked/objects
```

## Exit code guidance

- `akmon` run: process exits non-zero on runtime/config failures.
- `akmon seal`: `0` sealed, `1` verification failure, `2` bad input, `3` I/O error, `4` signed but without a usable timestamp (`--tsa-url`).
- `agef-verify` / `akmon bundle verify`: `0` passed, `1` failed, `2` usage, `3` I/O.
- `akmon audit verify` and `akmon evidence verify` still work but are deprecated and hidden.

## Common mistakes

- Running unattended jobs without `--max-budget-usd`.
- Expecting `--yes` to allow writes or shell commands.
- Reading exit code `0` as proof that the task was done.
- Parsing only old JSON fields and ignoring additive metrics/replay blocks.
- Using broad tasks instead of scoped, verifiable tasks.
