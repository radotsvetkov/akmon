# Headless mode

Documented for Akmon `3.1.0`.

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

**A denied request does not fail the run.** The model is told about the denial and may finish without doing the work. The exit code is then `0` and `status` is `success`. Check the report:

```bash
jq -e '.status == "success" and .reliability_metrics.policy_denials_total == 0' run.json
```

`unattended_denials` lists each request that was denied because nobody could be asked, with the reason. Denials by a policy rule are counted in `policy_denials_total` but are not in that list. A command that no `--shell-allow` pattern matches shows up as a failed entry in `tool_calls`, and in neither of the two.

## CI governance flow

```bash
# run
akmon --policy-profile dev --shell-allow "cargo *" --yes --output json \
  --task "run cargo test and summarize failures" | tee run.json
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

Gate CI on the exit code, `exit_reason` and the denial counts together.

## Continuing a conversation

`--continue` picks up the most recent conversation in this project, including one from the terminal UI. `--session <id>` names one. Both record a **new** session with a new id. The earlier session stays closed and can still be verified. Seal each session you want to keep.

If the conversation cannot be loaded, or belongs to another project, Akmon stops before it calls the model.

The link between the two sessions is in the run report (`resumed_session_id`), not in the sealed bundle. Keep `run.json` if the link matters.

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
