# Interactive mode

> **About the bundled reference agent.** Akmon ships a coding agent that records sessions at `full` capture. `akmon replay` can check its sessions by playing back the recorded model and tool responses. It is a reference producer, not the product: you do not need it to seal and verify sessions from your own agent. The pages in this section cover running it (interactive, headless, plan, architect), providers, policy, MCP, and its security model. Seal any of its sessions with `akmon seal <session-id> --key signer.pk8`.

Interactive mode is the default way to work with Akmon when you want close control over prompts, permissions, and step-by-step execution.

```bash
akmon chat
```

## What the UI is showing you

The TUI is designed around operational awareness:

- conversation transcript and tool calls,
- approval prompts for side effects,
- session/provider/model identity,
- context/token/cache/cost signals.

## Typical interaction pattern

1. give focused task,
2. review tool calls and approvals,
3. inspect diffs before writes,
4. run verification commands,
5. iterate until completion.

Example starting prompt:

```text
Add input validation to user registration, update tests, and run verification commands after each file change.
```

## Status and context indicators

Key footer/top indicators usually include:

- session id,
- model/provider,
- cumulative input/output tokens,
- cache read tokens,
- cost estimate,
- context usage bar/percentage.

For long runs, monitor context percentage and compact/reset before quality drifts.

## Slash commands that matter most

- `/model` switch model mid-session,
- `/plan` create plan-only turn,
- `/context` view context budget and thresholds,
- `/cost` inspect usage/cost breakdown,
- `/copy` copy latest assistant response.

`/model`, `/resume` and `/architect` carry the conversation into a new session with a new id. The earlier session is closed and can be verified and sealed on its own. `akmon --continue` picks up the last conversation, whether it ran here or headless.

## Approval flow

When the model requests writes or command execution:

1. inspect proposed action/diff,
2. approve once or for session where appropriate,
3. deny if scope drifts.

| Key | What it does |
| --- | --- |
| `y` | allows this action once |
| `n`, Esc | denies |
| `s`, then Enter | allows the same request for the rest of the session |
| `p`, then Enter | allows all file writes for the rest of the session (file changes only) |
| `r`, then Enter | allows commands that start with the shown word for the rest of the session (shell only) |
| Enter alone | denies, unless you selected another choice |
| PgUp, PgDn, ↑, ↓ | scroll the request and its diff |

A prompt takes an approval only after half a second without typing, so that keys meant for something else do not answer it. If a key does nothing, pause briefly and press it again.

Use session-wide allowances carefully; they trade control for speed.

## Policy profiles in interactive sessions

Since 3.1.2 the terminal UI follows [policy profiles and packs](../features/policy-profiles.md). Earlier versions accepted the options and ignored them.

```bash
akmon chat --policy-profile dev
akmon chat --policy-profile staging --policy-pack .akmon/policy-packs/org.toml
```

**A policy that you choose replaces the questions.** What its rules allow runs without asking, and everything else is denied. You choose a policy with `--policy-profile`, `--policy-pack` or `--policy-override`, or in `~/.akmon/config.toml`. Leave them out if you want to approve each action yourself.

**Policy files that come with the project can only take away.** You have not chosen `.akmon/policy.toml` or the files in `.akmon/policy-packs/` unless you name them on the command line. If you chose other rules, only the deny rules of these files apply. If you chose none, what the files allow still asks you, everything else is denied, and MCP tools are denied. This protects you in a project that you cloned from someone else. To let such a file decide, name it with `--policy-pack` or `--policy-override`.

The UI says at the start which policy applies, and shows every action that a policy denied. `/reset`, `/model`, `/resume` and `/architect` keep the policy.

Look at the merged rules before you start:

```bash
akmon policy show-effective --profile staging --policy-pack .akmon/policy-packs/org.toml
```

## Common mistakes and troubleshooting

- **Mistake:** broad vague prompts ("fix everything").
  - **Fix:** split by subsystem and expected verification.
- **Mistake:** ignoring context/cost indicators in long sessions.
  - **Fix:** use `/context` and continue in focused phases.
- **Mistake:** approving shell writes blindly.
  - **Fix:** check command intent and command scope before allow.

See also [slash commands](../reference/slash-commands.md), [plan mode](./plan-mode.md), and [headless mode](./headless.md).
