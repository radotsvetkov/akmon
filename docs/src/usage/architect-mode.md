# Architect mode

Architect mode runs a planner phase and implementation phase in one command.

## Why use architect mode

It is useful when you want:

- cheap/fast planning model,
- stronger implementation model,
- less manual handoff between plan and execution.

## Basic command

```bash
akmon --architect \
  --policy-profile dev \
  --planner-model llama3.2 \
  --model claude-haiku-4-5-20251001 \
  --task "Refactor database layer to use connection pooling with migration-safe rollout"
```

Without a policy, writes are asked for on a terminal and denied in unattended runs. See [Headless mode](./headless.md).

## Two sessions, two bundles

The planner and the implementation are two separate journal sessions. The JSON report names both: `session_id` is the implementation, `planner_session_id` is the plan. Tokens, cost and tool counts in the report cover both.

Seal both if you need the whole record:

```bash
akmon seal "$(jq -r .planner_session_id run.json)" --key signer.pk8 --output plan.akmon
akmon seal "$(jq -r .session_id run.json)" --key signer.pk8 --output implementation.akmon
```

`--max-budget-usd` covers both phases together. If planning uses it up, the run stops with `exit_reason` `budget_limit` and nothing is implemented.

In the terminal UI, `/architect` records the same two sessions.

## How the phases differ

| Phase | Model | Tool scope | Output |
| --- | --- | --- | --- |
| Planner | `--planner-model` | read-oriented analysis | ordered plan |
| Implementer | `--model` | full policy-checked tool set | code + verification |

## Practical model strategy

- use low-cost local/cloud model for planning,
- use Haiku/Sonnet-class model for implementation complexity,
- reserve expensive models for hard reasoning bottlenecks.

## Suggested usage pattern

1. run architect command,
2. inspect generated plan artifacts,
3. review first implementation diff before broad approvals,
4. continue in focused increments.

## Common mistakes and troubleshooting

- **Mistake:** planner model too weak to map architecture.
  - **Fix:** upgrade planner model for complex repos.
- **Mistake:** no budget cap in long implement phases.
  - **Fix:** combine with `--max-budget-usd`.
- **Mistake:** skipping post-plan review.
  - **Fix:** verify plan assumptions before writes.

Related: [plan mode](./plan-mode.md), [headless mode](./headless.md), [configuration](../getting-started/configuration.md).
