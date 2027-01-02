# Policy profiles and packs

Documented for Akmon `3.1.2`.

Policy profiles and packs govern Akmon's own reference agent. They decide what side effects the bundled agent may take and how strictly each environment is locked down. This is a producer-side control. Each decision is recorded in the session. It does not apply to imported third-party OpenTelemetry traces, which carry only what the producing agent emitted.

Akmon supports enterprise policy rollout with reusable profiles and composable packs, so the same governance inputs can move from a developer laptop to a hardened CI runner without rewriting rules.

## Built-in profiles

- `dev`: read-friendly, controlled writes, restricted shell and network.
- `staging`: stricter write, shell, and network posture than `dev`.
- `prod`: highly restrictive, explicit-deny posture for side effects.

Profiles map to the existing `PolicyConfig` schema (filesystem, shell, network, tools).

## Policy packs

Policy packs are local TOML or JSON policy files layered on top of a selected profile.

Default discovery path:

```text
.akmon/policy-packs/*.toml
.akmon/policy-packs/*.json
```

Additional packs can be added with repeatable CLI flags:

```bash
akmon --policy-pack .akmon/policy-packs/org.toml --policy-pack .akmon/policy-packs/team.toml --task "..."
```

Malformed selected packs fail closed with an explicit error.

## Deterministic precedence

Effective policy merge order:

1. built-in profile,
2. packs,
3. project-local policy (`.akmon/policy.toml` or `.akmon/policy.json`),
4. CLI override (`--policy-override`).

Within each layer, list fields append and deduplicate while keeping the last occurrence, so higher-precedence layers keep later rule order. Evaluation within a rule list is deterministic: explicit deny wins, and the most specific matching rule is selected.

## Where policies apply

**Rules that you choose decide alone. Rules that only the project brings can only take away.** This holds for `akmon --task` and for the terminal UI (`akmon`, `akmon chat`). So a project that you cloned cannot approve actions for itself.

You choose rules with the command-line options, or in `~/.akmon/config.toml` with a profile or an absolute pack path. A relative pack path in the config names a different file in each project, so it does not count as your choice. The project brings `.akmon/policy.toml`, `.akmon/policy.json` and the files in `.akmon/policy-packs/`. If you name one of these files with `--policy-pack` or `--policy-override`, you have chosen it.

"Decide alone" means that nothing is asked: what the rules allow runs, and everything else is denied. "Only take away" means that the deny rules of the project's files are added to yours. If you chose no rules, an action that the files allow still asks you, apart from reads and web fetches that `--yes` and `--yes-web` cover. Everything else is denied, and so are MCP tools.

**In CI, name the policy files of your own project.** An unattended run cannot ask, so an action that only an unnamed project file allows is denied. The run says on stderr that it found such files. It can still exit `0`, so use the [check in Headless mode](../usage/headless.md#nobody-is-there-to-approve), which looks at `policy_denials_total` and `tool_calls_failure`. To name a pack:

```bash
akmon --policy-profile staging --policy-pack .akmon/policy-packs/org.toml --yes --output json --task "..."
```

**Version 3.1.2 and earlier:** in `akmon --task`, the project's files decide like rules you chose. They can allow more than your profile does, except for what your profile denies. With these versions, read the `.akmon` folder before you run a task in a project that you did not write. Before 3.1.2, the terminal UI ignored all rules.

## How rules match

- **Shell.** An allow prefix matches whole words: `git log` allows `git log -p`, not `git logs`. A deny prefix matches as text, after runs of spaces are collapsed, and a space at its end does not narrow it: `rm ` also denies `rmdir`. Deny prefixes are not a boundary. Another spelling of the same command can pass, so rely on narrow allow prefixes.
- **The shell tool must also be switched on** with `--shell-allow <PATTERN>`. Its patterns apply on top of the policy.
- **Network.** Rules match the real host of the URL. A URL with a username or password, or without a scheme, is denied.
- **Tools.** `[tools]` decides by tool name before any other check. The decision is recorded under the policy id `tool:name`. A tool that declares no permissions is denied under a configured policy, except `ask_followup`.
- **`memory_write`** needs the tool name in `tools.allow` and a write rule for `~/.akmon/memory`. No built-in profile allows it.
- **`todo_write`** writes `.akmon/todos/current.json`. Allow that path or `.akmon/todos/**`.
- **MCP** needs its own rules. See [MCP](./mcp.md).
- **Nobody to ask.** A request denied because no person could approve it is recorded under the policy id `unattended`.

Git commands run through `shell` have extra limits. See [Git integration](./git.md).

## Inspect effective policy

Use:

```bash
akmon policy show-effective --profile staging --policy-pack .akmon/policy-packs/org.toml
akmon --output json policy show-effective --profile prod
```

This prints the rules in force and the exact source order used. If the project has policy files that you did not choose, it says what they do. In JSON, `project_files_not_chosen` lists these files, and `allowed_actions_need_approval` is `true` if you chose no rules. What `--yes` and `--yes-web` cover runs without approval even then.

## Policy hash

The effective policy after the merge is hashed into the run report and the legacy evidence file as `replay_metadata.policy_hash`. The hash is not in the signed bundle. Any change to the selected profile or to pack contents changes the hash. A CI or PR system can therefore detect a policy-governance change between runs even when the behavioral effect is subtle. See [Evidence artifact](./evidence.md).

**If you pin `policy_hash` in CI, the value for `staging` and `prod` changes once when you upgrade from 3.0.0 to 3.1.0.** The built-in deny lists no longer name `spawn_subagent`, a tool that 3.0.0 had already removed. What the profiles allow is not changed by this. Record the new value.

**The hash also changes after 3.1.2 if the project has policy files that you do not name,** because their allow rules no longer count. Runs without such files keep their hash.

## Rollout guidance

Typical enterprise rollout:

1. Start with `dev` plus narrow team packs.
2. Tighten shell, network, and tool scope in `staging`.
3. Lock production automation to `prod` plus an audited, minimal override pack.
4. Seal sessions and verify them in CI after policy changes, and gate on `policy_hash` to catch unreviewed governance drift.

For a step-by-step rollout, see the [Enterprise policy rollout tutorial](../tutorials/enterprise-policy-rollout.md).

## See also

- [Security model](./security.md)
- [Evidence artifact](./evidence.md)
