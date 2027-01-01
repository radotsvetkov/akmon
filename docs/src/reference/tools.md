# Tools reference

Akmon’s agent invokes **tools** the model chooses from a fixed registry. Availability depends on **mode** (for example plan mode registers read-only tools) and **CLI flags** (`--web-fetch`, `--shell-allow`, `--mcp-server`, …).

## Categories

### Read & navigate

- **read_file**: read a file inside the sandbox.
- **list_directory**: list directory entries.
- **search**: content search. Skips `.git` and environment files (`.env`, `.env.local`, `.envrc` and similar, not `.env.example`) unless you name them or a policy decides. `files_skipped` counts files left out.

### Edit

- **write_file**: create/overwrite (with confirmation and diff preview).
- **edit** / patch-style tools: apply targeted edits (with confirmation where configured).

`patch` and `apply_patch` accept unified diffs, including plain `git diff` output. They change all files in the patch or none. They cannot create, delete or rename files, or change file modes.

#### Dry-run diff preview (`file_change_set`)

File-modifying tools support a deterministic diff payload that can be inspected before writes:

- `patch` and `apply_patch` support `dry_run: true`.
- `write_file` and `edit` also support `dry_run: true` for preview-first workflows.
- When `dry_run` is `true`, tools still run full validation and diff generation, but skip disk mutation.

`file_change_set` success payload shape:

- `type`: always `file_change_set`
- `mode`: `applied` or `dry_run`
- `changes[]`: canonical per-file diff entries (`path`, `diff`, `lines_added`, `lines_removed`, `lines_changed`)
- `summary`: aggregate line/file counts
- `risk`: heuristic risk classification (`low`, `medium`, `high`)
- `files[]`: backward-compatible alias of `changes[]`

Practical flow:

1. Run `patch` (or `apply_patch`) with `dry_run: true`.
2. Parse `summary` + `risk` and inspect each `changes[i].diff`.
3. Re-run the same call without `dry_run` to persist changes (`mode: "applied"`).

### Git

- **git**: status, diff, log, add, commit, branch, restore, stash. Accepts a fixed list of flags and withholds files that policy denies reading. See [Git integration](../features/git.md).

### Shell

- **shell**: run a command without a shell interpreter. Present only with `--shell-allow <PATTERN>` (repeatable). On top of the patterns, a command needs your approval or a policy rule.

### Notes and questions

- **todo_write**: keeps the task list in `.akmon/todos/current.json`.
- **memory_write**: saves notes under `~/.akmon/memory`. This is a file write outside the project, so it asks or needs a policy rule.
- **ask_followup**: asks you a question.

### Network

- **web_fetch**: fetches a public URL. Present only with `--web-fetch`. Refuses private and reserved addresses. Follows at most five redirects and checks each one; a redirect to another host needs its own approval unless a policy or `--yes-web` allows it. The result has `final_url` and `redirects`.

### MCP

Tools from configured MCP servers. They need policy rules ([MCP](../features/mcp.md)).

## Permissions

The [security model](../features/security.md) and policy engine decide auto-approval vs confirmation. Writes and shell commands need your approval or a policy rule. Without a terminal they are denied unless a policy allows them.

## Schema

Each tool exposes a **JSON Schema** for arguments; the model must call with valid JSON. Errors and outputs are fed back to the model and logged to the [audit log](../features/audit-log.md).
