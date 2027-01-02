# Slash Commands

Documented for Akmon `3.1.2`.

In `akmon chat`, type `/` then command name. Use `/help` in-session as runtime source of truth.

## Session & navigation

| Command | Description |
| --- | --- |
| `/help` | Show command list |
| `/exit` (`/quit`, `/q`) | Save and exit |
| `/clear` | Clear the screen and the chat context. Never touches files on disk. |
| `/reset` | Save the current session and start a new one |
| `/sessions` | Session picker |
| `/resume <id-prefix>` | Continue an earlier conversation, by session ID prefix |

A conversation can span several sessions. `/resume`, `/model` and `/architect` continue it under a **new session ID**, and the UI shows the new one. The earlier session is closed, so it can be verified and sealed on its own. To seal a whole conversation, seal each of its sessions.

The `--hard` option of `/clear` was removed in 3.1.0. Akmon does not delete or move notes in `.akmon/specs`.

## Project memory

| Command | Description |
| --- | --- |
| `/init` | Generate or refresh `AKMON.md` |
| `/update-context` | Open `AKMON.md` in `$EDITOR` and reload |
| `/new <name>` | Scaffold a new project in current directory |

## Models

| Command | Description |
| --- | --- |
| `/model` | Show or set the model. Setting it starts a new session with the same conversation. |
| `/models` | Alias for `/model` |
| `/architect` | Next message runs a planner, then the main model. Recorded as two sessions. |

## Planning & specs

| Command | Description |
| --- | --- |
| `/plan` | Next message runs in read-only plan mode |
| `/implement` | Run the last captured plan |
| `/edit-plan` | Edit latest plan in `$EDITOR` |
| `/view-plan` | View latest plan in overlay |
| `/spec` | List the `.akmon/specs/*.md` notes that are sent with every prompt |

## Insight & diagnostics

| Command | Description |
| --- | --- |
| `/cost` | Token/cost summary |
| `/audit` | Session audit log view |
| `/context` | Context-window usage breakdown |
| `/config` | Settings UI for model estimates |
| `/doctor` | Provider key/status summary |
| `/mcp` | MCP setup hints and configured servers |
| `/copy` | Copy last assistant response |
| `/transcript` (`/export-chat`) | Export chat to `.akmon/transcript_export.md` |

## Verification

Run `akmon chat`, then `/help`, and verify command list contains the expected set for your build.
