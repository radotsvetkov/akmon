# Changelog

All notable changes to Akmon are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.1.3] - 2027-01-02

Fixes security problems of the bundled agent in projects that come from someone else. We found them in our own review. The verifier and the bundle format do not change. We reproduced the problems on 3.1.2. The same code is in 2.0.0, 2.2.1 and 3.0.0, so assume that every earlier version is affected.

### Security

- **Policy files in a project could approve actions in `akmon --task`.** A project that you cloned could bring `.akmon/policy.toml` or a pack in `.akmon/policy-packs/` and allow writes, shell commands, web access or MCP tools without a question. Shell, web access and MCP servers still had to be switched on by you. It could also allow more than the profile you chose, except for what the profile denies. Such files can now only take permissions away, as in the terminal UI since 3.1.2. This affects every version up to 3.1.2.

- **A project could make Akmon overwrite a file outside it.** Akmon followed a symbolic link at `.akmon/HANDOFF.md`, which the terminal UI writes after the second message without a question, whatever your policy says. A cloned project could point it at a file such as `~/.bashrc`, and text from the model replaced the content. `/init`, the transcript export and the `.akmon` folder itself had the same problem.
- **A project could send files outside it to the model provider.** `AKMON.md`, the specs and the handoff note in `.akmon`, and files that `akmon init` reads were read through symbolic links. A cloned project could point them at a file such as `~/.aws/credentials`. The content also went into the journal.
- **`git status` could run a program that the project names** in its own git configuration, although Akmon treats it as a read that `--yes` approves. This needs a project that arrives as an archive or a copied folder, because `git clone` does not copy that configuration. Calls of the `git` tool that only read no longer run such programs. See [Git integration](docs/src/features/git.md#programs-in-the-git-configuration).
- A cloned project could make Akmon hang at the start, with a link to a terminal at a name such as `package.json`.
- Error messages about broken policy files no longer quote a line of the file, and names in them cannot start a new line.

### Changed

- **If your own project relies on a policy file in `.akmon`, name it** with `--policy-pack` or `--policy-override`, for example in CI. Otherwise an unattended run denies what only that file allows. It can still exit `0`, so check `policy_denials_total` and `tool_calls_failure` in the run report. The run also says on stderr that it found such files.
- `akmon policy show-effective` shows the rules in force under this rule, and says what unnamed project files do. Its JSON has two new fields, `project_files_not_chosen` and `allowed_actions_need_approval`.
- `policy_hash` changes for runs in a project that has unnamed policy files.
- **Links in a project have limits now.** `AKMON.md` and similar files may link only to an instruction file inside the project, and `.akmon` only to a folder inside it. Otherwise `akmon --task` stops with exit code `2` before it calls the model. See [Files and git](docs/src/features/security.md#files-and-git).
- `/init` and `akmon init` replace a linked `AKMON.md` with a file. They used to overwrite the file behind the link. Rewriting `AKMON.md` now needs write permission for the project folder.
- The `git` tool adds `notes` to a result when it skipped content filters, submodules or missing objects. It needs Git 2.26 or later.
- `AKMON.md` and similar files larger than 4 MiB are not loaded.

## [3.1.2] - 2027-01-02

Fixes three security problems that were still open in 3.1.1. We found them in our own review. The bundle format does not change.

### Security

- **The terminal UI ignored every policy option.** `akmon` and `akmon chat` accepted `--policy-profile`, `--policy-pack` and `--policy-override`, and the policy in the config, and applied none of them. There was no message, and the handbook recommended these commands. Only the approval prompts protected you, and `--yes` approved reads that the policy denied. This affects every version up to 3.1.1. `akmon --task` always applied policies. The terminal UI now applies them too, shows at the start which rules are in force, shows `POLICY` in the header, and shows each action that a policy denied. MCP rules now match the configured server name there.
- **Saved conversations were readable by other local users** who can enter your home directory. `~/.akmon` and its `sessions` folder are now `0700` and the files `0600`. The next conversation you save closes existing ones too. This affects every version up to 3.1.1.
- **A small hostile bundle could still use several gigabytes of memory.** 3.1.0 reduced this but did not remove it. In 3.1.1, a bundle of 224 KB used about 4 GB, and the most we measured was 4.5 GB. `akmon inspect --resolve` on an imported bundle of 11 KB used more than 10 GB. The worst case we can build now uses about 1.5 GB at the default limit, and a lower `--max-decoded-bytes` reduces it in proportion. A crafted bundle under 100 KB could also keep the verifier busy for minutes. The slowest case we still know of takes about 46 seconds.

### Changed

- **In the terminal UI, a policy that you choose replaces the questions.** What it allows runs without asking, and everything else is denied. If you have a policy in `~/.akmon/config.toml`, the terminal UI follows it from now on.
- Policy files that only the project brings can take permissions away in the terminal UI, but cannot grant any. See [Where policies apply](docs/src/features/policy-profiles.md#where-policies-apply). `akmon --task` still follows them as before.
- The terminal UI does not start when a policy file is missing or broken. `akmon --task` already refused.
- A manifest with more than 50,000 JSON values is refused. A normal one has a few dozen.
- `akmon redact` refuses a `--reason` longer than 16 KiB. Redactions made earlier with a reason of about 64 KiB or more are now reported as malformed. This is a warning; such bundles still verify.
- `akmon inspect` says when an object is a malformed redaction record. It showed it as binary data.

### Fixed

- A full disk no longer destroys a saved conversation. The earlier version stays.
- Long notices in the terminal UI are wrapped. They were cut off at the edge.
- With providers that repeat tool call ids, a denied call no longer marks an earlier, successful one as failed.
- Error messages about policy files show control characters instead of sending them to the terminal.

### Corrections to earlier notes

- The hidden shell command and the `git` bug in 3.1.0 were marked "critical". By CVSS they are High, 7.5 and 8.6. The hidden command needed `--shell-allow`.
- We said that 2.x should be assumed to be affected. We have since read the source code of 2.0.0 to 2.2.1: most of the bugs fixed in 3.1.0 and 3.1.1 are in all of them. The bugs about signer names, operator names and the capture level need 2.2.0 or later.
- We said that we reproduced most of the 3.1.0 bugs on 3.0.0. For the prompt bugs we used a build made shortly before 3.1.0 and compared the code.
- 3.1.0 tightens an existing journal the next time Akmon writes to it, not when it only reads. A directory given with `--journal` keeps its mode.
- `memory_write` had no approval prompt before 3.1.0. It ran without asking.
- Two of the prompt bugs fixed in 3.1.1 were new in 3.1.0: the cut-off "commands starting with" choice, and replacing a memory.

## [3.1.1] - 2027-01-01

Fixes the approval prompts of the bundled agent. Sealing, verifying and the bundle format do not change.

### Security

- **Keys typed before a prompt appeared could answer it.** In the terminal UI, a letter of a word could approve an action or allow all file writes for the session. A prompt now takes an approval only after half a second on screen without typing. Keys that waited while a frame was drawn, pasted text, and a key still held down from the last prompt do not count. In text mode, early input is discarded, and the question comes once the keyboard rests.
- **A long preview could hide the real request in text mode** and end with a fake one. Every preview row now starts with a marker, and the request is printed again after the preview.
- **Ctrl and Alt combinations counted as answers.** They no longer do.
- **Previews kept some invisible characters.** They are now shown as `\u{..}` and counted, and so are unusual spaces. Single joiners in emoji and single wide or no-break spaces next to text stay as they are.
- **Replacing content could look like creating it.** The prompt now says when a write replaces a file that is not UTF-8 text or cannot be read, or an existing memory.
- **The "commands starting with" choice could be cut off** in a narrow window. It now wraps.

### Changed

- In the terminal UI, Deny is preselected, so Enter alone denies. `s`, `p` and `r` select a choice for the session, and Enter confirms it. `y` still allows once.
- Without a terminal, a denied request is logged once. Preview lines start with `|`.
- `rustix` is now a direct dependency of `akmon` on Unix, updated to 1.1.7 for RUSTSEC-2026-0486. It was already in the lockfile.

## [3.1.0] - 2027-01-01

**This is a security release. Upgrade from 3.0.0, and ask anyone who verifies your bundles to upgrade `agef-verify` too.** It also adds RFC 3161 trusted timestamps, and fixes losses when importing traces. Existing bundles still verify: we checked bundles written by 2.0.0 and 3.0.0.

### Security

We found these problems in our own review. Most of them are in 2.x too. Some statements below were corrected in [3.1.2](#312---2027-01-02).

**Verifier and bundles** (`agef-verify`, `akmon bundle`, `akmon redact`)

- **A report could name the wrong signer.** The `key_id` in a bundle is a label that no signature covers, and 3.0.0 printed it as the verified signer. Someone who edits the file could make a real signature appear under another name or key id. With several trusted operator keys, a relabelled attestation could also satisfy `--require-operator-key` for a person who never signed. The signature check itself was not broken. Now reports show, and requirements compare, only the key that verified. The label appears separately as `claimed_key_id`.
- **Redacted bundles could be shown as full capture.** Reports did not mention redaction, and `--require-capture full` accepted bundles with content removed. Redacting the session's config object could even make a metadata-only import look like a full native recording. Now every report lists redacted objects and says so in the headline, `--require-capture full` rejects redacted content and unknown capture, and `akmon redact` refuses to remove the config object. The capture level still describes the original recording, so a redacted copy can still say `FULL`. Read the redaction line too, `redacted_objects` in JSON, or use `--require-capture full`.
- **Unsigned text could forge a "key verified" line.** Anyone who can edit a bundle can add an operator statement with a crafted name. In text and Markdown reports, that name could look like a second operator whose key had been verified. JSON and exit codes were correct. Text from a bundle is now quoted, escaped and shortened in one way in every format, and the result comes before the claim. Manifest fields that the verifier does not know now give a warning.
- **An archive could carry hidden data and still pass.** Strict mode ignored data after the end of the archive and in archive metadata, and accepted some malformed object names. The signed contents were not changed, but the file could hold something the report did not mention. Strict mode now refuses all of this.
- **A small hostile bundle could use gigabytes of memory.** Event count, manifest size and the number of reported violations are now limited. This reduced the problem; 3.1.2 fixes the rest.
- **A failed write could be reported as success.** With a full disk, `akmon bundle sign` could replace a bundle with an empty file and exit `0`. Commands that write bundles now check the final write, and `sign` and `attest` re-verify the new file before they replace the old one.

**Bundled agent.** These matter if you ran the agent on untrusted input, or relied on its policy rules.

- **The `git` tool could write outside the sandbox.** Some read-only git commands accept an output option, and policy treated them as reads. A misled model could write files anywhere the user can, without being asked. The tool now accepts a fixed list of options per command. The `shell` tool refuses a list of known git options that write files, start programs or read outside the workspace. That list is not complete protection: a rule that allows all of `git` still lets git run programs, for example through `-c`, aliases, hooks or `rebase --exec`. Allow narrow prefixes, or use the `git` tool.
- **`search` returned text from files that read rules deny,** such as `.env`. That text went to the model provider and into the journal. Each file is now checked. `.git` is never searched unless you name it. If you have no policy rules, environment files are skipped too. The `git` tool also withholds denied files.
- **`web_fetch` could reach internal addresses** through redirects and alternative spellings of an address. Every redirect and every resolved address is now checked.
- **Network rules could be bypassed** with a URL that places an allowed host name in front of the real one. Rules now match the host that is contacted.
- **Shell rules could be bypassed with extra spaces,** and an allow rule for `git` also matched longer command names. Allow rules now match whole words, and deny rules ignore extra spaces.
- **`memory_write` skipped policy,** including profiles that deny it. It is now checked as a file write.
- **`todo_write` could follow a symlink out of the sandbox.** It no longer does.
- **MCP server URLs, including any key in them, could be written to the journal** and sent to the model provider when a request failed. They are now redacted, also in `akmon config` output.
- **The terminal UI asked for approval of a shell command without showing it.** It now shows the whole command and its working directory, which you can scroll with PgUp and PgDn, and offers the "commands starting with" choice only when it can name the first word. When the window is too small to show a request, you can only deny it.
- **Approval prompts for `git` did not say what would happen.** They now show the full git command. The new prompt for `memory_write` shows the text to be stored. "Allow all file writes" no longer covers git, and "remember for session" covers only the same git command.
- **Model text could disguise itself on the terminal.** A command, path or answer with escape sequences could erase part of an approval prompt, and bidirectional characters could reorder it. Such characters, and invisible ones in commands, paths and URLs, are now shown as `\x1b` or `\u{202e}`, in text mode and in the terminal UI, and the prompt warns about them. The record keeps the original text. The `shell` tool refuses arguments with control characters.
- **An API key that a provider repeated in an error message reached the journal,** and bundles made from it. Configured credentials, including a user name and password in a base URL, and bearer and basic authentication values are now removed from the errors of every provider.
- **The journal was readable by other local users** under common default permissions. The directory is now `0700` and the database `0600`. An existing default journal is tightened the next time Akmon writes to it. On a shared computer, run `chmod 700` on the journal directory now.

**Dependencies.** `serde_json` is now 1.0.158 and `url` 2.5.9. This covers RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659 and RUSTSEC-2026-0592. We did not find a way to reach these through 3.0.0: the `serde_json` feature behind the first two was not enabled there. The unmaintained `chrono` crate (RUSTSEC-2026-0543) is replaced by `time`. Dates in files written by 3.0.0 are still read, and audit logs from 3.0.0 still verify.

**What to do after upgrading**

1. Verify again any bundle you accepted because of a signer name, `--require-operator-key` or `--require-capture full`.
2. If the agent worked in a project with secrets that you had protected by read rules, treat those secrets as exposed and replace them. Do the same for keys in MCP server URLs.
3. If a run failed with a provider error, check the journal and any bundle you shared for your API key, and replace the key if it is there.
4. If the agent handled untrusted input, or you approved shell commands in the terminal UI, check for files you did not expect outside the project.

### Added

- **Trusted timestamps (RFC 3161).** `akmon bundle timestamp` stores a token from a TSA you choose, with `--tsa-url`, or with `--query-out` and `--token` on offline machines. `akmon seal` takes `--tsa-url` and `--tsa-ca`. By default the timestamp covers a signature. `--target head-statement` covers the session head instead.
- `akmon bundle verify` and `agef-verify` check timestamps with `--tsa-ca`, `--tsa-cert` and `--require-timestamp`. There are no built-in roots. Each timestamp is reported as `verified`, `invalid`, `untrusted_no_anchor`, `unsupported` or `malformed`.
- `akmon bundle prove-openssl` also exports each token and the exact bytes it covers, and prints the matching `openssl ts -verify` command.
- **Reports say what is missing.** `akmon seal` and every report list known omissions: spans whose parent is not in the file, skipped operations, and data dropped by the source. Reports show when the agent ran, as the source claims, apart from when the trace was imported.
- **OpenTelemetry GenAI v0.1.0.** The importer now reads JSON Lines files, content sent as log records, references to externally stored content, MCP tool calls, and retrieval, memory and planning spans.
- **A supplied key that did not sign is now obvious.** The headline starts with `KEY MISMATCH`, for `--verify-key` and `--operator-key`. The exit code is still `0` unless you pass a `--require-*` option. JSON has the warnings `verify_key_did_not_sign` and `operator_key_did_not_sign`.
- `--max-events` on both verifiers (default 1,000,000).
- New JSON fields in verification reports: `claimed_key_id`, `violations_total`, `violations_truncated`, `capture_origin`, `activity_window`, `redacted_objects`, `completeness_note`, `timestamps` and `timestamp_verified`. In `seal`: `known_omissions`, `timestamp_gen_time`, `timestamp_tsa_verified` and `timestamp_error`.
- `unattended_denials`, `planner_session_id` and `resumed_session_id` in the JSON run report.
- A session that continues an earlier one records that session's id (`akmon_continues_session`), so the link is in the signed bundle. Verification reports do not print it.

### Fixed

**Agent, replay and diff**

- **The bundled agent could not start on a fresh machine.** It now creates its journal. A journal left half-made by 3.0.0 opens too.
- **`akmon replay` failed for any session in which a tool had needed permission.** Replay now plays back the recorded decisions. It runs no real tool and does not apply today's policy.
- **A patch for several files could be applied in part or damage a file.** `patch` and `apply_patch` now change all files or none, and accept plain `git diff` output. They refuse renames, mode changes and unclear hunks instead of skipping them. `files_touched` now includes files changed by `patch`.
- **Tool arguments that were not valid JSON were recorded as `{}`.** They are now recorded as the model sent them, also when the reply was cut off, and the tool does not run.
- When old tool results were shortened to save space, a denied or failed call looked successful to the model. It now keeps its status.
- `akmon diff` could report a match when retries had different responses or streams.
- Recordings lacked token counts, and sometimes the final provider attempt or Ollama tool calls.
- Ollama tool calls that came without an id were dropped. They are now kept.
- A prompt to create a new file did not show its content. It now does.
- `--output json` was corrupted by a confirmation prompt when a tool needed approval.
- `--architect` could not get past planning. Its totals and `--max-budget-usd` now cover both phases.
- `--continue` and `--session` added a second end to a closed session, which then failed `akmon verify`. A resumed conversation is now a new session.
- In the terminal UI, `/reset`, `/model`, `/resume` and `/architect` failed because the journal was still open.
- `/clear --hard` deleted your notes in `.akmon/specs`. The option is gone, and nothing deletes or moves them now.
- `akmon config mcp test` exited `0` when a server failed the test. It now exits non-zero.

**Importing traces**

- Model, token usage, response id, parameters and tool call ids were dropped when content was captured. They are now always recorded.
- Truncated message JSON, and messages with no content, counted as captured. They no longer do.
- An earlier assistant message could be recorded as the answer to a call that had failed.
- Structured message bodies were dropped without a word. Content that fits nowhere is now kept and counted.
- Tool arguments and results were changed by number parsing, for example `"1.10"` became `1.1`. They are kept as sent.
- Nested spans for one MCP tool call are counted once.
- Some failed calls were recorded as successful.
- A message that was recorded without its content, such as one with `"parts": []` or `"content": null`, now lowers the capture level to `partial`.
- A trace that repeats content many times can no longer keep the importer busy for minutes, and text of a refused trace can no longer control the terminal.
- JSON texts nested inside other JSON texts are opened to a fixed depth and kept as text below it, so that a crafted trace cannot overflow the importer's stack.

**Messages**

- A failed check now says which requirement was not met and why.
- The manifest of a bundle can hold fields that Akmon does not know and no signature covers. Verifiers now warn about them.
- The text report for a session from the bundled agent now has a capture line, `FULL (native Akmon capture)`.
- `akmon inspect --verbose` prints every hash in full. It used to shorten most of them to 8 characters.
- `akmon redact` says that the copy has no signatures, operator statements or timestamps.
- The Markdown report no longer contradicts itself when a signature matches but the contents do not.

### Changed: check your scripts

**Verifying**

- **Exit code `4` is new.** It means that the TSA gave no usable timestamp. `akmon seal` has still written the signed bundle. `akmon bundle timestamp` has changed nothing.
- **Strict mode refuses more.** Bundles packed again with ordinary `tar` can fail because of user names, extended headers or extra files. So can third-party writers that emit several zstd frames. Write numeric owners and no extra headers.
- **`capture_level` and `capture.level` can be `unknown`.** `--require-capture full` rejects it, along with any redacted content.
- **More JSON.** `violations` now also holds unmet requirements and invalid signatures. It lists at most 1,000 integrity violations, and `violations_total` has the full count. `key_id` of a verified entry is the key that verified.
- **More than 1,000,000 events** in a bundle are refused unless you raise `--max-events`.
- `--require-operator-key` counts only the key that verified the statement, not the label in the file.
- Report wording changed. Use exit codes or JSON, not text.

**Importing**

- The same trace gives a different session head than in 3.0.0, and can get a lower capture level or a different number of tool calls. Existing bundles are not affected.
- `semconv_version` is now `genai-0.1.0`. Warnings about incomplete traces go to stderr.

**Running the agent**

- Unattended runs never read approvals from piped input: `echo y | akmon …` no longer approves anything. Use a policy profile or pack. Prompts go to stderr.
- **A run in which something was refused can still exit `0`.** Check `policy_denials_total` and `tool_calls_failure`. A command that `--shell-allow` refuses, or a missing `shell` tool, is in the second only. `unattended_denials` lists what nobody could approve.
- `--architect` records two sessions. The report names the planning session in `planner_session_id`.
- `--continue` and `--session` start a new session id. An unknown session is now an error and not an empty start.
- **`policy_hash` of the `staging` and `prod` profiles changes once,** because a rule for a tool removed in 3.0.0 was dropped. What the profiles allow through that rule does not change. If you pin the hash, record the new value. `tool_registry_hash` changes too, because tool definitions changed.
- `web_fetch` does not follow a redirect to another host unless a policy or `--yes-web` allows it.
- URLs without a scheme, or with a user name in them, are denied. MCP server URLs with a user name or password no longer work.
- The `git` tool refuses options that are not on its list, for example `log --follow`.
- `memory_write` asks for approval, or needs a policy rule.
- Policy rules for `todo_write` must match `.akmon/todos/current.json`.
- A patch that fails and cannot be undone is recorded with status `partial_failure` and the list `files_left_changed`. Akmon 3.0.0 cannot replay a session that holds this status.
- `akmon replay` reports a missing session or journal as `session_not_found`, `journal_not_found` or `journal_locked`.
- Evidence commands no longer list agent options in their help. The options still parse.

### Known limits

- **Read approval prompts with care.** Keys typed before a prompt appears can answer it. In text mode, a long preview can push the real request off the screen, and its last lines can imitate another request, so scroll up before you answer. Previews of file and memory content do not warn about every invisible character, and replacing a file that is not UTF-8 looks like creating a new one. Policy rules, not prompts, are the stronger control.
- In JSON reports, `created_at` of an operator entry is not covered by any signature, even when the entry is verified.
- No tool can prove that everything was recorded. Akmon lists only the gaps that the trace or the importer shows. Truncated plain text in a tool value cannot be detected.
- A session imported from a bundle cannot be replayed, because bundles do not carry the raw model stream. Keep the original journal if you may want to replay it.
- `akmon diff` lists different model requests as informational. They do not change `matches` or the exit code. Check `informational_divergence_count` too.
- Timestamps: revocation is not checked, and Akmon does not say whether a timestamp is qualified. Some valid certificate chains are reported as `unsupported`. Check those with OpenSSL.
- A redacted copy loses its signatures and timestamps. Sign and timestamp it again.
- The config object of an imported session can hold message text and stack traces, and it cannot be redacted. Remove sensitive data before you import.
- Known operations that Akmon does not import, such as speech, are listed as omissions but do not lower the capture level.
- Spans with no `gen_ai.operation.name` are not imported, apart from MCP tool calls. A trace made only of such spans is refused. Claude Code's [documented spans](https://code.claude.com/docs/en/monitoring-usage) appear to be of this kind. We tested a made-up example, not a real trace.
- Policy checks on git commands run through `shell` work on names and known options. They are not a sandbox. A command over the whole tree can still print a committed file that read rules deny. Use the `git` tool where that matters.
- `web_fetch` cannot check resolved addresses when an HTTP proxy does the lookup.
- Release binaries have checksums and an SBOM, but are not signed.

## [3.0.0] - 2026-11-01

**The focus release.** Akmon now does one job: seal any AI agent session into a signed, tamper-evident AGEF bundle that a stranger can verify offline. Everything that didn't serve that job has been archived (it is not deleted, and can be restored from the tag `archive/pre-focus-v2.2.1`, or equivalently `v2.2.1`, which is the same commit). This is a major version because commands, flags, config keys, JSON shapes and library APIs changed. The AGEF format is unchanged (v0.1.3), and every bundle produced by 2.x still verifies.

### Highlights

- **`akmon seal`**: one command goes from an OpenTelemetry trace (or a journal session) to a signed, self-verified bundle plus the exact commands to hand to a verifier.
- **Auditor report**: `agef-verify --format markdown` and `akmon bundle verify --format markdown` print a plain-language report with a verdict, a checks table, and explicit "what this proves / does not prove" sections.
- **Hardened verification**: verdicts now say exactly what was established (integrity only vs. signature verified). Archive parsing is stricter, terminal output is sanitized, and `sign`, `attest` and `prove-openssl` refuse bundles that don't verify.
- **Honest capture, three levels**: OTEL imports are now `full`, `partial` or `structural`, computed from the content slots actually present. The importer supports semconv v1.37–v1.42.

### Added

- `akmon seal <INPUT> --key <signer.pk8> [--output <PATH>] [--journal <DIR>] [--trace-id <HEX>] [--operator-key <op.pk8> --operator-id <ID> [--display-name] [--role] [--org]] [--proof-dir <DIR>] [--force] [--format human|json]`. `INPUT` is an OTLP/JSON trace file or an existing journal session id. Steps: import or select → export → integrity verify → Ed25519 sign → optional operator attestation → self-verify with the derived public key(s) → optional `prove-openssl` artifacts. Writes `<OUTPUT>` (default `./<session-id>.akmon`, atomic, refuses to overwrite without `--force`; the output's directory must already exist), the signer public key as hex at `<OUTPUT>.pub` (and `<OUTPUT>.operator.pub` when attesting), and prints the hand-over commands. Exit codes: `0` sealed, `1` integrity/verification failure, `2` usage or bad input, `3` I/O or environment. The JSON success object is `{tool, akmon_version, passed, session_id, bundle, signer_public_key, signer_key_id, operator_public_key?, capture_level, proof_dir?, verify_command}`.
- `--format markdown` on `akmon bundle verify` and `agef-verify`: an auditor report on stdout. Untrusted manifest values are sanitized and Markdown-escaped.
- `--max-decoded-bytes <BYTES>` on `akmon bundle verify` and `agef-verify` (default 1 GiB, the decompression-bomb guard). The `bundle_too_large` error names the flag.
- New `BundleVerifyReportV1` fields (additive): `integrity_ok`, `signature_verified`, `operator_key_verified`, `hash_algorithm`, `head`, `session_window {first_event_at, last_event_at}`, `unsigned_metadata {created_at, ended_at, producer_name, producer_version}`, and `warnings[]` (`manifest_created_at_mismatch`, `manifest_ended_at_mismatch`, which never fail verification). `signature_verified` and `operator_key_verified` are `false` whenever `integrity_ok` is `false`.
- New verification failure categories: `unreferenced_object` (an object no event references; carries `object_hash`) and `event_invariant` (provider-call attempt numbering and ordering re-checked from the bundle alone).
- `akmon otel import`: `--trace-id <HEX>` (selects one trace; required when the file holds several) and `--max-bytes <BYTES>` (default 256 MiB). Human mode prints the session id alone on stdout (`sid=$(akmon otel import t.json)`), with details and a `next:` command on stderr.
- OTEL importer: the `gen_ai.client.inference.operation.details` event as a content source; operation names `invoke_agent`, `create_agent`, `execute_tool`, `invoke_workflow`, `chat`, `text_completion`, `embeddings` and `generate_content`; span status, `error.type` and exception events mapped to failed attempts (new `akmon-otel-tool-error-v1` object for failed tool calls); lenient OTLP/JSON scalar decoding (numbers as strings, `NaN`/`Infinity`, `bytesValue`, status-code names). Unknown non-legacy `gen_ai.*` events (for example `gen_ai.evaluation.result`) are recorded in the signed config as `structural_events` rather than refused.
- New `otel import --format json` fields: `content_slots_real`, `content_slots_total`, `failed_calls`, `user_messages_omitted`, `non_text_parts_omitted`, `duplicate_spans_dropped`, `spans_skipped`, `structural_events_recorded`, `source_semconv`, `source_form`, `trace_id` and `next_command`.
- `akmon diff` divergence kinds: `provider_call_attempt_count_difference`, `provider_call_attempt_status_difference` and `provider_call_attempt_error_difference` (material), plus `provider_call_request_difference`, which is **informational**: it is reported and tagged `[informational]`, but does not set `matches: false`, because request payloads carry runtime context a replay does not reproduce. `DiffReportV1` gains `informational_divergence_count`.
- JSON error category `journal_locked` (exit 3) for `verify`, `inspect`, `redact` and `bundle export` when another process holds `journal.redb`. These used to be reported as `journal_not_found`.
- `bundle import` into a journal with a different hash algorithm now exits 2 with `hash_algorithm_mismatch` before writing any object.
- Release pipeline: a `verify` job (tag must equal the workspace version; the workspace tests and clippy must pass) gates every release build.

### Changed

**Breaking: CLI and JSON**

- **`agef-verify` error JSON:** `tool_version` is renamed to `akmon_version`. Every error body from `agef-verify`, `akmon seal` and all `akmon bundle` subcommands is now the shared `ToolErrorV1 {tool, akmon_version, passed:false, error, category, colliding_session_id?}`.
- **Verify headline text** (human mode) now states what was established: `verified bundle: integrity OK; signature verified by key_id=…`, `…; signature present but NOT verified (no trusted --verify-key matched; integrity only)`, `…; UNSIGNED (integrity only)`, or `bundle verification FAILED`. The old `verified bundle (integrity + signature)` text is gone. Scripts should use exit codes or `--format json`, not grep.
- **Stricter archive reading:** a duplicate `manifest.json`, `events.bin` or `objects/<hex>` entry, or an object name that is not 64 lowercase hex characters, gives `invalid_archive` (exit 1). In strict mode (the default), symlinks, hardlinks, devices and other non-regular entries give `unknown_bundle_file` (exit 1). Pax global headers are rejected. An out-of-range event or attempt timestamp gives `malformed_framing` (exit 1) instead of silently becoming 1970.
- **Exit codes:** malformed, corrupt, truncated or oversized archives now exit `1` (verification failed). Only I/O and environment problems exit `3`.
- **`bundle sign` and `bundle attest`** refuse a bundle that fails integrity (`integrity_failed`, exit 1, input untouched). `sign` and `attest` no longer re-stamp `agef_version` once a bundle carries signatures or attestations, so co-signing keeps earlier signatures valid.
- **`bundle prove-openssl`** verifies first and refuses, before writing anything, on `integrity_failed`, `signature_invalid` or `operator_signature_invalid` (exit 1). Its JSON gains `integrity_verified`, `signature_verified`, `head`, `openssl_proves` and `operator.operator_key_verified`. The artifact bytes are unchanged for valid bundles.
- **`otel import`:** `capture_level` can be `partial`. `semconv_version` is now `"1.42.0"` (the importer's supported version). In the signed config, `source_semconv` is the producer-declared schema version or `"undeclared"` (it used to be hard-coded to `1.37.0`), with new keys `importer_semconv`, `source_form`, `trace_id` and, when present, `agent_identity` and `structural_events`. Per-slot metadata envelopes now record `importer_semconv`. Newly refused inputs (exit 2): files with several traces and no `--trace-id` (`multiple_traces`), an unknown `--trace-id` (`trace_id_not_found`), conflicting duplicate spans (`duplicate_span_id`), traces with no GenAI provider or tool span (`no_genai_spans`), missing or invalid GenAI span timestamps (`invalid_timestamp`), and oversized files (`trace_too_large`). `legacy_semconv_unsupported` now fires only for legacy-shaped `gen_ai.<role>.message` events and names the event. A refused trace creates no journal and no session.
- **Capture level rule:** `full` means every content slot is real (request and response per provider call, input and output per tool call), `partial` means some are, and `structural` means none. Empty strings, `null`, `[]` and `{}` count as absent. System instructions alone don't make a request slot real. Embeddings calls add no content slots. `--require-capture full` rejects `partial`, and the verify headline flags `partial` as clearly as `structural`.
- **`akmon diff`:** sessions that used to match may now diverge (exit 1) on retry counts, attempt status or error. Request-hash differences are listed as informational and do not change `matches`. With `--format json`, failures print a `DiffErrorV1 {akmon_version, category, error}` object on stdout and nothing on stderr. Categories: `session_not_found`, `session_load_failed`, `source_precondition_violated`, `store_access_failed`, `diff_infrastructure_error`. A malformed (non-UUID) session id is a usage error from argument parsing: plain stderr, no JSON, exit 2. Control characters in human output are escaped.
- **`akmon bundle keygen`:** refusing to overwrite an existing `--out` or `--public-out` now exits `2` (category `output_exists`), not `3`, matching `akmon seal` and the shared convention that `2` is usage or bad input. `3` is now only I/O or key-generation failure.
- **`akmon replay --persist-to <source journal>`** (including aliases and symlinks) is now a usage error (exit 2, category `usage`), not exit 3. Non-persisted replays use a random scratch journal that is always removed.
- **Policy path normalization (agent):** filesystem paths are lexically normalized before allow and deny matching, and the normalized form appears in decision reasons (`src/../build.rs` → `build.rs`, `./.git/config` → `.git/config`). An absolute path inside the project root is matched as its project-relative form. Paths outside the root (for example `--add-dir` roots, or a `..` that climbs out) are matched as normalized absolute paths, so they need an explicit allow glob (or `**`) and deny globs still apply. The empty placeholder path that tools declare is matched as `.`.
- **Agent file writes:** `write_file`, `edit` and `patch` never write through a final-component symlink (new tool error code, the message names the link). Temp files are named `.akmon-w-<uuid>-<name>` and created exclusively, the existing permission bits (including the exec bit) are kept, and data is fsynced before the atomic rename. The parent directory must already exist.
- **`akmon config key set <provider> [KEY]`:** `KEY` is optional and is read from piped stdin, then the provider's environment variable (for example `$ANTHROPIC_API_KEY`; also used when stdin is a non-terminal but empty), then an interactive prompt. Passing it on argv still works but prints a warning. JSON gains `"source": "argv|stdin|env|prompt"`.
- **`~/.akmon/config.toml` is written with mode `0600`** on every write (wizard and all `config` subcommands).
- **`akmon config show --json`** no longer contains `slo`.
- **`akmon policy show-effective`** honours the global `--policy-profile`, `--policy-pack` and `--policy-override`. Conflicting values are a usage error (exit 2). Relative CLI pack and override paths now resolve against the current directory, including for agent runs.
- **`inspect --binary hex|base64` without `--resolve`** gives a JSON usage error on stdout in `--format json` mode (exit 2).
- **Help and flags reorganized:** `akmon --help` leads with the trust commands, and agent flags are grouped under "Agent options". `--audit-log`, `--evidence-path`, `--shell-allow`, `--web-fetch`, `--yes-web` and `--mcp-server` are now truly global. `--output text|json` is **not** global and must come before the subcommand. Trust commands no longer print "no git repository found".
- **`akmon init`** offers existing `CLAUDE.md`/`AGENTS.md`/… files as optional input for `AKMON.md`. The separate import flow is gone.
- Workspace metadata: the description is now "Tamper-evident, signed, offline-verifiable evidence for AI agent sessions", and the keywords are updated.

**Breaking: library API (`akmon-bundle`, `akmon-otel`)**

- `akmon_bundle::EventsReader::new` now takes `(reader, algorithm)`. Removed: `EventsReader::with_max_frame_len`, `EventsReader::with_hash_algorithm`, `EventsWriter::with_hash_algorithm`, `object_path`, `read_object_file`, `write_object_file`, and `manifest_hash_algorithm` (use the now-public `archive::parse_algorithm`). `WireEvent::into_event`, `into_kind` and `into_attempt` return `Result`.
- New in `akmon-bundle`: modules `sanitize` and `render`, plus `sanitize_display`, `headline`, `human_lines`, `markdown`, `markdown_escape`, `VerifyPolicy`, `evaluate_bundle`, `ToolErrorV1`, `load_verify_key`, `metadata_warnings` and `read_bundle_limited`.
- `akmon-otel`'s public API is reduced to `import_otel_genai`, `plan_otel_import`, `ImportPlan`, `ImportOptions`, `ImportReport`, `CaptureLevel` (new `Partial`), `OtelImportError`, `SEMCONV_VERSION`, `DEFAULT_MAX_TRACE_BYTES`, `read_trace_file` and `import_trace_file_into_store`. The `keys` module, `canonical_json_bytes` and the `otlp` re-exports are no longer public.
- `akmon-journal` exports `journal_db_path`, `open_journal_read_only`, `journal_contains_session`, `same_journal_dir` and `JOURNAL_DB_FILE_NAME`. `akmon-diff` exports `sanitize_for_terminal`. `akmon_replay::SourceSession` gains `with_journal_dir()` and `journal_dir()`. `akmon-core` adds `truncate_at_char_boundary` and `truncate_string_at_char_boundary`.

### Removed (archived)

All archived code is under [`archive/`](archive/README.md), which lists each item's original path and how to restore it (`git checkout archive/pre-focus-v2.2.1 -- <path>`, or equivalently `git checkout v2.2.1 -- <path>`: both tags point at the same commit). Removed commands now fail with a clap usage error (exit 2).

| Removed | Migration |
| --- | --- |
| `akmon import` / `akmon export` (AKMON.md ↔ CLAUDE.md/AGENTS.md sync), TUI `/import` `/export` | `akmon init` reads existing context files as optional input. For evidence, use `akmon otel import` and `akmon bundle export`. |
| `akmon spec`, tools `read_spec` / `write_spec` | None. Restore from the tag if you depend on it. |
| `akmon scout`, global `--dossier` | None. |
| `akmon slo verify` / `akmon slo trend`, config `[slo]` / `[slo.trend]` | Gate CI on `agef-verify` / `akmon bundle verify` exit codes. A legacy `[slo]` section is ignored, and the next `akmon config` write drops it. |
| `akmon sign` and the post-run `[signing]` hook (D-05) | `akmon bundle keygen` + `akmon seal` (or `bundle export` + `bundle sign`), verified with `--verify-key`. The hook signed the bare head outside the bundle, where no verifier could check it. A legacy `[signing]` section is ignored. |
| Semantic index: `semantic-index` cargo feature (was the default), crate `akmon-index`, `fastembed`/ONNX stack, tool `semantic_search`, `--index`, TUI `/index` | Use the `search` tool. Builds with and without `--no-default-features` are now identical, and the dependency tree is much smaller. |
| Tool `spawn_subagent`, env `AKMON_EXPERIMENTAL_SUBAGENTS` | None ("one agent, one session, one artifact"). |
| Handbook pages for the items above | Moved to `archive/docs/`. `POLICY_SYSTEM_EXPLANATION.md` (orphaned, documented non-existent CLI forms) moved to `archive/docs/`. |

### Deprecated

- `akmon audit verify` and `akmon evidence verify` still work, with unchanged output and exit codes, but they are hidden from `--help` and print a deprecation notice on stderr. Use `akmon bundle export <session-id>` followed by `akmon bundle verify` (or simply `akmon seal <session-id>`). The legacy audit JSONL and evidence JSON writers remain until a compatibility renderer exists.

### Fixed

- **Agent sandbox: symlink and temp-file escapes.** The atomic-write temp file used a predictable name (`.akmon-w-<counter>-<name>`), so a planted symlink could redirect a write outside the sandbox. Temp files are now random and opened with `O_CREAT|O_EXCL`, and the parent is re-resolved through the sandbox immediately before writing. `write_file` could follow a final-component symlink pointing outside the sandbox and leak its contents into the diff; file-modifying tools now refuse any final-component symlink before reading.
- **Agent policy: path traversal.** `src/../.git/config` matched an `src/**` allow rule and slipped past `.git/**` deny rules. Paths are now normalized before both allow and deny matching.
- **Agent policy: symlink and case-variant bypasses.** Every filesystem permission is now checked on both the path the model supplied and the canonical path it resolves to (symlinks followed, relative to the canonical project root). The call is allowed only if both are, which closes intermediate-directory symlink bypasses (`src -> .git` making `src/hooks/pre-commit` land in `.git/hooks/`) and in-repo links to denied files (`docs/setup.txt -> ../.env`). Filesystem **deny** globs now match case-insensitively, because default macOS and Windows volumes are case-insensitive (`.GIT/config` is `.git/config`); allow globs stay case-sensitive, so a case variant can only lose permissions.
- **`apply_patch` header check.** When the patch body carries `---`/`+++` headers, every header path must name `file_path` (the path policy was evaluated on). A header pointing elsewhere, for example `+++ b/.git/config`, is rejected (`InvalidArgs`) instead of writing a file the policy never saw. Use the `patch` tool for header-addressed diffs.
- **UTF-8 panics.** Fixed byte-offset slicing that panicked inside multi-byte characters in run-summary snippets (2000-byte cap), `edit` not-found previews, git diff/show output caps, and the config key masker.
- **Terminal escape injection.** Every manifest-sourced string printed by `akmon bundle verify`, `agef-verify`, `prove-openssl`, `import`, `sign` and `attest` (key ids, schemes, operator identity fields, producer, timestamps, violation messages, paths, error text from a crafted `agef_version` or hash algorithm) is sanitized: C0/C1/DEL and bidi/format characters, including Unicode TAG characters, are escaped. `akmon diff` human output escapes control characters, and multi-line previews can no longer imitate report lines.
- **Verification correctness.** Unreferenced objects and broken provider-call invariants now fail verification. Out-of-range timestamps are rejected instead of mapped to the epoch. A signature over a head the contents don't hash to no longer reports `signature_verified: true`.
- **`prove-openssl`** wrote OpenSSL artifacts for bundles whose integrity or signature did not verify, so a stranger could get "Signature Verified Successfully" for a broken bundle. It now verifies first.
- **OTEL importer.** Capture level used to be `full` when any content existed anywhere, including on `invoke_agent` spans; it is now computed per slot. Parent and child spans starting in the same nanosecond are ordered correctly. Duplicate (retried) spans are dropped instead of duplicated. `invalid_timestamp` replaces silent 1970 dates. A refused import no longer leaves an empty journal behind. One `UserTurn` is emitted per new user message, and one `AssistantTurn` per assistant choice with text or tool calls.
- **`akmon seal` output safety.** Every path seal would write (bundle, `.pub` files and `--proof-dir` artifacts) is checked up front and never replaced without `--force`; previously existing proof artifacts could be overwritten. The output directory (must exist, exit 3 `io_error` if missing or unwritable) and `--proof-dir` (created if missing) are checked before a trace is imported, so the common failures no longer leave an orphan imported session in the journal. An output path that is a directory is refused (`invalid_output`, exit 2). On failure seal removes only files and directories it created itself. A `--force` reseal without `--operator-key` removes a stale `<OUTPUT>.operator.pub` from an earlier attested seal (reported as `removed_stale_operator_pub` in JSON), so it cannot be mistaken for the new bundle's key.
- **Replay:** concurrent or stale non-persisted replays no longer collide on a fixed scratch journal, and persisting into the source journal is rejected cleanly.
- **Auto-sign hook** (removed): it always failed on the journal lock.
- **Argv key leaks:** the archived `spec` and TUI `/import` forwarders put API keys on child-process argv.

### Security

- Trust-layer hardening: stricter archive parsing, sanitized terminal output, integrity-gated `sign`, `attest` and `prove-openssl`, and integrity-gated `signature_verified`, as detailed above. See [SECURITY.md](SECURITY.md) for supported versions (3.0.x, plus security fixes for 2.2.x until 2027-05-01) and the disclosure process.
- Dependency security updates: `rustls` 0.23.46, `rustls-webpki` 0.103.16, `aws-lc-rs` 1.19 / `aws-lc-sys` 0.47, `h2` 0.4.20, `tokio` 1.54.1, `webpki-roots` / `webpki-root-certs` 1.0.11 and `spin` 0.9.9, plus `zstd` 0.14 (workspace dependency bump; the bundle format is unchanged). No new dependencies.
- Supply chain: the `fastembed`/`ort` ML stack and its transitive dependencies are gone, and `agef-verify` no longer depends on `serde`. Every release ships `SHA256SUMS` and a CycloneDX SBOM.

### Documentation

- **EU AI Act timeline corrected** for Regulation (EU) 2026/1744 (the Digital Omnibus on AI, in force 27 July 2026). High-risk Chapter III obligations, including Art. 12 logging and Art. 19/26(6) log retention, apply from 2 December 2027 (Annex III) and 2 August 2028 (Annex I), not 2 August 2026. Annex IV is now described as technical documentation (point 2(g): signed and dated test logs), not "logging".
- **Correction to the 2.2.0 entry:** that entry says operator attestation closes the EU AI Act "Art. 14 / Art. 12(3) 'which operator' gap". That overstated it. Art. 12(3) applies only to remote biometric identification systems (Annex III point 1(a)), and a signed attestation helps **evidence** human oversight and sign-off; it does not by itself satisfy Art. 14. The 2.2.0 text is left as originally published.
- The README, landing page and handbook are rewritten around the seal → hand over → verify job, with a "what a verification proves / does not prove" section and an interim RFC 3161 trusted-timestamp recipe (AGEF signatures don't yet cover a time; native timestamps are planned for AGEF v0.1.4).
- **Legal and claims wording tightened:** an imported trace is labelled `full` only when every content slot is real, otherwise `partial` or `structural`, and is never replayable. Art. 73: a signature alone does not prove when a bundle was sealed; a sealed bundle plus an RFC 3161 timestamp taken at the time helps show records were preserved, and Art. 73(6) is described as being about not altering the AI system before informing the authorities. NIS2 IR (EU) 2024/2690 is scoped to the digital-infrastructure and ICT-service entity types it covers. `akmon redact` is described as producing a redacted derivative bundle that can support data-minimisation or erasure handling, not as GDPR compliance. Competitor statements (Microsoft Agent Governance Toolkit, Foundry tracing) are dated and limited to what we could check. The v2.2.0 release notes page carries a correction note.
- **Key handling in the docs:** every guide now verifies against an independently held public key. The `<bundle>.pub` that `akmon seal` writes is a convenience copy to send over a separate trusted channel, not a key to trust when it sits next to the bundle (the retention guide's scheduled re-verify loop used to do exactly that).
- New reference pages for `akmon seal`, `akmon otel import` and `akmon bundle sign`. Archived features' pages moved to `archive/docs/`.
- `scripts/docs/check_version_markers.py` now requires every "Documented for Akmon" marker, the README and the landing page to match the workspace version.

## [2.2.1] - 2026-07-10

### Fixed

- **Decompression-bomb guard on bundle reads.** `read_bundle` now caps total decompressed bytes pulled from the `tar.zst` stream (`DEFAULT_MAX_BUNDLE_DECODED_BYTES`, 1 GiB), so a small malicious `.akmon` archive can no longer expand without bound and exhaust memory on the machine verifying it (`akmon bundle verify`, `agef-verify`). The cap fails closed with a new `BundleError::BundleTooLarge`.
- **Unbounded stream-reassembly buffers on provider responses.** The Anthropic, OpenAI-compatible, and Ollama SSE/NDJSON readers, and the Bedrock event-stream frame reader, now cap how much they will buffer while waiting for a delimiter (64 MiB), instead of growing without bound against a broken or hostile endpoint. The Bedrock reader additionally rejects an out-of-range claimed frame length as soon as the 4-byte header is read.
- **Crash on non-ASCII provider error bodies.** Provider HTTP error-body truncation (Anthropic, OpenAI-compatible, Bedrock) and the config key masker sliced at a fixed byte offset, which panicked when the offset landed inside a multi-byte UTF-8 codepoint. Truncation is now always char-boundary-safe.
- **Git tool subprocess reliability.** Several git subcommands (including the whole auto-commit-after-write path) ran with no timeout at all; the one path that did have a timeout never killed the child process when it fired, leaking both the process and a runtime thread. All git invocations now share a single async, timeout-guarded runner that kills the child on timeout.
- **Supply-chain advisories.** Updated `bitstream-io` (4.9.0 → 4.10.0, dropping the yanked `core2` dependency in favor of `no_std_io2`), `anyhow` (1.0.102 → 1.0.103, fixing RUSTSEC-2026-0190, an `Error::downcast_mut` unsoundness), and `crossbeam-epoch` (0.9.18 → 0.9.20, fixing RUSTSEC-2026-0204, an invalid pointer dereference in the `Atomic`/`Shared` `Debug`/`Display` impls). No manifest changes; all three resolve within existing version constraints.

### Changed

- **`akmon bundle verify` and `agef-verify` now share one implementation of the report shape and pass/fail policy** (`akmon_bundle::report`), eliminating ~720 lines of duplicated trust-decision logic that could previously drift between the two binaries. Output is unchanged; behavior is now guaranteed identical by construction rather than by convention.
- Removed unused TUI scaffolding and stale `#[allow(dead_code)]` suppressions that were masking live code.

### Notes

- Trust-critical rejection paths (invalid signature against a trusted key, tampered operator attestation, `--require-operator-key`, signature stripping) are now exercised end to end through both verifier binaries, not only as library unit tests.

## [2.2.0] - 2026-06-06

> **Correction (3.0.0):** the operator-attestation wording below about the EU AI Act "Art. 14 / Art. 12(3)" requirement overstated the scope. See the 3.0.0 Documentation section. The text is left as originally published.

### Added

- **`akmon sign`:** sign a session head via the configured signing hook (D-05); the hook is also auto-invoked after headless runs. Documents the path to wiring cosign or GPG ahead of native signing.
- **`akmon bundle verify <bundle>`:** verify an AGEF `.akmon` bundle's integrity — object re-hashing, hash-chain re-walk, and manifest head/count checks — without importing it, using the same store-independent verification path as `akmon bundle import --verify-only`.
- **Standalone `agef-verify` binary:** a minimal, separately distributable AGEF bundle verifier for auditors and CI, independent of the Akmon CLI, journal store, and agent runtime. Built and published alongside `akmon` in release artifacts.
- **Supply-chain CI:** `cargo-deny` gating (RustSec advisories, license policy, banned/duplicate crates, source checks) via `deny.toml`, a pinned Rust 1.88 toolchain, and release checksums plus SBOM generation.
- **Native session signing (AGEF v0.1.2, decision D-18):** turn a tamper-evident bundle into an *attributable* one. `akmon bundle sign <bundle> --key <pkcs8>` signs a domain-separated `AGEF-SIG-v1` statement over the session head with an offline Ed25519 key, appends the detached signature to `manifest.signatures[]`, and prints the signer's public key (hex) to distribute. Verify with `akmon bundle verify --verify-key <hex-file> [--require-signature]` or the standalone `agef-verify --verify-key`. Signatures never enter the merkle hash chain, and integrity verification stays independent of signature verification. Ed25519 via `ring` (already in the dependency tree) — no new supply-chain surface; OpenPGP was rejected because every pure-Rust implementation pulls the advisory-bearing `rsa` crate.
- **OpenTelemetry GenAI import — be the trust layer on top of *any* agent (decision D-19, Item 9.1):** `akmon otel import <trace.json>` ingests an OTLP/JSON OpenTelemetry GenAI trace (pinned semconv v1.37) into a verifiable AGEF session, so the whole evidence pipeline (`bundle export`/`sign`/`verify`, `agef-verify`) composes on top of any agent that emits OTEL — turning unsigned, non-replayable telemetry into a signed, independently-verifiable evidence bundle. New `akmon-otel` crate; no new third-party dependencies. **Honest partial capture:** message content is opt-in in OTEL and usually absent, so the importer records `capture_level` (`full` = real content present; `structural` = metadata only) into the *signed* session config; `agef-verify` and `akmon bundle verify` surface it (never a bare "verified" for a metadata-only bundle) and accept `--require-capture full`. OTEL-imported sessions are evidence records, not replayable executions — `akmon replay` refuses them.
- **Legacy OpenTelemetry GenAI import (≤ v1.36 message-event form):** `akmon otel import` now also reduces the legacy per-message span-event form (`gen_ai.system`/`user`/`assistant`/`tool.message`, `gen_ai.choice`) that most deployed instrumentations still emit by default — not only the v1.37 structured attributes. Legacy and structured telemetry of the *same* content produce identical content-object hashes (asserted slot-by-slot); genuinely unrecognized `gen_ai.*` events are still refused, so there are no silent drops.
- **`akmon bundle prove-openssl <bundle> --verify-key <hex>` (metric F.1):** emit `statement.bin`, `signature.bin`, and `pubkey.pem` so a third party verifies an Akmon signature with stock `openssl` alone — no Akmon binary, no cloud. Turns the offline-verifiability wedge from a claim into a reproducible fact; the public key is re-encoded to RFC 8410 SPKI PEM with a dependency-free encoder.
- **`akmon bundle keygen --out <file> [--public-out <file>]`:** generate an Ed25519 signing key usable by `akmon bundle sign` (PKCS#8 v2 — the form `openssl genpkey` cannot produce). The private-key file is created `0600` on unix and never overwritten without `--force`; the private key is never printed.
- **Operator-identity binding (AGEF v0.1.3, decision D-20):** bind an accountable operator/human identity to a session — closing the EU AI Act Art. 14 / Art. 12(3) "which operator" gap without PKI, DID, or cloud. `akmon bundle attest <bundle> --key <pkcs8> --operator-id <id> [--display-name --role --org]` records a separately-signed `AGEF-OPERATOR-v1` attestation in an optional `manifest.operator_attestations[]` (the `AGEF-SIG-v1` head signature and `prove-openssl` bytes stay byte-untouched). `akmon bundle verify` and `agef-verify` gain `--operator-key` / `--require-operator` / `--require-operator-key`; `akmon bundle prove-openssl --operator-key` makes the operator claim verifiable with stock `openssl` too. Verification attaches trust to the **key**, never to the self-asserted identity string (out-of-band key trust); absent ⇒ "unattributed" and still valid.
- **End-to-end proof harness (Item 9.2):** a single integration test drives a real-framework OTEL trace (a provenance-documented `opentelemetry-instrumentation-openai-v2` legacy fixture) through `import → sign → verify → prove-openssl → openssl`, asserting honest `structural` capture (`--require-capture full` fails) and the offline openssl verification — with a committed walkthrough tutorial pointing at the same fixture and test.

### Changed

- **`spawn_subagent` is gated off by default.** Multi-agent orchestration is an explicit non-goal of Akmon's thesis (decision document §1.2 / §3.4: "one agent, one session, one artifact"). The `spawn_subagent` tool is no longer registered in default sessions, and the agent prompt no longer references it. Set the `AKMON_EXPERIMENTAL_SUBAGENTS` environment variable to a truthy value (`1`, `true`, `yes`, or `on`) to opt the current process into the unsupported, experimental capability. This aligns the shipped tool surface with the locked thesis; the experimental flag is intentionally not part of `config.toml`.
- **AGEF spec version bumped to `0.1.2`** (from `0.1.1`) — an additive change for the optional `manifest.signatures[]` field. Compatibility is unchanged: version matching is major.minor, so `0.1.1` readers still accept `0.1.2` bundles and ignore unknown fields.
- **AGEF spec version bumped to `0.1.3`** (from `0.1.2`) — an additive change for the optional `manifest.operator_attestations[]` field (decision D-20). Compatibility is unchanged: `0.1.1`/`0.1.2` readers still accept `0.1.3` bundles and ignore the field; unattributed bundles serialize byte-identically to `0.1.2`.

### Fixed

- Unify the AGEF specification version to a single source of truth (`AGEF_SPEC_VERSION`) across journal metadata, replay reports, and diff reports.
- Restore the `cargo fmt --all --check` CI gate after the `bundle_cmd` extraction introduced formatting drift.
- Restore the `cargo test --workspace --no-default-features` CI gate: bundle-subcommand parse tests (compiled only under `not(semantic-index)`) referenced fields made private by the `bundle_cmd` extraction and predated the `bundle verify` variant.

### Security

- Patch `rustls-webpki` TLS advisories (RUSTSEC-2026-0098, -0099, -0104).

## [2.1.0] - 2026-05-28

Stability and operator-experience release on top of the v2.0.0 evidence substrate. No AGEF, bundle-format, or `EventKind` changes.

### Added

- **Diff trust dry-run:** `patch`, `apply_patch`, `edit`, and `write_file` now support `dry_run` validation mode that computes full diffs without mutating files.
- **Context Scout Dossier:** new bounded `akmon scout` read-only workflow produces deterministic `context_scout.v1` JSON dossiers for planning/CI usage.
- **`first_token_deadline_ms` in `~/.akmon/config.toml`:** optional operator override for LLM first-token timeouts; applies after provider-specific defaults (including Ollama model heuristics).

### Fixed

- **Tool repeat-limit FSM:** emit `ToolCallCompleted { success: false }` from `Thinking` when the `read_file` / `list_directory` repeat guard fires, avoiding an `InvalidTransition` crash that exited the session with code 1 (reported in [#1](https://github.com/radotsvetkov/akmon/issues/1)).
- **Session resume:** reopen existing journal graphs on `-c` / `--continue-last` instead of failing with `session already exists`; skip duplicate `SessionStart` on resume; restore agent model context in the TUI.
- **Repeat-limit evidence:** align tool-result payload with FSM event (`success: false`) so metrics and model transcript match journal/UI.
- **Tool dispatch:** validate LLM tool arguments against each tool's JSON Schema before execution (including MCP proxies).
- **Mid-batch tool failures:** reset parallel-tool state and transition to `Failed` instead of leaving the session stuck in `ToolExecution`.
- **FSM drift:** handle `AwaitingConfirmation + Error(SessionFailed)` and `Summarizing + Error` in `next_state_after`.
- **Git tool:** sandbox-validate paths for `diff` / `log` / `show`; block repo-escape flags; resolve auto-commit paths through the sandbox.
- **HTTP clients:** remove timeout-less `reqwest::Client::new()` fallbacks in model backends.
- **Config load:** warn when `~/.akmon/config.toml` is invalid instead of silently using defaults.
- **Config wiring:** apply `default_model`, `ollama_url`, and enabled `[[mcp]]` entries from `~/.akmon/config.toml` (CLI flags still override non-default values).
- **Secrets in Debug:** redact API keys in `LlmConnectConfig` debug output.

### Changed

- **File diff payload contract:** file-modifying tools now return a stabilized `file_change_set` payload with explicit `type`, `mode` (`applied` or `dry_run`), canonical `changes[]`, aggregate `summary`, and `risk` classification.
- **Compatibility path:** `files[]` remains as a backward-compatible alias for existing parsers while `changes[]` is now canonical.
- **Dossier ingestion:** `--dossier <path>` injects validated scout context into subsequent implementation runs without adding a new orchestration subsystem.

## [2.0.0] - 2026-05-06

Akmon v2.0.0 is the production-ready release. Earlier 1.x releases were exploratory. The major version bump reflects formalization of the session evidence model, the AGEF v0.1.1 specification, and a substantially expanded command surface (`verify`, `inspect`, `bundle`, `redact`, `replay`, `diff`). Existing 1.8.x sessions remain readable but consumers integrating against session formats should pin to AGEF v0.1.1.

### Added

- **Content-addressed substrate foundation:** session graph and object store with merkle-linked integrity (`Item 1.2`), plus stronger provider-call invariants and head consistency checks.
- **AGEF v0.1.1 specification implementation:** Akmon v2.0.0 is the AGEF v0.1.1 reference implementation. Bundle format, content addressing, and session graph semantics conform to the published specification.
- **Provider and tool journaling primitives:** `JournalingProvider`/`AttemptObserver` instrumentation across backends and `JournalingTool` with input/output hashing.
- **Session-first event recording:** agent loop now records `SessionStart`, `UserTurn`, `PermissionGate`, and `AssistantTurn` events in the session journal.
- **`akmon verify`:** CLI verification command with human/JSON output and verbose diagnostics.
- **`akmon inspect`:** session inspection command with summary/verbose modes, JSON output, object resolution, and binary rendering modes.
- **`akmon bundle`:** export/import command family for portable session bundles, including `--verify-only` import path and ingestion flow.
- **`akmon redact`:** derivative-bundle redaction workflow with sentinel object support and inspect visibility for redaction sentinels.
- **Replay engine and `akmon replay`:** deterministic replay pipeline, strict/default comparison modes, persistence support, structured report output, and CLI command surface.
- **Diff engine and `akmon diff`:** structural and field-level session comparison engine and CLI command with output formatting and exit codes.
- **Resolve-mode content comparison for diff:** dereferenced object-content comparison support in diff workflows.
- **Documentation and references for new command surfaces:** release/runtime docs for verify, inspect, bundle, redact, replay, and diff commands.

### Changed

- **Release positioning:** README rewritten around regulated-engineering use cases and review-aware session evidence workflows.
- **Planning and release architecture docs:** v2 decision-document and phase planning records expanded to cover implemented release scope.
- **Workspace versioning:** workspace package version bumped from `1.8.2` to `2.0.0`.

### Fixed

- **Inspect UTF-8 truncation safety:** resolve preview now truncates lines at UTF-8 character boundaries, preventing panics when byte caps cut through multi-byte characters.
- **Replay engine robustness:** orchestration/channel-drain and comparison normalization fixes for deterministic replay behavior.
- **Diff integration reliability:** multi-session journal loading path improved in CLI integration coverage and behavior.

### Documentation

- **New command references:** replay/diff and other v2 command docs added or expanded under `docs/src/reference/`.
- **Release documentation updates:** release notes and planning artifacts aligned with v2 rollout.
- **Landing documentation refresh:** README and related docs now reflect regulated-engineering positioning and trust pipeline workflows.

## [1.8.2] - 2026-04-20

### Added

- **Provider resolution explainability:** deterministic `ProviderResolutionTrace` (`selected_provider`, `selected_reason`, `model_id`, ordered `candidates[]` with `eligible`, `reason`, `missing_prerequisites`, `priority_order`) mirroring `LlmConnectConfig::resolve` without changing routing.
- **`akmon config explain-provider`:** prints the resolution trace (use `--json` on `config` or global `--output json` for machine-readable output). This is diagnostics only; it does not change which provider is selected at runtime.
- **`akmon doctor providers`:** embeds the same `provider_resolution` block in text and JSON reports for side-by-side troubleshooting with reachability checks.
- **Headless JSON runs:** `--output json` run summaries include an optional `provider_resolution` field with the trace for the effective CLI model and merged `~/.akmon/config.toml` (additive for automation).

### Notes

- Resolver priority and selection semantics are unchanged; all additions are strictly introspection/diagnostics. Traces never echo secret values—only named prerequisites (env vars / flags).

## [1.8.1] - 2026-04-20

### Added

- **Provider operability diagnostics:** `akmon doctor providers` preflight checks with text/JSON output, actionable remediation hints, masked credential checks, endpoint sanity/reachability checks, and non-zero exits for critical provider failures.
- **Deterministic docs quality gates:** CI `docs-quality` job now enforces mdBook build, local markdown link checks, CLI snippet smoke checks, and JSON snippet sanity with fixture-based pass/fail validation.
- **Local reliability capability hints:** Ollama model metadata/probe hints are now used (when available) for timeout/context heuristics while preserving safe fallback behavior when probe data is unavailable.

### Changed

- **MCP governance posture:** MCP calls now consistently run through fail-closed server/tool policy evaluation (`mcp.servers`, `mcp.tools`) and emit enriched audit context (`mcp_server`, `mcp_tool`, `decision_reason`).
- **TUI maintainability (internal only):** `TuiApp` state was decomposed into focused internal modules (`composer`, `overlay_state`, `session_telemetry`, `provider_runtime`) with behavior parity and targeted transition tests; no user-facing UX/command changes.
- **Ollama status consistency:** streaming and buffered completion paths now share one status-hint scheduling flow for predictable local-model progress messaging.

### Fixed

- **Local timeout/remediation clarity:** first-token timeout, idle-stream timeout, missing-model, and no-output failure modes now return clearer operator guidance (`/clear`, `ollama ps`, warm model, switch model).
- **Local false-timeout reduction:** adaptive timeout floors for local models reduce cold-start false failures while keeping deterministic bounded behavior.

### Migration / Operator Notes

- No CLI surface or command semantics changes were introduced in this release.
- For configured-policy environments using MCP, define explicit MCP allow rules before production rollout; ambiguous/missing MCP context remains fail-closed by design.
- For local-model-heavy workflows, prefer warming models (`ollama run <model>`) before long tasks and use `akmon doctor providers` in CI/host readiness checks.

## [1.8.0] - 2026-04-20

### Added

- **Policy governance for enterprise environments:** built-in profiles (`dev`, `staging`, `prod`), composable local policy packs, deterministic merge precedence, and `akmon policy show-effective` introspection.
- **Policy-as-code runtime posture:** configured rule evaluation for filesystem/shell/network/tool access with deterministic deny/allow behavior.
- **Audit verification pipeline:** tamper-evident audit chain verification via `akmon audit verify`.
- **Replay/evidence trust linkage:** replay metadata in headless JSON output, evidence artifact generation/verification (`akmon evidence verify`), and deterministic policy-hash impact from effective merged policy.
- **Reliability guardrails:** run-level reliability metrics in run report/evidence, SLO verification (`akmon slo verify`), and baseline trend regression checks (`akmon slo trend`).
- **Operator docs and tutorials:** end-to-end local-first, CI governance, and enterprise policy-rollout tutorials plus release-focused trust pipeline guidance.

### Changed

- **Safety defaults hardening:** nested/subagent execution remains constrained by parent policy posture and fails closed for ambiguous side-effect contexts.
- **MCP governance hardening:** MCP execution now uses explicit fail-closed server/tool policy dimensions (`mcp.servers`, `mcp.tools`), denies ambiguous/malformed MCP context, and records enriched MCP audit context (`mcp_server`, `mcp_tool`, `decision_reason`).
- **Release/operator docs:** README, CLI/config/security/audit/evidence references, and landing copy now align to trust-runtime workflows and command behavior.
- **Versioning/package metadata:** workspace version advanced to `1.8.0`; docs and install examples updated accordingly.

### Migration notes

- **Audit consumers:** parse each JSONL line as `AuditChainRecord` (`schema_version: "audit_chain.v1"`), not raw `AuditEvent`.
- **Run report consumers:** treat `replay_metadata` and `reliability_metrics` as additive stable fields in `--output json`.
- **Evidence consumers:** require `evidence_schema_version` and validate linked audit/session hash consistency.
- **Policy governance rollout:** effective policy source order is explicit (`profile < packs < local < CLI override`); invalid selected pack inputs fail closed.
- **MCP operators:** define explicit MCP allow rules before using MCP in configured policy mode; unmanaged/ambiguous MCP context now denies by default.

### Operator impact

- CI can now gate runs with both integrity checks (`audit`/`evidence`) and reliability checks (`slo verify`/`slo trend`).
- Teams can stage policy hardening (`dev` -> `staging` -> `prod`) without changing permission classes.

## [1.7.7] - 2026-04-10

### Added

- **Audit verification CLI:** `akmon audit verify <path>` verifies audit-chain integrity and exits non-zero on invalid/tampered/unsupported files (supports `--output json`).
- **Replay metadata in run report:** headless `--output json` now includes a deterministic `replay_metadata` block (`hash_algorithm`, provider/model/session ids, policy/config/tool hashes, optional prompt assembly hash).
- **Evidence artifact:** headless runs now emit `.akmon/evidence/<session-id>.json` (`evidence.v1`) with replay metadata, audit linkage, policy summary, tool outcomes, and touched files. Add `--evidence-path` to override output location.
- **Evidence verification CLI:** `akmon evidence verify <path>` validates evidence schema and linked audit-chain integrity.
- **Reliability/SLO metrics:** headless run reports now include `reliability_metrics` (`tool_calls_*`, latency totals/avg/p95, `policy_denials_total`, `retries_total`, `timeouts_total`), and evidence artifacts include the same block for CI/ops consumption.
- **SLO guardrail command:** `akmon slo verify <path>` evaluates run-report/evidence reliability metrics against threshold policies (`[slo]` config defaults, threshold files, and CLI overrides) with CI-friendly non-zero exits on violations.
- **Trend regression detection:** `akmon slo trend <current-path>` compares current reliability metrics vs last-N baseline artifacts and fails on configurable degradation tolerances (`[slo.trend]` or `--config`), with structured JSON output for CI.
- **Enterprise policy profiles/packs:** built-in `dev`/`staging`/`prod` profiles, deterministic policy-pack loading, explicit merge precedence (`profile < packs < local < CLI override`), and `akmon policy show-effective` for operator introspection.

### Changed

- **Policy hardening:** dispatch-time policy checks now consistently use tool-context evaluation where tool names are known, preventing tool-rule bypass when permission class alone would allow.
- **Audit schema versioning:** each JSONL record now includes `schema_version: "audit_chain.v1"` for stable downstream parsing contracts.
- **Subagent safety defaults hardening:** nested `spawn_subagent` execution no longer injects broad pre-approved interactive allows; nested tool access is now capped by parent policy posture and fails closed when side-effect confirmations are ambiguous.
- **Configured policy assembly:** headless session policy mode now uses merged effective policy when profile/packs/local/override sources are present; no-source runs preserve prior interactive/`--yes` behavior.

### Migration notes

- **Audit consumers:** deserialize each line as `AuditChainRecord` instead of `AuditEvent`.
- **Event payload access:** read the original event via `.event` (flattened `event_kind` JSON remains present).
- **Schema validation:** expect and validate `schema_version == "audit_chain.v1"`.
- **Run report consumers:** treat `replay_metadata` as an additive JSON schema field when parsing `--output json` run summaries.
- **Evidence consumers:** parse versioned `evidence_schema_version` and validate `audit.session_final_hash` linkage to the referenced audit file.
- **Reliability consumers:** parse `reliability_metrics` as additive; provider-internal retries not surfaced by session APIs remain outside current counters.
- **SLO policy consumers:** treat `violations` and `skipped_checks` as machine-readable output (`--output json`) and use `--strict` to fail on missing metrics/insufficient sample.
- **Trend policy consumers:** use `sample_counts` and `skipped` in `akmon slo trend --output json` to separate true regressions from insufficient baseline coverage.
- **Nested automation behavior:** workflows that previously relied on implicit nested write/shell/network approvals must now use explicit parent policy configuration or perform those actions in the primary session.
- **Policy governance rollout:** teams can codify environment profiles and packs without changing permission classes; policy drift is observable via replay/evidence `policy_hash`.

- **TUI `/config` and Ctrl+S:** full-screen **settings** overlay with an **Estimates** tab to edit **`[[model_estimates]]`** for the current model (context window tokens, optional USD per 1M input/output/cache-read, note). Saves to `~/.akmon/config.toml` and reloads in-session estimates for the agent.
- **Configurable model estimates:** `[[model_estimates]]` in user config for context-window % and rough USD cost; documented in getting started and configuration reference.

### Changed

- **Cost estimate behavior:** `free_local` / Ollama-style sessions return **$0** without requiring a built-in pricing row for the model id.
- **Documentation:** clarifies that context **window %** is separate from provider **rate limits**; cost display is explicitly a rough estimate. README links TUI settings to cost transparency.

### Fixed

- **Docs:** `[[model_estimates]]` TOML examples and reference table use the correct field names (`input_per_million_usd`, etc.).

## [1.7.6] - 2026-04-09

### Added

- **`akmon config` wizard:** running `akmon config` with no subcommand starts an interactive stdin flow (default model, optional Anthropic/OpenRouter keys, Ollama URL). `akmon config --json` still requires an explicit subcommand.
- **TUI `/transcript`:** exports the current chat to `.akmon/transcript_export.md` for reading outside the alternate-screen UI.
- **TUI `/mcp`:** scrollable panel with `akmon config mcp …` recipes and configured MCP servers from `~/.akmon/config.toml`.
- **TUI `/view-plan`:** full plan content in a scrollable overlay (with **PgUp/PgDn** on audit-style overlays).

### Changed

- **TUI `/resume`:** bare `/resume` shows usage; **`/sessions`** remains the session picker (no duplicate behavior).
- **Permission dialog:** clearer labels for once vs “remember for session” (exact permission match) vs broad allow.
- **Documentation:** configuration page covers wizard behavior, scrollback limits, and env/TOML; env-vars page adds wizard vs env notes.

## [1.7.5] - 2026-04-10

### Fixed

- **TUI context usage:** context bar and `/context` percent now include cumulative cache-read tokens so usage matches provider-reported prompt pressure (for example Anthropic with heavy caching).

### Changed

- **TUI usability:** mouse capture defaults off so native mouse/trackpad text selection works without toggling; **Ctrl+M** still enables wheel scrolling.
- **TUI transcript:** inline colored diff preview for `file_edit_diff` tool results before expanding with Tab.
- **README:** restored anvil header art, passed-tests badge, “what Akmon means” footer, and clarified the live-session example wording.

## [1.7.4] - 2026-04-09

### Changed

- **Documentation rewrite:** expanded core docs depth across `README.md` and mdBook with practical, production-style guidance for usage, architecture, MCP, costs, headless automation, and contributor internals.
- **Operational guides:** added stronger troubleshooting and common-mistakes sections across comparison, security, git, semantic search, interactive mode, planning modes, and capabilities reference.

## [1.7.3] - 2026-04-09

### Fixed

- **Rate-limit handling:** avoid re-entering the outer session loop after provider-level `RateLimited`, including summarization paths, so exhausted retries surface cleanly.
- **Retry UX consistency:** preserve provider-owned Anthropic retry countdown semantics and prevent session-level swallowing of terminal rate-limit errors.
- **TUI usability:** added `/copy` to copy the latest assistant response to clipboard (with `.akmon/last_response.txt` fallback) and allowed `Shift+drag` native terminal selection passthrough.
- **Ollama resiliency:** added model-size-aware stream idle timeouts and aggressive context trimming for local models with an explicit status hint.
- **Session restore accounting:** resume now restores persisted cumulative token totals instead of resetting counters.

## [1.7.2] - 2026-04-09

### Changed

- **Token efficiency:** reduced global system prompt verbosity and removed redundant prompt sections to lower per-turn context cost.
- **Tool reference:** replaced long tool reference content with concise, high-signal descriptions to reduce recurring token overhead.
- **TUI:** added `/context` command to show context-window usage, estimated breakdown, and compact headroom.

### Fixed

- **Prompt assembly:** removed stale `OUTPUT_BREVITY` export and aligned tests with token-efficiency targets.
- **Context UX state:** track `AKMON.md` and specs presence in TUI app state for context diagnostics.

## [1.7.1] - 2026-04-09

### Fixed

- **Todo persistence across `-c` / `--continue`:** todo storage is now project-scoped at `.akmon/todos/current.json` instead of session-id filenames, so active tasks survive resumed sessions.
- **Todo prompt injection:** active task loading now reads the project-level todo file and no longer depends on `session_id`.
- **Todo lifecycle cleanup:** when all tasks are completed, `current.json` is removed automatically to avoid stale completed-only todo context.

## [1.7.0] - 2026-04-08

### Added

- **Documentation:** tutorials (step-by-step for Rust, Go, Python Flask/FastAPI, Elixir), multi-agent/automation patterns, architecture trade-offs; **capabilities** reference page; new examples for Flask/FastAPI and Elixir/Phoenix.
- **Site:** landing page refresh (live demo preview, community links) and book cross-links.

### Changed

- **License:** Apache-2.0 **only** (MIT option removed). Full text in repository `LICENSE`.
- **Provider resolution:** `LlmConnectConfig::resolve()` returns explicit `ProviderError` when a backend cannot be used (for example Claude-family models without API keys) instead of falling through to an unintended provider.
- **CLI:** with `--output json`, early configuration errors emit JSON on stdout for consistent automation parsing.

## [1.6.0] - 2026-04-08

### Added

- **Anthropic prompt caching**: multi-block system prompts with `cache_control`, tool-definition cache marker, and conversation cache hints; footer and cost logic surface cache read tokens.
- **TUI**: OSC 8 URL linkification in transcript text; `[display] theme = "light"` for readable body text on light terminals; status bar shows `tokens` / optional green `cache` with comma grouping.
- **Ollama**: loading-hint status messages while waiting for the first stream bytes; first-token timeouts tuned for local models.
- **Permissions**: session allowlist, allow-all-writes, and shell-prefix rules with labeled dialog options (`y` / `s` / `p` / `r` / `n`).
- **Exit summary**: ANSI-formatted session summary on stdout after the TUI closes.
- **`StreamEvent::StatusHint`**: propagated to `AgentEvent::StatusInfo` for provider UX hooks.

### Changed

- Provider label in the TUI follows confirmed backend after the first successful API response (`ProviderConfirmed`).
- Local models: optional reduced tool set for Ollama to cut prompt size.

## [1.5.1] - 2026-04-06

### Fixed

- **GitHub Releases** now ship prebuilt `akmon-darwin-arm64`, `akmon-darwin-x86_64`, and `akmon-linux-x86_64` binaries when you push a `v*` tag (the workflow previously created an empty release).
- **TUI compose box**: bracketed paste support, up to **512 KiB** of input, and no arbitrary **6-line** cap — large prompts and multi-line paste no longer truncate or break submission.
- **Project layout**: creating `.akmon/plans`, `.akmon/audit`, and `.akmon/specs` when launching the TUI or headless `--task` (skips seeding when the sandbox root is your home directory without a git repo, so global `~/.akmon` config is not confused with a project workspace).
- **Plan mode**: if writing `.akmon/plans/*.md` fails, the TUI now shows the error instead of failing silently.

### Added

- **Project intelligence layer** (`akmon-core::lang_profile`): language profiles (Rust, Python, TypeScript, JavaScript, Go, Java, C#, Elixir, Ruby, Swift, Kotlin, Dart/Flutter, C++, Zig), 40+ framework profiles (web, mobile, data, CLI/TUI, API specs), database and data-tool heuristics, architecture hints, and a capped (4000-byte) formatted block for prompts.
- Detection from manifests and bounded scans: `detect_language`, `detect_frameworks`, `detect_databases`, `detect_data_tools`, `detect_architecture_hints`, plus `build_project_profile` / `format_project_intelligence_for_root`.
- **Context injection**: the intelligence block is appended to `akmon init` project context and to the agent system prompt in `akmon-query` (normal and plan mode), before the tool reference.
- **TUI polish (Gemini-style)**: two-line status bar (short cwd, model, provider; session id, tokens, cache, estimated USD, step), optional context row for files touched this session, first-session and missing-`AKMON.md` welcome hints, plaintext exit summary after quit, `$EDITOR` breakout for `/edit-plan` and `/update-context`, and plan-save system lines with `/implement` / `/edit-plan` / `/view-plan`. Idle **Ctrl+C** exits the same way as **Ctrl+D** / `/exit`.

## [1.5.0] - 2026-04-06

### Added

- `akmon import`: read context files from Claude Code (`CLAUDE.md`), Cursor, Codex (`AGENTS.md`), Gemini CLI, Kiro, Windsurf, GitHub Copilot, Cline, Aider, and synthesize into `AKMON.md` using the configured model.
- `akmon export`: write `AKMON.md` content to any tool format — `claude-code`, `codex`, `cursor`, `gemini`, `kiro`, `copilot`, `windsurf`, `cline` (`--all` or `--tool <name>`).
- `/import` and `/export` TUI slash commands.
- Welcome screen detects existing tool context files and suggests `/import`.
- `akmon init` detects and offers to import existing context files.

## [1.4.0] - 2026-04-06

### Added

- Plan mode (`--plan` flag, `/plan` in TUI): read-only analysis that produces a written plan before any code is written. Write/edit/shell/git/MCP tools are not registered in plan mode.
- Architect mode (`--architect`, `--planner-model`, `[architect]` in `~/.akmon/config.toml`): two-phase workflow—planner model produces a plan, main model implements. Plan is saved under `.akmon/plans/`.
- Spec workflow (`akmon spec`): three-phase documents under `.akmon/specs/<feature>/` (`requirements.md` → `design.md` → `tasks.md`) plus `implement` for one unchecked task at a time (re-spawns the agent with forwarded CLI flags).
- TUI slash commands: `/plan`, `/implement`, `/architect`, `/spec`, `/update-context` (open `AKMON.md` in `$EDITOR` and reload).
- Improved `AKMON.md` generation template: Product, Architecture, Conventions, **Current sprint**, and Done sections for better steering across sessions.

### Changed

- MSRV raised to **1.88** (required by the `fastembed` dependency chain: `ort`, ICU crates).

## [1.3.0] - 2026-04-06

### Added

**TUI interactive mode**

- Full terminal UI with ratatui
- Streaming tokens rendered in place
- Tool call cards with expand/collapse
- Slash commands: `/help` `/clear` `/new` `/sessions` `/resume` `/model` `/mcp` `/index` `/audit` `/cost` `/exit`
- Session persistence and resume
- Syntax highlighted code blocks
- Pixel art Akmon anvil welcome screen
- Mouse click cursor positioning in input field
- `/model` picker showing installed Ollama models and Anthropic models
- `/mcp` panel with connection health
- Interrupt with Ctrl+C

**Project initialization**

- `akmon init`: detect project type and generate AKMON.md
- `akmon new`: scaffold new projects (Rust, Node, Python, Go)
- Sandbox works in non-git directories
- `/init` and `/new` slash commands in TUI

**GitTool**

- Native git status, diff, log, add, commit, branch, stash, show, restore as typed JSON outputs
- Auto-registered in git repos
- `--auto-commit` flag: each file edit becomes a reversible commit

**Config CLI**

- `~/.akmon/config.toml`: single TOML config file for all settings
- `akmon config model`: get/set/list/test
- `akmon config key`: manage API keys
- `akmon config mcp`: add/remove/enable/disable/test MCP servers
- `akmon config show`/`edit`/`reset`/`path`
- `--json` flag on all config commands

### Changed

- Project context now prioritizes `semantic_search` before `search` and `list_directory` for conceptual queries — dramatically reduces token usage per task
- Default Anthropic model: `claude-haiku-4-5-20251001`
- Sandbox allows cwd as root when no git repository found

### Performance

- `semantic_search` called first for conceptual queries: ~60% fewer tool calls per exploration task

## [1.2.0] - 2026-04-06

### Added

- Parallel tool execution: concurrent independent tool calls, results in original request order
- Anthropic prompt caching: ~93% token reduction on system context after first call (requires dated snapshot ID)
- Semantic repo indexing (`--index`): BGESmallENV15 embeddings, persisted to `.akmon/index.bin`
- SemanticSearchTool: natural language code search across the project
- `.gitignore`-aware indexer: respects existing ignore rules, skips `target/`, lock files, binaries automatically
- `.akmonignore` support for project-specific exclusions
- `max_files` cap (default 500) with clear warning message
- Progress reporting during index build
- `tool_reference.txt`: detailed tool documentation in system context
- `--yes-web` flag and `AutoApproveReadsAndFetch` policy mode

### Changed

- Default Anthropic model: `claude-haiku-4-5-20251001`
- fastembed upgraded to v5
- Index loads synchronously when `.akmon/index.bin` exists
- Indexer replaced walkdir with `ignore` crate for `.gitignore` support

### Performance

- Parallel tools: ~50% faster on multi-file tasks
- Prompt caching: ~93% system context cost reduction
- Index build: ~100x fewer files indexed due to `.gitignore` respect

### Fixed

- Index thread no longer dropped before save completes
- Indexer no longer scans generated files, lock files, and binaries

## [1.1.0] - 2026-04-05

### Added

- SearchTool: search files with regex, file pattern filter, context lines
- EditTool: surgical string replacement in files, exact match required
- PatchTool: apply unified diffs to one or more files
- Context summarization: automatic compression when approaching context window limit
- WebFetchTool: fetch public URLs with SSRF protection, opt-in via `--web-fetch`
- MCP client: connect to MCP servers via `--mcp-server`, auto-discover tools
- `--yes-web` flag: auto-approve web fetch (SSRF always enforced)
- AutoApproveReadsAndFetch policy mode

### Changed

- Rust edition updated to 2024
- MSRV set to 1.85
- Default Anthropic model updated to claude-haiku-4-5

### Security

- SSRF protection on all web fetch requests blocks localhost, RFC1918, link-local, and cloud metadata endpoints
- Web fetch opt-in by default

## [1.0.0] - 2026-04-05

### What Akmon is

Akmon is a local-first, trust-first Rust AI coding agent. It runs as a single binary with no runtime dependencies, works fully offline with Ollama, and connects to the Anthropic API for frontier model access. Every action is audited.

### Features in v1.0.0

**Two model backends**

- Ollama — local models, fully offline, no data leaves the machine
- Anthropic — Claude models via API (use dated snapshot ids for stable caching)
- Local backend preferred by default, explicit confirmation required before any remote API call

**Three file tools**

- list_directory — explore project structure safely
- read_file — read UTF-8 text files
- write_file — atomic writes with no partial file states

**Shell tool with allowlist**

- Only commands matching explicit glob patterns are permitted
- Shell metacharacters always rejected
- Never auto-approved, always confirmed
- Configurable timeout and output limit

**Policy engine**

- Three modes: DenyAll, Interactive, AutoApproveReads
- Every permission decision logged to the audit trail
- No bypass path exists

**Sandbox**

- Git root auto-detected as boundary
- All paths canonicalized before boundary check
- Symlinks resolved before check
- Path traversal attempts rejected with typed error

**Audit log**

- JSONL file per session in `.akmon/audit/`
- Every tool dispatch, policy decision, and agent event recorded
- Machine-readable, linkable to JSON output via `session_id`

**Project memory**

- Optional `AKMON.md` at project root
- Loaded as system context at session start
- Never written without explicit user approval
- Plain markdown, version-controllable

**Output modes**

- `text`: streaming tokens to terminal
- `json`: single RunReport object on stdout for CI and scripting

**Single binary**

- `cargo build --release` produces one ~5.4MB binary
- No runtime, no installer, no dependencies
- Rust 2024 edition, MSRV 1.85

### Security properties

- Secrets stored as `Secret<T>` — zeroized on drop, never in logs
- File contents isolated in prompts as data, never as instructions
- Prompt injection mitigated by structural delimiters
- API keys never appear in audit log or debug output

### Known limitations

- No TUI interactive mode — use `--task` for all sessions
- No Candle inference backend — local models require Ollama
- No Anthropic prompt caching — `AKMON.md` tokens consumed each turn
- Shell tool output interpreted by model, numeric results may be approximate

### CLI quick reference

```bash
# Local model
akmon --yes --task "describe this codebase"

# Anthropic
export ANTHROPIC_API_KEY=your_key
akmon --yes \
  --model claude-haiku-4-5-20251001 \
  --task "describe this codebase"

# With shell tool
akmon --yes \
  --shell-allow 'cargo test *' \
  --shell-allow 'git *' \
  --task "run the tests and summarize"

# CI / scripting
akmon --yes --output json \
  --task "..." | jq .result
```

### What is next (v1.1 targets)

- TUI interactive session
- Anthropic prompt caching for `AKMON.md`
- Candle pure-Rust inference backend
- Web fetch tool with SSRF protection
- Semantic repo indexing (RAG)
- Published crates.io release
