# TrustGuard for Windsurf

AI firewall for [Windsurf](https://windsurf.com) — now **Devin Desktop** — on
both of its agents: **Devin Local** (current) and **Cascade** (through July
2026). One org collector, MDM-deployed: every developer is protected without a
NeuralTrust account.

Same model as the [Claude Code](https://github.com/NeuralTrust/trustguard-claude-code-plugin),
[Codex](https://github.com/NeuralTrust/trustguard-codex-plugin) and
[Gemini CLI](https://github.com/NeuralTrust/trustguard-gemini-cli-plugin)
integrations: the agent's hooks call `trustguard-windsurf`, which maps each
event to TrustGuard `POST /v1/evaluate` and answers in that host's contract.

One binary serves both hosts. It tells them apart by the event field the
payload carries — `hook_event_name` is Devin Local, `agent_action_name` is
Cascade — so a single install covers a fleet mid-migration.

## The Devin Local hook contract

Devin Local shares the [Devin CLI hook
contract](https://docs.devin.ai/cli/extensibility/hooks/overview): the event
arrives as JSON on stdin keyed by `hook_event_name`, and the hook answers with
JSON on stdout or an exit code.

| Answer | Effect |
|---|---|
| `{"decision":"block","reason":"…"}` on stdout | The action is blocked and the reason reaches the agent |
| `hookSpecificOutput.additionalContext` | Text injected into the agent's context (allowed with a notice) |
| exit `2` | The action is blocked, reason read from stderr |
| exit `0`, no output | The action proceeds |

Both block routes are documented and `devin_block_mode` selects between them
(`json` by default, `exit2` for the Cascade-style route) so a deployment can
switch without a rebuild.

Unlike Cascade, Devin Local **does** prompt the developer for approval, has a
`PermissionRequest` event carrying `tool_name` and `tool_input`, and lets a
`PreToolUse` hook rewrite the call through `hookSpecificOutput.updatedInput`.
None of the three is used yet: an **Ask** verdict still blocks by default
(`ask_action`) and a **Transform** verdict (a mask) is always denied.
Mapping *ask* onto the real approval prompt, and *transform* onto
`updatedInput`, is the obvious next step now that both are
confirmed to exist (see [`docs/devin-spike.md`](./docs/devin-spike.md)).

## The Cascade hook contract

Cascade runs each hook command through `bash -c` (macOS, Linux) or
`powershell -Command` (Windows), writes the event as JSON on stdin, and reads
the verdict from the exit code:

| Exit code | Pre-hook | Post-hook |
|---|---|---|
| `0` | The action proceeds | Nothing happens |
| `2` | The action is **blocked**; the agent reads the reason on stderr | The action already ran; the agent still reads stderr |
| other | The action proceeds | Nothing happens |

There is no approval prompt and no input rewriting, so a TrustGuard **Ask**
verdict blocks by default (`ask_action`) and a **Transform** verdict (a mask)
is always denied for prompts and tool calls. A tool result cannot be replaced,
so a masked result is flagged as untrusted on stderr instead. Responses (`post_cascade_response`, Devin `Stop`) are only logged.

## What the developer and the agent see

A block or an ask carries the reason TrustGuard gives: `evidence.reason` of the
first finding that decided and has one, as one line of at most 1 KiB. It can
name the Control or the asset that blocked. Without a reason the text is
generic. Self-hosted TrustGuard older than v0.51.1 does not mark the controls
that did not run, so their internal code can show as the reason.

| Verdict | Text | Without a reason |
|---|---|---|
| Block | `TrustGuard blocked this action: <reason>` | `TrustGuard blocked this action` |
| Ask, `ask_action: deny` | `A TrustGuard policy requires approval for this action, and Cascade has no approval prompt, so it was blocked: <reason>` | The same text up to `blocked` |
| Ask, `ask_action: allow` | `TrustGuard would ask for approval: <reason>` | `TrustGuard would ask for approval` |
| Block or denied ask on a tool result | `TrustGuard flagged this tool result: <reason>`, then the advice to treat it as untrusted | `TrustGuard flagged this tool result.`, then the same advice |

On Cascade a block goes to stderr and a notice to stdout. On Devin Local a
block is the `reason` and the `additionalContext`, or stderr with
`devin_block_mode: exit2`, and a notice is the `additionalContext`. Masks and
report-only findings name the detection instead of a reason.

## Install

### Pilot

The installer needs nothing but what the OS ships: no Python, no make, no Go.
It is the binary's own `install` subcommand, started through the bootstrap for
your OS, so it behaves the same on macOS, Linux and Windows. Get the
bootstraps from this repository (a clone, or the source archive of a release
tag) and run:

```bash
# macOS / Linux
curl -fsSL https://github.com/NeuralTrust/trustguard-windsurf-plugin/archive/refs/tags/vX.Y.Z.tar.gz | tar -xz
sh trustguard-windsurf-plugin-X.Y.Z/hooks/trustguard-hook.sh install
```

```powershell
# Windows (PowerShell)
Invoke-WebRequest -UseBasicParsing -OutFile tg.zip https://github.com/NeuralTrust/trustguard-windsurf-plugin/archive/refs/tags/vX.Y.Z.zip
Expand-Archive tg.zip .
powershell -NoProfile -ExecutionPolicy Bypass -File trustguard-windsurf-plugin-X.Y.Z\hooks\trustguard-hook.ps1 -Install
```

The installer:

1. uses `trustguard-windsurf` from the PATH or `~/.trustguard/bin` when present,
   otherwise downloads the release pinned in the bootstrap for this OS/arch
   and verifies its SHA-256;
2. copies both bootstraps to `~/.trustguard/windsurf-hooks/`;
3. merges absolute-path entries into the host's user-level config —
   `~/.config/devin/config.json` for Devin Local, `~/.codeium/windsurf/hooks.json`
   for Cascade.

The merge only ever adds, replaces or removes TrustGuard entries: the
developer's own hooks, other vendors' hooks and unrelated keys keep their
values and their order. Re-running it changes nothing. A config that is not
valid JSON, or not in the expected shape, is never rewritten: the installer
names the file, exits `3` and writes nothing.

| POSIX (`trustguard-hook.sh install`) | Windows (`trustguard-hook.ps1 -Install`) | Effect |
|---|---|---|
| `--host devin\|cascade\|both` | `-AgentHost devin\|cascade\|both` | Host to wire (default `devin`) |
| `--devin-config PATH` | `-DevinConfig PATH` | Devin Local user config |
| `--cascade-config PATH` | `-CascadeConfig PATH` | Cascade `hooks.json` |
| `--project DIR` | `-Project DIR` | Also wire `DIR/.devin/hooks.v1.json` (Devin Local, project level) |
| `--hooks-dir DIR` | `-HooksDir DIR` | Where the bootstraps live (default `~/.trustguard/windsurf-hooks`) |
| `--install-binary` | `-InstallBinary` | Copy the binary to `~/.trustguard/bin/trustguard-windsurf` |
| `--quiet` | `-Quiet` | Print errors and warnings only |

`uninstall` / `-Uninstall` takes the same options and removes only the
TrustGuard entries, dropping events left empty; `--purge` / `-Purge` also
deletes the bootstraps and the `trustguard-windsurf` binaries. With the binary
already on disk, `trustguard-windsurf install|uninstall` does the same directly
(`trustguard-windsurf install --help`).

The host defaults to `devin`. **Devin Local loads the Cascade `hooks.json` as
well**, so `--host both` makes it evaluate every event twice; use it only for a
fleet where some machines still run Cascade and the duplicate evaluation is
accepted. `--host cascade` is for those machines alone.

Then write `~/.trustguard/windsurf.json` (`chmod 600`) and reload Windsurf:

```json
{
  "data_url": "https://<trustguard-data-plane>",
  "api_key": "tgk_…",
  "fail_mode": "closed"
}
```

From a clone with Go installed, `make install-hooks` (bootstraps + configs,
binary downloaded on the first event), `make install-local` (same, with a local
build of the binary) and `make uninstall-local` are developer shortcuts around
the same installer; `HOST=…` selects the host. `scripts/install-hooks.py` is a
developer convenience kept in step with it, not a supported install path.

### Enterprise (MDM)

1. Install the bootstraps under a fixed directory readable by every user, e.g.
   `/Library/Application Support/TrustGuard/windsurf-hooks/` (macOS),
   `/opt/trustguard/windsurf-hooks/` (Linux) or
   `%ProgramData%\TrustGuard\windsurf-hooks\` (Windows). Optionally ship the
   release binary too (verify it against `SHA256SUMS`) and put
   `trustguard-windsurf` on the PATH; otherwise each user's bootstrap
   downloads the pinned, checksum-verified release into `~/.trustguard/bin`.
2. Drop a managed config with the org Windsurf collector key:
   - macOS: `/Library/Application Support/TrustGuard/windsurf.json`
   - Linux: `/etc/trustguard/windsurf.json`
   - Windows: `%ProgramData%\TrustGuard\windsurf.json`
3. Wire the hooks **per user**. Devin Local reads no system-level hooks file
   (see the note below), so the merge has to run in every user's own context —
   an MDM script run as the logged-in user, or a login item. Running it as
   root or SYSTEM would wire that account's profile instead. Point
   `--hooks-dir` at the shared directory so nothing is copied:

   ```bash
   # macOS / Linux, as the user
   sh "/Library/Application Support/TrustGuard/windsurf-hooks/trustguard-hook.sh" install \
     --hooks-dir "/Library/Application Support/TrustGuard/windsurf-hooks" --quiet
   ```

   ```powershell
   # Windows, as the user
   powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass `
     -File "$env:ProgramData\TrustGuard\windsurf-hooks\trustguard-hook.ps1" `
     -Install -HooksDir "$env:ProgramData\TrustGuard\windsurf-hooks" -Quiet
   ```

   The installer never prompts and is safe to re-apply on every check-in or
   login: when the configs already carry the current entries nothing is
   written, and a user who removed the hooks gets them back. Exit codes:
   `0` done (also when nothing changed), `1` failed (I/O, download, missing
   bootstrap — retry), `2` invalid arguments, `3` a user config is malformed
   and was left untouched (needs a human). Remove with `uninstall` /
   `-Uninstall` and the same options.

   For a Cascade-only fleet, the system-level files below work without a
   per-user step: see [`docs/enterprise-hooks.json`](./docs/enterprise-hooks.json)
   (Devin Local's shape is in
   [`docs/enterprise-hooks-devin.json`](./docs/enterprise-hooks-devin.json)).

   The Cascade system-level paths are:
   - macOS: `/Library/Application Support/Devin/hooks.json`
   - Linux: `/etc/devin/hooks.json`
   - Windows: `C:\ProgramData\Devin\hooks.json`

   Pre-rebrand installs read the same file under `Windsurf` instead of `Devin`
   (`/Library/Application Support/Windsurf/`, `/etc/windsurf/`,
   `C:\ProgramData\Windsurf\`); Devin Desktop reads both during the transition.

   > **No system-level hooks on Devin Local.** Neither
   > `/Library/Application Support/Devin/hooks.json` nor `hooks.v1.json` is
   > read by Devin Local; only the project-level (`.devin/`) and user-level
   > (`~/.config/devin/config.json`) paths work, and Devin Local also reads
   > the Cascade `~/.codeium/windsurf/hooks.json`. All of them sit in the
   > developer's home directory, so **hooks on Devin Local can be removed
   > without administrator rights**. Verified on Devin CLI v3000.11.234, see
   > [`docs/devin-spike.md`](./docs/devin-spike.md). Wire the user config per
   > account with the installer (step 3), re-apply it on every MDM check-in,
   > and monitor coverage from Activity rather than relying on the hooks being
   > undisableable; the paths above still apply to Cascade.

With a managed `api_key` (or `broker`) present, `api_key`, `data_url`,
`fail_mode` and `broker` cannot be overridden from the user file or the
environment.

### With the TrustSensor endpoint agent

Where the TrustSensor endpoint agent runs, the hook evaluates through its
local broker (`/var/run/trustsensor/broker.sock` on macOS,
`/run/trustsensor/broker.sock` on Linux, `\\.\pipe\TrustSensor.Broker` on
Windows) before anything else, as hook `windsurf` for Cascade and `devin` for
Devin Local. The agent authenticates the device to TrustGuard and states who
ran the hook (the MDM email of the OS account), so the device needs no `tgk_…`
key.

| The broker | The hook |
| --- | --- |
| Serves the hook | Uses TrustGuard's answer; a TrustGuard error applies `fail_mode` |
| Is absent, or answers `not_configured` | Evaluates with `api_key` as before; without one, allows |
| Answers `unavailable` | Applies `fail_mode` (it does not fall back to the key) |

The hook uses the socket only if root owns it and its directory; on Windows,
only a pipe the system owns. `"broker": "off"` (or `TRUSTGUARD_BROKER=off`)
always uses the key. A `broker` setting in the managed file locks it, as
`api_key` does, so a fleet where every device runs the agent can ship
`{"broker": "auto", "fail_mode": "closed"}` without a key. Agent side:
TrustSensor `docs/broker.md`.

## Event → evaluation mapping (Devin Local)

Devin Local sends one `PreToolUse`/`PostToolUse` event for every tool and names
the tool in `tool_name`; the binary routes it to the matching check. The
registered matcher is empty on purpose, so a tool name the binary does not know
yet still reaches it rather than silently escaping coverage.

| Devin event | `tool_name` | TrustGuard protocol | Direction |
|---|---|---|---|
| `UserPromptSubmit` | — | `llm` | input |
| `PreToolUse` | `exec`, `get_output`, `write_to_process`, `kill_shell` | `mcp` tools/call | input |
| `PreToolUse` | `write`, `edit`, `apply_patch`, `notebook_edit` | `mcp` tools/call | input |
| `PreToolUse` | `read`, `grep`, `glob`, `notebook_read` | `mcp` tools/call | input |
| `PreToolUse` | `webfetch` | `mcp` tools/call | input |
| `PreToolUse` | `mcp__<server>__<tool>` | `mcp` tools/call | input |
| `PostToolUse` | any of the above | `mcp` result | output |
| `Stop` | — | `llm` (the assistant response) | output |

Shell commands travel as `tools/call` like every other tool: as plain input
TrustGuard would score a command as a user prompt (jailbreak, toxicity,
moderation) rather than as tool arguments (ENG-1620).

`session_id` is Devin's own; `prompt_id` and every other field travel in
`attributes.devin`. `attributes.tool` carries the tool name, its category and,
for shell calls, the command line. `consumer_id` is still set per device or per
user through MDM.

`read`, `grep`, `edit`, `exec` and `webfetch` were captured from a live Devin
Local session and route correctly. The rest of the table comes from the Devin
CLI documentation, which warns that the set varies by CLI mode, model and
enabled integrations. Every name lives in one table (`devinToolCategories` in
`cli/hook_devin.go`) and nowhere else, so a later capture is applied in a single
place — see [`docs/devin-spike.md`](./docs/devin-spike.md) for the procedure.
A name the table does not know is still evaluated, as a generic tool call.

### The assistant response

Cascade's `post_cascade_response` carried the agent's response text. The Devin
event reference lists only `stop_hook_active` for `Stop`, but the payload Devin
Local actually sends also carries `last_assistant_message` with the full
response, so the same coverage is kept: the response is evaluated as `llm`
output.

It is recorded, never blocked. The turn is over by then, so a block would not
retract what the developer has already read — and on `Stop` a block tells Devin
to keep working, which loops when the condition cannot be satisfied. This
mirrors what `post_cascade_response` did on Cascade.

The field is not in the published reference, so a Devin release could rename it.
If that happens the hook stops evaluating rather than misbehaving, and
[`docs/devin-spike.md`](./docs/devin-spike.md) re-captures the payload.

## Event → evaluation mapping (Cascade)

| Cascade event | TrustGuard protocol | Direction | Verdict |
|---|---|---|---|
| `pre_user_prompt` | `llm` | input | Block with exit 2 |
| `pre_run_command` | `all`, `{ "input": "<command>" }` | input | Block with exit 2. `tool.name` is `run_command`, `tool.command` the command line |
| `pre_mcp_tool_use` | `mcp` tools/call | input | Block with exit 2. `attributes.mcp.server` names the server |
| `pre_write_code` | `mcp` tools/call `write_code` with `file_path` and `edits` | input | Block with exit 2 |
| `pre_read_code` | `mcp` tools/call `read_code` with `file_path` | input | Block with exit 2 |
| `post_mcp_tool_use` | `mcp` result, as its content blocks when it is a plain MCP text result | output | Cannot undo the call. On a block the agent is told to treat the result as untrusted |
| `post_cascade_response` | `llm` | output | Recorded in Activity only (asynchronous hook) |

`post_run_command` carries no command output, so it is not evaluated.

`session_id` is Cascade's `trajectory_id`; `attributes.model.name` is its
`model_name`; the rest of the hook payload travels in `attributes.windsurf`.
Cascade does not put the user in the payload: set `consumer_id` per device or
per user through MDM for attribution.

## Configuration

`~/.trustguard/windsurf.json` (or `TRUSTGUARD_WINDSURF_CONFIG`), environment
variables winning unless managed mode locks the field:

| Field | Env | Default | Meaning |
|---|---|---|---|
| `data_url` | `TRUSTGUARD_DATA_URL` | `http://localhost:8081` | TrustGuard data-plane base URL |
| `api_key` | `TRUSTGUARD_API_KEY` | — | Collector API key (`tgk_…`). Without it, and without a TrustSensor broker serving the hook, every event is allowed |
| `fail_mode` | `TRUSTGUARD_FAIL_MODE` | `open` | `open` allows, `closed` blocks when TrustGuard is unreachable and while the binary is still downloading |
| `ask_action` | `TRUSTGUARD_ASK_ACTION` | `deny` | What an `ask` verdict does: `deny` or `allow` with a notice |
| `transform_action` | `TRUSTGUARD_TRANSFORM_ACTION` | _(ignored)_ | Accepted so existing config files load; a mask is denied whatever the value |
| `report_notice` | — | `true` | Print report-only findings; Cascade shows them with `show_output` |
| `timeout_ms` | `TRUSTGUARD_TIMEOUT_MS` | `5000` | Per-call evaluate timeout |
| `max_content_bytes` | — | `262144` | Tool result and response bytes sent to the guard |
| `consumer_id` | `TRUSTGUARD_CONSUMER_ID` | — | Sent as `consumer_id` |
| `devin_block_mode` | `TRUSTGUARD_DEVIN_BLOCK_MODE` | `json` | How Devin Local is told to block: `json` (stdout decision) or `exit2` |
| `events` | — | all on | Disable events, e.g. `{"pre_read_code": false}`. Cascade event names keep working on Devin Local: `pre_read_code` disables `PreToolUse` for read tools, and so on |
| `broker` | `TRUSTGUARD_BROKER` | `auto` | `auto` evaluates through the TrustSensor agent's broker where it serves the hook; `off` always uses `api_key` |
| `broker_endpoint` | `TRUSTGUARD_BROKER_ENDPOINT` | the agent's socket or pipe | Replaces the broker's endpoint (tests) |

## Repository layout

| Path | Role |
|---|---|
| [`hooks/`](./hooks/) | Bootstraps: `trustguard-hook.sh` (bash) and `trustguard-hook.ps1` (PowerShell); also the installer entry point (`install` / `-Install`) |
| [`cli/`](./cli/) | `trustguard-windsurf` binary (Go, stdlib-only): the hook runtime and the `install`/`uninstall` installer |
| [`scripts/`](./scripts/) | Release plumbing, and `install-hooks.py` (developer convenience, superseded by `trustguard-windsurf install`) |
| [`docs/`](./docs/) | Enterprise system-level hook config examples per host, and the Devin Local verification spike |
| [`.github/workflows/`](./.github/workflows/) | CI + the release state machine that pins and publishes the platform binaries |

```bash
make build            # ./bin/trustguard-windsurf
make test             # go test -race ./cli/ + bootstrap and installer tests
make install-hooks    # bootstraps + user-level configs, via trustguard-windsurf install
make uninstall-local  # remove the TrustGuard entries, bootstraps and binaries
make dist VERSION=0.1.0
```

## Branching strategy

Branch from `main` and open pull requests against `main`. The
[Dev release workflow](.github/workflows/dev-release.yml) updates `dev`
after verifying a pilot build. Never target `dev` with a pull request or
merge it back into `main`. To ship a stable build, review the changes
since the pilot and merge the separate `release/vX.Y.Z` PR into `main`.

## Releasing the binary

`main` requires a pull request, so the **Release** workflow never writes to it.
On every push it compares the version in `cli/main.go` with the `v*` tags:

| State of `main` | Action |
|---|---|
| Pinned version is already tagged | **prepare** — bump the patch, build, pin the new checksums and push the `release/vX.Y.Z` branch |
| Pinned version has no tag | **publish** — rebuild, verify the pins still match, tag and publish the GitHub Release |

Merge your work, open the release pull request from the link the run summary
leaves, then merge it. The first push finds `0.1.0` with empty checksums, so the
publish job pushes `release/v0.1.0` with the real ones; merging that publishes
`v0.1.0`.

## Signed Dev builds

Each eligible push to `main` builds `vX.Y.Z-dev.N` for the next stable
version. The workflow skips stable release merges and changes confined to
Markdown, `docs/` or `.github/`. To rebuild, select **Actions → Dev release →
Run workflow** on `main` after any pending stable release has been tagged.

The workflow uses the Go version pinned in the stable release workflow.
It signs `SHA256SUMS`, publishes a prerelease with Latest disabled and
downloads the assets again. It advances `dev` only if all files match,
the tag identifies the candidate and `main` still points to the tested
source. Run `make test-dev-release` to check release planning and packaging.

### Verify a pilot build

1. Select the `vX.Y.Z-dev.N` tag pointing at the current `dev` commit.
   A more recent prerelease may have failed verification.
2. Download all release assets into an empty directory. Verify the signature
   with an independently pinned copy of the [Dev public key](docs/dev-signing.pub),
   then check the files.

   ```sh
   openssl dgst -sha256 -verify /path/to/dev-signing.pub -signature SHA256SUMS.sig SHA256SUMS &&
     shasum -a 256 -c SHA256SUMS
   ```

3. Confirm the signed list covers six binaries, `*_plugin.tar.gz` and
   `*_build.json`. The archive contains the macOS launcher, the four
   Devin Local hook registrations in `managed/macos/hooks.json` and the
   license. Match `version` and `commit` in the build metadata to the selected
   tag and `dev` commit. The `source` field identifies the commit on `main`.
4. When testing the build in Devin Local, check that each TrustGuard hook
   appears once and uses the launcher for the verified version.

### Key rotation and rollback

Restrict the `dev-release` environment to `main` and store the matching
private key as `DEV_SIGNING_KEY` there. To rotate it, pause the workflow,
distribute the new public key, update the checked-in key and environment
secret, then run a manual build. Keep the previous public key for rollback.

If publication fails, rerun from current `main`. Each pushed tag reserves
its number. To roll back, pause updates and pin the hook definitions,
launcher and binary together to a previously verified tag and commit.

## Verify

Devin Local:

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"exec","tool_input":{"command":"echo hi"}}' \
  | ./bin/trustguard-windsurf hook
```

No output means allow; `{"decision":"block","reason":"…"}` means block.

Cascade:

```bash
echo '{"agent_action_name":"pre_run_command","trajectory_id":"t1","tool_info":{"command_line":"echo hi"}}' \
  | ./bin/trustguard-windsurf hook; echo "exit=$?"
```

`exit=0` means allow; `exit=2` with a reason on stderr means block.

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
