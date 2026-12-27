## Storage protection (2.0.0-preview.1)

Decisions are unit-tested (`make test`); the live rows are in `docs/release/2.0.0-preview.1.md` (smoke check `scripts/test/smoke-2.0.sh`). What follows is what remains open.

### G1: shapes that lose lineage

| Shape | Decision |
|---|---|
| `launchctl submit`, `nohup` after the parent exits, `setsid`, double fork | Indeterminate, denied |
| `tmux new -d`, `screen -dm` | Indeterminate, denied (also when **you** start one: the server runs under launchd) |
| `at`, `cron`, a LaunchAgent | Indeterminate, denied; writing a LaunchAgent or `at` job is itself denied to agents |
| An unsigned binary started outside a user app | Indeterminate, denied |
| A signed, notarized app started by macOS (Docker Desktop, an updater) | Verified non-agent, unless an agent ran `open`, `osascript`, `automator`, `shortcuts` or `launchctl` in the 5 seconds before |
| An agent drives Terminal, iTerm, Finder, Script Editor or VS Code by Apple Events | Agent, **for 5 seconds** after the agent's `osascript`/`open`/`automator`/`shortcuts` (the taint window) |

### The taint window's limits

- It is time-boxed: an Apple Event sent by a process the agent left running, more than 5 seconds after the trigger ran, makes a Terminal child that looks like you.
- It is keyed on the trigger executables. A program the agent compiles that sends Apple Events itself, without running `osascript`, `open`, `automator`, `shortcuts` or `launchctl`, opens no window.
- `osascript` reading a script **file** isn't parsed (only `-e` text): its shell commands are still caught by the window, not by the exec check.
- Anything a person starts in the target apps during the 5 seconds also counts as the agent's (a false stop, recorded).

### Owning tools

- Tools other than Apple's are matched by executable name under a known install folder, or by an interpreter running a script inside the tool's package. A program that can write to Homebrew's or another install folder can pose as `aws` or `gh`.
- Any tool in a group owns the group's files (`terraform` may read `~/.aws/credentials`).
- `git` owns `~/.git-credentials`, so `git diff --no-index ~/.git-credentials` reads it.
- An owning tool may print what it holds: `aws configure list` and the like aren't all in the token-printing table.

### Fail-open windows

| Window | Behaviour |
|---|---|
| Boot | Closed for third-party launches: the extension uses early boot (`NSEndpointSecurityEarlyBoot`), so macOS holds them until Kai has subscribed. Apple's own early processes are not held. |
| Extension starting, before the policy loads | Closed: the built-in set is denied to Agent and Indeterminate; health "Starting". |
| Before the extension is approved, or without Full Disk Access | **Open**: nothing is enforced; health names the gap, never "protected". |
| The extension crashed, or ES killed it for a missed deadline | **Open until macOS restarts it**; the restart and missed deadlines are recorded. |
| ES dropped events (a sequence gap) | Unknown: live sessions are marked Incomplete until acknowledged. |
| Pause Kai, `storage log` or `storage off`, a group switched off | Open by choice. Locked groups (AI logins, private keys, Kai's files) can't be switched off. |
| Kai is **Off** (Quit and Turn Off, or Uninstall) | **Open by choice**: the storage extension, the network filter and the hooks allow everything and record nothing. Only the installed app sets Off, after owner authentication; the marker is signed with the approval key, so a hand-written file is not Off. A missing app is never Off. |
| Kai's app crashed or was killed | Closed: launchd reopens it within seconds (LaunchAgent, `KeepAlive` SuccessfulExit=false) and the extensions keep enforcing meanwhile. |
| Kai's app isn't running for 30 s (reopening failed, or Kai is switched off in Login Items) | **Partly open**: every secret (`.env`, private keys, cloud, GitHub, package, browser and AI logins, shell history), Kai's files and agent settings stay denied; startup files, login items, tool settings and trust settings are recorded only until the app returns. Repair says when Login Items has Kai switched off. |
| An older build of an extension is still running after an update | That build's own rules apply; every status says so ("Updating", "Restart your Mac to finish updating", "Needs approval"), never "On". Kai asks macOS to replace it when it opens. |
| Kai's file checks are slow (a missed deadline, p99 over 5 ms or CPU over 25% for 60 s), or its app is closed | Nothing opens: every check stays on (until 2.0.0-preview.5 some checks were recorded only). The slow period is noted with its numbers. |
| An agent signals Kai's app (`kill`, `pkill Kai`) | The app reopens (SIGTERM exits non-zero, SIGKILL is a crash to launchd); protection never drops. Denying the signal itself (`ES_EVENT_TYPE_AUTH_SIGNAL`) is planned for the next preview. |
| An agent unloads Kai's LaunchAgent (`launchctl bootout`) and then kills the app | **Partly open** as "app missing" above, until the next login. Blocking that is planned for the next preview. |
| Opened from Finder while launchd can't start Kai's job (right after an update) | Kai runs outside launchd until the next login, so a crash then isn't reopened (falls to "app missing"). |

### Keychain

Endpoint Security sees files and program starts, not Keychain calls. Kai has **no** file rule on `~/Library/Keychains` (Dec 22: one broke every agent's sign-in; a unit test keeps it out). It checks only `security` commands, when they start:

- An AI agent's own login items (the ownership table in COVERAGE.md): the agent itself may read, save and delete them; another agent or an identified program is denied; a tool call naming one is denied by the hook.
- Any other item: `security find-*-password -w`/`-g` and `dump-keychain` are denied to agents ("it prints a Keychain password"). `gh` may read its own `gh:<host>` item; `gh auth token` and `gh auth status --show-token` are denied.

Gaps, by design (L2: when Kai can't tell a sign-in from misuse, it allows and records):

- A command shaped exactly like the agent's own Keychain call, run through one shell (`sh -c`) or `security -i` the hook didn't see, is allowed and recorded.
- A binary named like an agent (`claude`, `codex`) that Kai can't confirm by signature may use that agent's items; recorded.
- A program using the Keychain API directly (Codex in keyring mode, Python keyring, Electron apps) isn't seen at all; macOS's own Keychain permissions decide.
- An agent can sign and notarize with your Developer ID identity (codesign uses the key without printing it).

### Browsers' cookie and password stores

A browser's own store is open to the browser itself, identified by a **valid** code signature with its pinned developer team (Google, Brave, Microsoft, Mozilla) and its bundle: in `/Applications`, `~/Applications`, or the copy Chromium browsers run from (`/private/var/folders/…/X/<id>.code_sign_clone/…/*.app.bundle`, which is why Chrome was denied its own cookies on Dec 22). A binary named like the browser, or with a copied team ID but no valid signature, is not the browser. Gaps: the real browser started with flags that dump or export its data (for example a remote-debugging port an agent then reads) is still the browser to Kai; Arc, Vivaldi and Chromium aren't team-pinned, so any validly signed program in their bundle path counts as them.

### `.env` masking (Claude Code)

Claude Code's shell commands run through `kai-shell` → `kai-mask`, which hides `.env` values and secret-named environment variables in their output. The storage extension lets a process in the agent's tree read `.env` only when the signed `kai-mask` (Team ID KD446VDTM2, `io.github.sameehj.kai.mask`) is between it and the agent; the mark is inherited through fork and exec, and losing it means the old block. Gaps:

- A program the agent runs gets the real values and can disguise one before printing it (encode, reverse, split, compress, send it somewhere): Kai won't recognize it. Use test keys where you can.
- Values shorter than 8 characters, and plainly safe ones (booleans, numbers, localhost, environment names, values equal to `.env.example`), aren't hidden.
- Only Bash output and the Read tool are filtered; other tools' results (MCP output, web fetches) aren't rewritten in this release.
- A user's own `CLAUDE_CODE_SHELL_PREFIX` is kept; then `.env` stays blocked.
- Codex and Cursor: `.env` stays blocked; their denial doesn't include the masked contents yet.
- `kai env add` changes a real `.env` from your own Terminal; under an agent the storage extension still blocks the write.

### MCP servers you start yourself

An MCP server started by an agent is part of the agent's process tree and is treated as the agent. One you start yourself, from your own Terminal or a launch agent you wrote, is treated as **you** (Verified non-agent): it may read cloud keys and `.env` files (recorded and notified) but not an AI login.

### Not covered

- Other programs reading your cloud keys and `.env` files are recorded, not blocked.
- Kai doesn't patch vulnerable software.
- Network Wall behaviour is unchanged by this release.

## .env in every agent, and recognising agents (2.0.0-preview.3)

Added by hand for 2.0.0-preview.3 (the escape suite can't regenerate this file from an agent's shell). Decisions are unit-tested (`make test-gate`); the live rows are in `docs/release/2.0.0-preview.3.md`.

| What | Result |
|---|---|
| A command under `kai-mask` reads a `.env` that `kai-mask` didn't open (another project, more than 4 folders down, created or changed during the command) | Denied |
| A script disguises a value before printing it (base64, reversed, split) | **Shown**: `kai-mask` hides exact values and known token formats only |
| A program the agent runs (`kai run`, or Claude Code's wrapper) sends a real value somewhere | **Not stopped**: the program gets the real values; Internet is recorded, not blocked. Use test keys |
| A background app (`npm run dev &`) reads `.env` after its command ended | Allowed while a `kai-mask` copy still filters its output; denied once that copy ends or is killed |
| Codex or Cursor runs a command that reads `.env` without naming it (`npm run dev`) | "Operation not permitted" from macOS, unless run as `kai run -- <command>`; the agent's instructions say so. Kai rewrites no command, so their approvals and sandbox are unchanged |
| An agent Kai has no rule, list entry or tag for, that starts no tagged child | **Counts as you** |
| An agent that removes its own name tags from its children's environment | Counts as you, unless a rule or the bundled list names it |
| A program that talks to an AI service through an unlisted host, a proxy or another port | Not asked about |
| Cursor's agent runs commands in an interactive shell without its `CURSOR_AGENT` tag | Those commands count as you in Files protection (Cursor's hooks still check them). A terminal you open in Cursor counts as you |
| In Windsurf, Kiro or Zed, an agent uses an interactive terminal | It **may count as you** in Files protection |
| Search, file, web and MCP results in Claude Code | Known `.env` values and token formats hidden (Grep, Glob, Read, WebFetch, WebSearch, MCP). Other tools, images, PDFs and notebooks: not covered |
| Tool results in Codex | Not covered (its hooks can't replace a result yet) |
| MCP results in Cursor | Hidden (from Cursor's documentation; not tested live). Its other tools: not covered |

## False stops and a busy Mac (2.0.0-preview.4)

Added by hand. Decisions are unit-tested (`tests/preview4_tests.c`, `tests/hooks/run_stop_note_tests.sh`, `tests/mask/`); the live rows come from `scripts/test/live-preview5.sh`.

| What | Result |
|---|---|
| An agent reads `.env` while Kai is slow or its app is closed | Denied (preview.3: **shown**) |
| A project so large that `kai-mask` can't look through all of it | The `.env` files in the working folder and up to the git root are always hidden. One deeper that wasn't reached is denied |
| A command run by Claude Code, or another agent, reads or changes `~/.claude/sessions/*.key` | Denied. Only the signed Claude Code program may |
| Another agent changes `~/.codex` configuration, hooks, login, rules, instructions, skills, plugins, prompts, agents, automations, shell snapshots or program files | Denied |
| Codex, or a command it runs, changes `~/.codex/packages` | **Allowed**: Codex's updater is a shell script run by Codex, and Kai can't tell the two apart. A changed Codex program loses its signature, and with it the rights Kai gives Codex |
| An agent changes `~/.codex` sessions, logs, caches or memories | **Allowed** (working state) |
