# Changelog

## Unreleased

- **The free check runs on Windows 10 and 11.** One command in PowerShell, nothing to install: https://sameehj.github.io/kai/check.ps1. The same rules as `check.sh` on macOS and Linux, and a test that both give the same answers. It doesn't read llama.cpp's web page in your browsers or look at installed skills, and doesn't have `--env`, `--path` or `--audit`. Kai itself still runs on macOS only.

## 2.0.1

Notes: [docs/release/2.0.1.md](docs/release/2.0.1.md). **Includes security fixes: please update.** Files extension build 56, Internet extension build 35.

- **Fewer wrong stops with certificates and test keys.** Kai judges a `.pem` or `.key` file by what it holds, not by its name. Certificates and public keys are open, and so is `cat certs/*.pem` when every file it matches is one. Creating a key isn't stopped, and an agent can use a key its own work made.
- **Keys anyone can download are open.** For a public Git project, Kai asks the project's own host whether the exact commit is public, without a login. Changed and new keys stay protected. For other projects it asks once: "Are they test keys?" You can turn the check with the host off.
- **Login tools are approved once.** When Kai can't verify a copy of a tool such as GitHub CLI, it asks you with Touch ID, for all agents, until that copy changes. Tools that run as scripts, such as `aws` and `npm`, are asked about once a day, and only when there is a login to protect.
- **More agents are recognized by themselves:** Grok Build (was Cursor) under its new name and in Terminal, llama.cpp's server when its tools are on, Copilot CLI, Cline, Qwen Code, Kilo, Droid, OpenHands, OpenClaw, Roo Code and Pi. [What is covered for each](docs/COVERAGE.md).
- **MCP settings show their servers, not their keys.** An agent that reads them sees the values hidden, and so do MCP answers in Claude Code and Grok Build. The app and its servers get the real ones. An MCP server can read the `.env` in its own folder.
- **An agent's own updates and plugins work,** without a stop. Commands the AI runs still can't change an agent's settings or hooks.
- **Pause is confirmed by every part of Kai.** Waiting cards go away, and Kai says which part hasn't confirmed instead of saying Paused too early.
- **Codex's setup message goes away by itself** once Codex really calls Kai, and Kai no longer rewrites hooks that are already right.
- **A name isn't an open:** a protected file mentioned in a comment, a commit message or a text no longer stops the command.
- **Clearer stops:** the right word (read, changed, moved, deleted), the file's real name, one row per cause with a count, and what to do next. One details window for all of them, with Copy, close and Done always visible.

## 2.0.0

Notes: [docs/release/2.0.0.md](docs/release/2.0.0.md). Everything in 2.0.0-preview.5 (not published), and:

- **Files protection no longer stops Kai's own updates.** Build 54 stopped macOS's installer from replacing Kai's program, so an update failed halfway. Files extension build 55; Internet stays at 34.
- **Updating reopens Kai,** so the new version and its extensions take over. A release installs over its previews.
- **Setup says when part of Kai is missing,** and a development copy can't uninstall the installed Kai.
- `kai status` and the installer describe Files protection as it is.

## 2.0.0-preview.5 (not published; it ships in 2.0.0)

Notes: [docs/release/2.0.0-preview.5.md](docs/release/2.0.0-preview.5.md). Includes previews 2, 3 and 4 (none was published). Files extension build 54, Internet extension build 34.

- **Kai updates both extensions itself** when it opens after an update, only where that protection is on, and confirms it from the running extension's own heartbeat (which now carries its build).
- **Honest status:** never "On" or "Protected" while an old build runs.
- **Kai never relaxes a check by itself.** Earlier previews could switch some blocks to recording only when Kai was slow or its app was closed. That is gone: every check stays on. Slow periods are only noted in the diagnostics.
- **Much less CPU:** an agent opening files 59.9 → about 5 µs per event; no check removed.
- **Crypto wallets are protected:** Exodus, Atomic, Guarda, Coinomi, Electrum, Sparrow, Wasabi, Monero, Bitcoin Core, Litecoin, Dogecoin, Ethereum and Foundry keystores, Solana keys, and what browser extensions such as MetaMask and Phantom store. Also Opera's logins and Slack's session. Their own apps keep working. One new group in Settings: Crypto wallets.
- **Removing Kai no longer breaks Claude Code:** uninstall keeps one small pass-through script for open sessions, and Kai removes its own left-over setting when that script is missing.
- **A free check** for secrets in saved chats, and where they are: https://sameehj.github.io/kai/check.sh
- **Fewer false stops:** example keys and passwords in scripts and docs (`$PASSWORD`, `sk-your-key-here`, a key cut off by a variable) no longer stop a prompt or a file. Whole keys still do.
- **A copied stop says why.**
- **Fixed:** the Internet extension's bundled version could be read from the Files extension; the Full Disk Access page opened when access was already there.

## 2.0.0-preview.4 (not published; it ships in 2.0.0-preview.5)

Notes: [docs/release/2.0.0-preview.4.md](docs/release/2.0.0-preview.4.md). Includes preview.2 and preview.3 (neither was published). Storage extension build 51.

- **`.env` values stay hidden on a busy Mac.** `.env` stays denied when the safety valve switches to recording only, and `kai-mask` always reads the project's own `.env` files first.
- **No more false stops:** Kai's hook never opens a `.env`; signed Claude Code keeps its session keys; `~/.codex` is protected by a precise list, and Codex's updater works.
- **Calm stops:** one row with a count, one notification at most, distinct stops counted, repeats logged after 1 minute and then every 10. Background stops are in Activity only.
- **The agent is told once** what was stopped and what to do instead (Claude Code's failed commands, Codex, Cursor, `kai run`).
- **Plain wording:** "Codex tried to change its own configuration. Kai stopped it."

## 2.0.0-preview.3 (not published; it ships in 2.0.0-preview.5)

Notes: [docs/release/2.0.0-preview.3.md](docs/release/2.0.0-preview.3.md). Includes 2.0.0-preview.2's fixes (preview.2 wasn't published).

- **Kai keeps your keys and passwords away from your AI agents.** Your agents can use your `.env` without seeing the values.
- **`.env` in any agent:** `kai run -- <command>` and `kai show <file>` (through the verified `kai-mask`); `kai env add` works under an agent. Kai tells each installed agent how, in its own instructions file. Codex and Cursor: a `.env` read is stopped with the way that works and the file's names.
- **Recognising agents:** a bundled list (ACP registry, detect-agent; never downloaded at runtime), name tags read at exec, and a one-time question for a program that talks to an AI service. Your own terminal inside Cursor or VS Code is you.
- **Hidden in other results:** Claude Code's search, file, web and MCP results have known `.env` values and token formats hidden.
- **What Kai did:** "Today: N values hidden · N stopped". Stops are one sentence with Keep blocked and Allow once; a stop with no choice shows no card.
- **Settings in three pages:** Protection, Agents, General.

## 2.0.0-preview.2 (not published; its fixes ship in 2.0.0-preview.3)

Notes: [docs/release/2.0.0-preview.2.md](docs/release/2.0.0-preview.2.md). Bug fixes only; storage extension build 49.

- **A masked command reads only the `.env` files `kai-mask` hides.** The storage extension remembers each `.env` the signed `kai-mask` opened (path, modification time, size); its commands may read only those, unchanged. Another project's, a new or changed one, one deeper than 4 folders: blocked. In `/tmp` too, and for `kai-mask --view`.
- **Kai no longer stops itself.** The signed `kai` CLI may write its session activity records (`~/.kai/registry/activity/`, resolved path) under an agent; nothing else in Kai's home. `kai-mask` and `kai hook` read Kai's state from the storage extension's verified heartbeat, never the pause markers or the approval key. Routine self-stops go to diagnostics; repeats combine; past ones aren't counted today.
- **A stop of Kai's own part says which kind of file and why**, never "Kai's rule: Confirmed".
- **Uninstall deactivates the Files extension too**, removes the login agent, moves Kai.app to the Trash and shows one result, with Restart when macOS needs it.
- **A closed or unanswered card isn't "denied by user"**, and reading Kai's records isn't "changing its settings".

## 2.0.0-preview.1 (2026-12-22, withdrawn to draft)

Notes: [docs/release/2.0.0-preview.1.md](docs/release/2.0.0-preview.1.md).

- **Claude Code can use your `.env` without seeing the values.** Commands run through Kai's shell wrapper, which hides the values in their output; the programs your agent runs get the real ones. Reading `.env` shows names only. `kai env add NAME=value` adds a setting. Codex and Cursor: `.env` stays blocked.
- **Kai no longer stops work because something looks like a secret.** Generic guesses are recorded, never blocked. Known token formats and private keys keep today's behaviour.
- **After updating, restart open Claude Code sessions.**
- **Kai no longer blocks your agents from signing in.** Claude Code, Codex and Gemini CLI can read, save, refresh and delete their own logins, wherever they're installed. Another agent or program asking for an agent's login is stopped.
- **A stopped command says why.** "Kai stopped gh auth token: it prints your login token." Ask explains the "Killed: 9" (exit 137) the terminal shows.
- **Quitting Kai now turns protection off. If Kai crashes, it reopens and stays on.** Quit asks first: **Pause for 15 minutes** (the default), **Quit and Turn Off** (asks for your password or Touch ID) or **Cancel**. Kai opens when you log in.
- **Storage protection keeps your Mac fast.** If checking files ever slows your Mac (a missed system deadline, or file checks or Kai's own CPU staying high for a minute), storage protection records only for 10 minutes and says so in amber. Your keys and AI logins stay protected meanwhile. Copy diagnostics includes the numbers.

## 0.5.3-preview.1 (2026-12-17)

Notes: [docs/release/0.5.3-preview.1.md](docs/release/0.5.3-preview.1.md).

- **Copy buttons everywhere.** Activity rows and their details, the stop details and the latest stop on a Now card, every error, health and Repair message, and each Ask answer have a Copy button; ⌘C copies the row under the pointer. Settings → App → **Copy diagnostics** copies versions, readiness and each agent's connection. Copied text is plain: version, time, agent, session, a project-relative path, action, decision, reason, rule, evidence and event ID. Never a secret, a command line, a prompt or file contents.
- **A stop says why.** "Kai stopped Claude Code's prompt · looked like a private key". The same words on the Now card, in Activity, in the popover and in notifications. Never the value.
- **Session state is true.** A card follows the agent's own conversation, not the terminal tab or process, so a resumed agent no longer shows "started 17 days ago". "Just started" only in the first 2 minutes with no actions. Idle after 30 minutes without a hook event; a session ends when its agent exits or after 12 hours without an event, and moves to Activity.
- **Ask about this answers at once.** The new chat opens with Kai's answer to "What is this, and why did it happen?": what happened, why, what Kai did, what you can do and the evidence. Built from Kai's records, offline, in under a second. Follow-ups: "Is this safe?", "How do I allow it?" (where an allow exists) and "Show related activity".

## 0.5.2-preview.1 (2026-12-17)

Notes: [docs/release/0.5.2-preview.1.md](docs/release/0.5.2-preview.1.md).

- **Fixed: Kai no longer stops edits to files that only mention a private-key header.** Reading detector code, docs or a grep for `BEGIN … PRIVATE KEY`, or mentioning the header in a prompt or a tool call, is no longer treated as a private key. A real private key is still stopped, including one inside a JSON string, with Windows line endings or indented in a YAML file.

## 0.5.1-preview.1 (2026-11-22)

Notes: [docs/release/0.5.1-preview.1.md](docs/release/0.5.1-preview.1.md).

- **Numbers in the menu bar.** The popover shows today's actions, stops and connections, and each session's last action and counts.
- **Clearer stops: Kai always says it stopped the action** ("Kai stopped Claude Code's command"), in the popover, Now, Activity, Ask and notifications.
- **Card counts match Activity.** When a session started before recording, its card says what Activity holds ("Recorded in Activity since 09:14: …"), and Open → always shows All.
- **Shorter paths.** Activity shows paths relative to the project, "outside project" with the file name otherwise, and groups temporary files.
- **Ask about this opens a new chat**, titled after the item, starting with it quoted.
- **Codex icon fixed** (it showed a blank grey tile on Now).

## 0.5.0-preview.1 (2026-11-21)

Notes: [docs/release/0.5.0-preview.1.md](docs/release/0.5.0-preview.1.md).

- **Now: see every agent session live.** Each session gets its own card, with its project, its terminal tab, what it's doing right now ("Editing Pricing.tsx · now"), and counts of reads, edits, commands and stops. Kai shows only what each agent reports, so Cursor cards say "edits: not reported by Cursor".
- **One Activity timeline.** Everything Kai recorded today is in one list, grouped by session. You can filter it by Files, Commands, Connections or Stops, and by project, agent or session. An empty list says why, for example "Claude Code is working in acme-web, not in api-server." The Decisions page is now Activity → Stops.
- **Real agent icons.** Kai uses the icon of the app you have installed, or the official Claude, Cursor and OpenAI marks. The initials tiles are gone.
- **Pick or download the model right in Ask Kai.** The model chip next to Ask is a menu with three choices: Templates, Qwen 0.8B or Apple Intelligence.
  - It downloads the local model in place, showing progress on the chip.
  - Once the download is verified, Kai switches to the model by itself.
  - Coverage limits always appear under each answer, written by Kai, never by the model.
- **Simpler window.** The sidebar has Now, Activity and Ask Kai, with Settings at the bottom.
  - Settings now has Agents, Ask Kai and Rules pages.
  - The project picker is gone from the toolbar: Kai covers all projects.
  - The toolbar dot is teal when all is fine, amber when something needs you and red when Kai is off.
- **First launch:** a short three-step welcome: which agents Kai connected, Internet watching, and Ask Kai.
- **The popover mirrors Now:** your sessions, the latest stop, Open Kai and an Ask field.
- **Fixes:**
  - Kai's own health check no longer shows up as agent activity (0.4.1 recorded it every few seconds).
  - Stopped commands show only the program's name, never the full command line.

## 0.4.1-preview.1 (2026-11-21)

Fixes from using 0.4. Notes: [docs/release/0.4.1-preview.1.md](docs/release/0.4.1-preview.1.md).

- **Agents connect on their own:** Kai connects every agent it finds (Claude Code, Cursor, Codex), on first launch, after an update and when a new agent appears. Turn one off in Settings → Advanced → Agents and Kai leaves it alone.
- **Codex trust:** until Codex runs Kai's hook, Kai shows one step ("open Codex and run /hooks once") and never says Codex is checked.
- **The popover** no longer stays on "Looking for agents…": after 5 seconds it shows your agents or "No agents found".
- **Activity recording is on by default** (renamed "Keep a list of what agents read, edit and run"; on this Mac only, no file contents). An explicit `record_activity off` is kept.
- **Turning on recording from Ask Kai** now confirms it in the chat, or says why it didn't work; buttons for things already done disappear.
- **Internet watching:** a guided step says where macOS asks for your OK (System Settings, then the filtering alert) and turns to On by itself once approved. Still Watch only.
- **Ask Kai answers more:** whether Kai is on or recording, Internet watching, coverage per agent, where a setting is, the version and what it can answer; typos and stray punctuation are tolerated; unmatched questions get three suggested questions. A downloaded local model is used automatically and can pick the question type when Kai's own matching can't.
- **Fewer false stops on reads:** a generic `password = …` guess in a file no longer stops a read; known token formats, private keys and your own rules still do.

## 0.4.0-preview.1 (2026-11-21)

The Kai window and Ask Kai. Notes: [docs/release/0.4.0-preview.1.md](docs/release/0.4.0-preview.1.md).

- **Kai window**
  - Activity, Agents, Decisions and Ask Kai, with Settings at the bottom; the workspace sits in the toolbar.
  - One header that names the most important problem.
  - Agent Control and the "What each agent can reach" list are removed.
- **Ask Kai**
  - Deterministic answers from Kai's records, each with "Based on: …"; "No matching record" when nothing matches.
  - A model (Apple Intelligence or a local llama.cpp model, downloaded only after you agree) can only reword an answer.
  - Chats stay on this Mac for 30 days.
- **Opt-in activity recording:** `record_activity on` (off by default) adds one metadata line per agent tool request, kept 7 days. Read it with `kai activity --json`.
- **Decisions:** "Allow for this session…" lets one agent read one file with its file tool for 5 minutes, after you confirm. It's never offered for private keys or Kai's settings.
- **MCP arguments:** environment references and file paths aren't taken for secrets.
- **Stop messages:** one sentence, then "Ask the user if this is needed."
- **Popover:** smaller; one entry per stop; the "Kai.." double period is fixed.
- **Brand:** purple-and-teal shield, teal actions, light and dark mode.

## 0.2.0-preview.2 (2026-11-01)

First public pre-release: agent hooks plus the Kai app's Internet wall in Watch: Kai records the connections
it observes and blocks nothing; blocking arrives in the next release (Nov 1 corrective change). Files protection: not
included in this release. Notes: [docs/release/0.2.0-preview.2.md](docs/release/0.2.0-preview.2.md).

- Messages in plain words: a blocked prompt says "Prompt blocked: it contained a password-like secret. Claude Code
  can't redact prompts, so Kai blocked it."; no rule ids or "(redact)" in messages, Recent, Activity or copied text;
  Terminal tabs count from 1.

- Internet wall: Watch only in release builds (a policy asking for Protect is ignored and kai status says
  so); Protect is behind a developer flag until Guard passes its replay cases.

- Internet wall: git and gh reach GitHub and pip PyPI without a card (tool profiles); every agent process
  reaches registry.npmjs.org (npx-started MCP servers need it; npm publish uses it too, a known gap);
  built-in defaults in Protect when no policy loads; googleapis.com narrowed to Gemini's hosts; an
  agent's connection waits for your decision instead of failing.
- Agents are told why Kai stopped them, and to ask you rather than retry another way.
- App: "N actions stopped today" opens the list; Allow for this task; unique session names; Needs you
  first; "Files: not included in this release".
- Release: Developer ID signed and notarized app, extension and package (`make release`).
- Audit log: 0600 always; rotation size fixed in release builds.

## 0.2.0-preview.1 (release candidate, 2026-10-29)
- Removed (Security Plan v1.0, 2026-10-31): the Chrome extension, its native-messaging
  host, `kai install chrome`, the Chats lines in `kai status`, `kai doctor` and the app,
  and the Chats coverage matrix. `kai uninstall chrome` and the installer remove what an
  earlier Kai registered, so no browser manifest points at a missing helper.
Kai Preview checks supported actions inside Claude Code, Codex and Cursor before
they run. It is an extra safety layer, not isolation or OS-level enforcement.
Release notes: docs/release/v0.2.0-preview.1.md.
- Stop messages say what, why, and the exact narrow command where Kai identified
  the target. The verb is "stopped" (Preview 1 never says "blocked" or "protected").
- Narrow terminal grants: `kai allow-file --read/--write`, `allow-fetch`, `allow-mcp`,
  `allow-upload --to`, `block`, `rules`, `undo`. Each is one agent, one operation, one
  target, with an expiry. Files are pinned to the exact file. They refuse inside an
  agent; with the Kai app installed, use the app.
- `kai status` / `kai doctor` per agent: Installed, Configured, Trusted, Self-test,
  Live verification. `kai demo` and `kai demo --live`.
- Policy integrity: a fingerprint on every Kai write. Malformed, unrecognized rule,
  changed outside Kai and missing are reported separately. A missing policy that Kai
  wrote stops tool actions.
- Claude Code's web fetch is checked (URL secrets, `kai block`, `on_fetch block`).
  MCP tools work without the app (`kai allow-mcp`).
- docs/COVERAGE.md: event, input, stage, can block, bypasses, and live or synthetic
  evidence per agent and action.
- Chrome extension 0.2.0: no `tabs` permission. The popup shows the sites checked,
  redacted before sending, not checked, and Not a secret.
- Installer: welcome and readme pages with the contract. Postinstall registers the
  browser and refreshes Kai's hooks where they are already installed, for the
  signed-in user (backups kept, changes logged).
- App (pilot): GitHub, package registries and Apple developer services are no longer
  category switches. Each host is asked about, with a plain description from a host
  catalog. Old switch settings migrate per host: a host the agent reached (audit
  evidence) gets a 7-day rule that only a fresh Touch ID makes permanent; other hosts
  get no permission and are listed under Asked recently
  (<kai home>/migrations/channels.txt). The first migration, which made permanent
  rules for every host of a switch, is corrected on launch.

## Unreleased
- Storage wall can now be loaded and enforce on a dev machine: the ES
  extension is embedded by the storage build (`make try-app-storage`), the
  menu has a Storage wall on/off (one System Settings approval), and the
  app's Advanced settings pick Watch (notify, logs would-block) or Block
  (deny). Enforcement is compiled in for that build; distribution still
  excludes the extension until Apple approves, so it can't ship yet. Load in
  Watch first; move to Block only after it looks right.
- Simpler main screen: per-agent "Protected" on/off (no "hooks" jargon), with
  a "System protection (all agents)" section for the network and storage
  walls, which are machine-wide. Response/mode granularity stays in Settings.
- Storage wall, OS client: an Endpoint Security system extension
  (`app/macos/Storage`, built with `make app-storage`) that tags agent
  processes at exec and checks their file opens against the same decision
  engine. It defaults to notify mode (observe and log "would block", no AUTH
  deadline, can't stall the machine); real blocking is compiled only with
  KAI_STORAGE_ENFORCE and meant for VM testing first. Built from a separate
  xcodegen overlay so `make app`, CI and the distribution build never include
  it or need the ES entitlement. Dev entitlement assigned; distribution
  pending Apple (request JQJJ3T6Z6V), so it can't ship yet. Compiles and
  links; not yet load-tested on a device.
- Storage wall, decision engine: `kai_storage_open_allowed` decides whether an
  agent process may open a file, reusing the same protected-path rules as the
  hooks. Off by default (`storage off|log|block`); enforcement needs Apple's
  Endpoint Security entitlement, so it ships dark. `kai storaged` previews the
  decisions now from `sudo eslogger open` (observe-only, no entitlement). The
  ES client (app/macos/Storage) is written but left out of the build until the
  entitlement arrives. Unit tests in tests/storage.
- App updates no longer replace the network extension: the extension has its
  own version (KAI_EXT_VERSION), bumped only when its code changes, so an
  app-only update never tears down the content filter or drops agents' live
  connections. The app re-activates the extension only when that version rose.
- Files the agent reads are checked: before the Read/Grep tools or a reading
  command (`cat`, `grep`, `head`, …), Kai scans the file for secrets, company
  terms and rules. `on_file_secret` (shown in the app, but never applied
  before) now works, with a new default: **ask**. Claude Code shows its own
  approval prompt; Cursor asks for shell commands; Codex and Cursor file
  reads block. Your own `block` terms and rules always block. "Not a threat"
  on such a block adds a `file_contents` exception for that file.
- `on_upload ask` now asks (Claude Code, Cursor) or blocks (Codex). It used
  to mean "warn" and let the command run.
- Browser extension: when Kai can't check a message, it says why and what
  fixes it (reload this page, set Kai up for this browser, ...), and the
  popup shows the error.
- Live health checks: `kai status --json` now runs each installed hook the way
  the agent would (program present, fail-closed, a test request is denied)
  and pings the browser helper, reporting `working` and `problem`. Probes
  aren't recorded. The app shows a broken integration as a problem instead
  of green, and says "Protection on" rather than "All protected".
- Codex, measured live (CLI 0.162.1): Kai blocks once its hooks are trusted
  in Codex's `/hooks`. Codex silently skips untrusted or changed hooks, so
  after this release's hook change Codex needs Kai's hooks trusted again.
  `tests/codex/run_codex_check.sh` checks it.
- Browser extension: a red "!" on the toolbar icon whenever Kai can't be
  reached (checked at browser start and on every message); Kai's helper
  accepts a Chrome Web Store ID too (`KAI_STORE_EXTENSION_ID`);
  `make chrome-zip` builds the store upload; listing and permissions in
  `docs/CHROME_STORE.md`; privacy policy at `/privacy/` on the site.
- Fail-closed hooks: Claude Code and Codex `PreToolUse`/`UserPromptSubmit`
  hooks now block (exit 2, with a reason) when Kai's program is missing,
  crashes or can't answer; they used to let the action run. `Stop` and
  `PostToolUse` are left as they were. Re-run `kai install` (the app does it
  after an update) to upgrade existing hooks.
- `terminal_control`: agents can't make Terminal, iTerm, System Events or
  another terminal app run commands for them (`osascript … do script`,
  keystrokes, a piped-in or file script, `open -a Terminal x.sh`,
  `open x.command`). Those commands ran outside the agent's process tree,
  past the hooks and the network wall. Exemptable like any rule.
- Network wall: `egress_allow` takes IP addresses, CIDR ranges and `:port`
  (`10.0.0.0/8`, `203.0.113.5:22`, `db.example.com:5432`); loopback is always
  allowed. In Block mode a connection with no host name on a port other than
  80/443 is now dropped unless an address entry allows it (it was only
  logged). The app's "Allow" works for such `ip:port` notices too.
- Security validation (`docs/SECURITY-VALIDATION.md`, `make validation`): a
  measured verdict (BLOCKED / BYPASSABLE / DETECTED / NOT SUPPORTED) for ten
  risks, from the escape suite, now 56 cases including destroying work,
  databases, MCP tools, planted README instructions and Kai not running. Each
  local case is also replayed for real without Kai in a throwaway home with
  fake secrets, with a control run proving its check can tell.
  `tests/network/run_network_check.py` records a live network-wall run.
  First findings: Block mode drops an agent's web connections to unknown
  hosts; DNS, no-hostname connections on other ports and processes that leave
  the agent's tree get through; Claude Code and Codex hooks failed open when
  Kai's program was missing (fixed above); no rule for destructive commands
  yet.
- Activity you can act on:
  - Audit records carry the tool, a redacted excerpt of the command, path or
    prompt, the part that matched, the session and folder (`audit_context
    on|off`). After a block, the session's next event adds a note: retried,
    did something else, or stopped (Claude Code's `Stop` hook is installed).
  - `kai log show` prints decisions in words; `kai report <id>` writes a
    false-positive report and a GitHub issue link without sending anything.
  - `exempt <rule> <glob>` exceptions (`kai policy add|remove exempt`): one
    rule skips one command, other checks still run, each use is logged, and
    Kai's own protection can't be exempted.
  - App: the Activity page shows what was blocked, the match highlighted,
    what the agent did next, and "Not a threat" (exception, allow the file,
    or report); notifications are merged per rule; notification permission
    is asked when first needed, not at launch.
- Upload rules match commands, not mentions: they run on a per-pipeline view
  of the command (heredoc bodies, comments and arguments that only mention
  `nc` no longer block), echoed text piped into a shell is read too, and the
  old default patterns in existing policy files are upgraded automatically.
- Escape suite (`tests/escape`, `make escape`): ways an agent might reach
  a secret, send data out or switch Kai off, with what the hooks do today
  and which layer is meant to close the rest. Runs in
  `make test`; results published in `docs/ESCAPES.md`.
- README leads with what Kai does for you and its current security status;
  roadmap reordered (escape suite, Block mode, notarized build, then the
  storage wall); the decrypting proxy is on hold.
- Review fixes:
  - Agents can't disable Kai by editing their own hook settings: those files
    (and project-level copies) and `~/.kai` are always protected. Claude Code
    hooks now cover MultiEdit, NotebookEdit and LS, and Grep/Glob/LS paths.
  - Audit log: only decisions are recorded (not every allowed call), appends
    read just the file's tail, and the log rotates at 8 MB.
  - Prompt-injection warnings weigh evidence and carry a confidence level and
    a redacted excerpt; `tests/corpus` measures misses and false alarms.
  - The generic secret rule checks that a value looks like a secret.
  - Shell commands are read like a shell would (quotes, `$()`, backticks,
    `sh -c`, `eval`, heredocs) for path and self-protection checks.
  - Network wall: a flow's CDN name no longer hides the requested host; the
    TLS server name decides, and either name being allowed is enough.
  - Browser extension: never sends unchecked silently when Kai is
    unreachable; installs to `~/.kai/browser-extension`.
  - The app re-applies agent setup after an update; `make fuzz`.
- Browser extension (`integrations/browser`) for ChatGPT, Claude.ai, Gemini,
  DeepSeek, Perplexity, Copilot, Mistral, Grok and Poe: cleans secrets on
  paste and holds sensitive messages with Redact and send / Send anyway / Edit.
  `kai install|uninstall chrome` registers a native-messaging host with
  Chrome, Brave, Edge and Chromium; `kai status` reports whether the
  extension is loaded. The extension ships in Kai.app and `make install`.
- `kai policy add|remove agent <name> exe|arg|team <pattern>` to recognize
  other AI agents; `kai policy show --json` lists them.
- Menu-bar app: Chrome card with a "Load the extension to finish" helper.
- Codex hooks: `kai install|uninstall codex` writes `$CODEX_HOME/hooks.json`
  (default `~/.codex/hooks.json`; `install all` includes Codex when `~/.codex`
  exists), and `kai hook codex` checks shell commands (string or argv array),
  `apply_patch` paths, MCP arguments and prompts. `kai doctor`, `kai status`
  and the menu-bar app report Codex. Not yet tested with a live Codex session.
- Hook policy errors now answer in the shape each event accepts (Codex
  validates hook output strictly).
- macOS menu-bar app (`make app`): status, per-agent switches, block
  notifications, recent activity, and a settings window for the policy.
- `kai status --json` and `kai policy show|set|add|remove`: comment-preserving,
  validated, atomic policy edits.
- Agents are blocked from running Kai's own control commands.
- `kai install` is idempotent (no duplicate hooks when run twice).
- The policy file follows `KAI_HOME` (it was always read from `~/.kai`).
- One-line installer (`install.sh`), release workflow, and a Homebrew formula.
- CI runs on `master` (it was set to `main`) and builds the macOS app.
- `kai gateway`: local AI gateway that redacts/replaces/blocks request content
  for Anthropic, OpenAI and OpenRouter APIs and streams replies back.
- Network-wall engine: agent identity (`agent` lines, `kai agent-of`), egress
  allowlist (`egress`, `egress_allow`) and a TLS SNI parser. Design in
  `docs/WALLS.md`.
- Build now links libcurl (system libcurl on macOS).

## v0.1.0 — unreleased
First cut. Hook-based protection for Claude Code and Cursor.

- Policy engine with `protect`/`allow` paths, `secrets`, `term`, `rule`,
  `rule_upload`, `rule_injection`, and behaviour switches.
- Built-in secret detectors (SSH/PEM keys, AWS, GitHub, GitLab, Slack, Stripe,
  Google, OpenAI, Anthropic, OpenRouter, JWT, DB URLs, generic assignments).
- Redact / replace / block for secrets and company terms.
- Protected-path and data-exfiltration checks for file reads and shell commands.
- Prompt-injection warnings on tool results.
- Tamper-evident, hash-chained audit log with `kai log verify`.
- `kai install/uninstall` safely merge into agent settings (keep a backup, tag
  entries, remove only Kai's own on uninstall).
- Builds on macOS and Linux; unit + hook tests; AddressSanitizer clean.
