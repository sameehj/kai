<!-- SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial -->

<div align="center">
  <img src="assets/brand/kai-logo-purple-teal.png" alt="Kai shield logo" width="132" />

  # Kai

  ### Let your AI agents work. Stay in control.

  **See what your AI agents are doing. Catch risky actions, like an agent reading your passwords and access keys, before they run.<br/>Build, don't babysit: Claude Code, Codex and Cursor keep working the way you already use them.**

  **Designed for Zero Trust · Zero Wrappers · Zero Friction**  
  *[What that means in plain words](#triple-zero-in-plain-words). Built for freedom.*

  **0.5.1-preview.1 · macOS 13+ · Claude Code · Codex · Cursor · Open source · Local-first**

  **[Download for Mac](https://github.com/sameehj/kai/releases/latest)** · [Get started](#get-started) · [See it work](#see-it-work) · [What Kai can't do yet](#what-kai-cant-do-yet)
</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/now-dark.png" />
    <img src="assets/screenshots/now.png" width="820" alt="Kai's Now page: two Claude Code sessions (acme-web and api-server) working, with what each is doing, counts of reads, edits and commands, and a line saying Kai stopped Claude Code reading .env; an idle Cursor session with one stop below." />
  </picture>
</p>

## Who it's for

People who let AI agents **act** on their Mac, not just answer questions, using Claude Code, Codex or Cursor: developers, founders building their product with Claude Code, freelancers with client projects open in Cursor, designers prototyping with agents.

AI agents read files, run commands and connect to the internet to get your work done. Most of the time that's exactly what you want. Kai is for the other times: when an agent reaches for the file where your passwords and API keys live (`.env`), the keys to your servers (SSH keys), or a command you'd never have approved. It's also for the time you weren't watching: Kai keeps a record of what happened while you were away.

## What Kai does

- **Shows you what your agents are doing.** Every session, grouped by agent and project, live. Kai shows only what each agent reports to it, and says so when an agent doesn't report something.
- **Stops risky actions before they run, when they go through the agent's hooks.** Reading passwords, access keys and private keys, sending files to other hosts, changing Kai's own hook settings, and other risky operations are stopped at each agent's own hooks.
- **Explains every stop.** What was stopped, why, what would happen if the agent tried again, and the narrow way to allow it if you meant it.
- **Answers your questions.** Ask "What did Claude Code change today?" Answers come from Kai's own records, and "no matching record" never means it didn't happen.
- **Keeps its records on your Mac.** No account. Kai's records and checks stay local (your AI agents still use their own cloud models). Decisions come from fixed rules you can read, not from an AI model.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/activity-dark.png" />
    <img src="assets/screenshots/activity.png" width="400" alt="Kai's Activity timeline, All filter, grouped by session: rows labelled Agent asked to read, write or run, temporary files grouped into one row, and a Stopped row: Kai stopped Claude Code reading .env." />
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/ask-dark.png" />
    <img src="assets/screenshots/ask.png" width="400" alt="Ask Kai with the Qwen 0.8B model chip: answers to What did Claude Code do in acme-web today? and Why was the .env read stopped?, each with its Based on footer." />
  </picture>
</p>

> **What Kai is, and isn't.** Kai is a guardrail, **not a sandbox**. It stops actions *when they pass through an agent's hooks*. A script the agent writes and then runs can get around it. Internet watching in **0.5.1-preview.1 records connections; it does not block them**. Kai says what it can't see: [coverage per agent](docs/COVERAGE.md) · [known escapes](docs/ESCAPES.md) · [full list of limits](#what-kai-cant-do-yet).

## Get started

1. **Download** `Kai-Preview-<version>.pkg` from the [latest release](https://github.com/sameehj/kai/releases/latest) and double-click it. It installs the Kai app and the `kai` command.
2. **Open Kai** from Applications. It lives in the menu bar and connects the agents it finds: Claude Code, Codex and Cursor. Turn any off in Settings → Agents.
3. **Using Codex?** Open Codex, run `/hooks` once, and trust Kai's hooks. Codex runs hooks only after you trust them, and Kai never says Codex is checked until it has.

That's it. Keep launching your agents the way you always do.

**Internet watching is optional and off by default.** Turning it on asks for one macOS approval, and it records connections without blocking them in this release. [Install details](#install-details) are below.

## See it work

```sh
kai demo          # each installed agent's real hook, on a temporary fake secret
kai demo --live   # a real agent session reads the fake secret, and Kai's log confirms the stop
                  # (uses the agent and its model quota)
```

`kai demo` shows the hook works when called. `kai demo --live` also shows the agent calls it, and sets *Live verification* in `kai status`.

## Triple Zero, in plain words

| | What it means for you | What it does not promise |
|---|---|---|
| **Zero Trust** | **Your AI doesn't get a free pass.** Sensitive actions are checked at supported tool boundaries instead of trusted blindly. Exceptions are narrow: one agent, one operation, one target, with an expiry. | Not NIST compliance, not containment of everything on your Mac, not exfiltration prevention. |
| **Zero Wrappers** | **Keep your tools.** No `kai run`, no separate agent runtime. Kai plugs into each agent's own hooks. | Not zero setup: there's an installer, and Codex asks you to trust Kai's hooks once. |
| **Zero Friction** | **Build, don't babysit.** Routine work (Git, `gh`, builds, tests, ordinary MCP tools) stays with your agent's own approvals. Kai steps in for risky actions. | Not zero false stops. If Kai stops something it shouldn't, mark it **Not right** or [report it](https://github.com/sameehj/kai/issues). |

**Built for freedom** is Kai's founding principle: Kai helps you delegate more to AI without handing over every decision, and doesn't make decisions for you that it doesn't need to. Not "don't trust AI", but trust it consciously, with clear boundaries.

## What's checked

| | Checked by Kai | Observed only | Not covered |
|---|---|---|---|
| Claude Code | file tools, shell commands, prompts, MCP and web-fetch calls | | scripts it writes and runs, subprocesses' own file access |
| Codex | shell commands, prompts, MCP calls | | the same |
| Cursor | shell commands, file reads, prompts, MCP arguments (secrets only) | | file writes, editor extensions |
| Network (if switched on) | | connections from agent processes | encrypted contents |

Kai applies fixed rules to the file, shell, prompt, fetch and MCP operations that supported hooks actually report. Each stop gets a reason and a decision ID (`kai why <id>`). **This is not a guarantee against every way of reading or leaking data.**

Details per agent and operation, with the evidence for each row: [docs/COVERAGE.md](docs/COVERAGE.md). `kai status` shows the same per agent: Installed, Configured, Trusted, Self-test and Live verification.

## The menu-bar app

Click Kai in the menu bar for its health, today's numbers, your sessions and the latest stop. The full app adds the Now, Activity and Ask views.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/popover-dark.png" />
    <img src="assets/screenshots/popover.png" width="320" alt="Kai's menu-bar popover: Kai · 2 working · 1 idle; Connected · hooks OK; Today: 111 actions · 2 stops · 2 connections; rows for two Claude Code sessions and an idle Cursor session with their last action and counts; the latest stop, Kai stopped Cursor reading .env.local; Open Kai and an Ask field." />
  </picture>
</p>

- **Health line:** "Connected · hooks OK" when the agents' hooks answer; "Checking hooks…" only while a check runs; "Claude Code's hooks need repair" (amber) with **Repair**. None of these implies OS-wide protection.
- **Today's numbers:** actions recorded, stops and (while Internet is on) connections.
- **Session rows:** each live session's last action, how long ago, its main count and its stops.
- **Latest stop:** "Kai stopped Claude Code's command · 1h". It opens the decision sheet.
- **Open Kai, Ask, Pause:** open the window, ask a question, or pause Kai's checks for 15 minutes or an hour (they resume by themselves).
- **Repair:** if an agent's hooks need repair, or Kai's program is missing, one click puts back Kai's program and hook launcher. It may ask for your password once.

## When Kai stops something

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/stop-detail-dark.png" />
    <img src="assets/screenshots/stop-detail.png" width="560" alt="A stop's decision sheet: Kai stopped Claude Code reading .env; the reason; Retry would now be: stopped; what you can do; Technical details; and the buttons Allow for this session, Not right, Ask about this and Done." />
  </picture>
</p>

The decision sheet says what Kai stopped and why, **Retry would now be** (what Kai would decide if the agent tried again now), and the narrow way to allow it. **Not right** marks a stop you think was wrong. The agent is told the same, and to ask you instead of trying another way.

From Terminal: `kai why <id>` explains a decision, `kai not-right <id>` marks it as wrong, and `kai stats --export` writes a study summary (counts only, no prompts, paths, commands or code) for you to review and send.

### Allow and block, narrowly

Run these in your own terminal, not through an agent tool. Hook policy may reject agent-originated attempts, but this is not an OS-enforced prohibition.

```sh
kai allow-file ./.env --read --agent claude --for 1h      # the file tool may read this exact file
kai allow-fetch docs.example.org --agent claude --for 1h  # the agent's fetch tool may use this host
kai allow-mcp notion search --agent claude --for 1h       # one MCP tool (or every tool of a server)
kai allow-upload ./report.pdf --to files.example.com --agent claude --for 1h
kai allow-capture --app Safari --agent claude --for 15m   # screen and app control, one app
kai block paste.example.org                               # stop commands and fetches that reach it
kai rules                                                 # what each agent may do, and why
kai undo                                                  # take back the last change
```

Grants are scoped to one agent, operation, target and expiry within the supported hook policy. A file grant follows that exact file: if it's replaced or re-linked, the grant stops applying. A read grant doesn't allow writing or uploading the file. `allow-fetch` governs only the agent's fetch tool, never other connections to that host.

## What Kai can't do yet

- **Scripts get around hooks.** Hooks run with your permissions. A program an agent writes and runs, or a detached process, can get around them. OS-level Files protection, which would close this gap, is not in this release.
- **Kai sees only what agents report.** Not tool results, not the agent's other model traffic. Cursor doesn't report its own file writes.
- **Internet watching blocks nothing** in this release, and encrypted request contents are not inspected.
- **No protection against other programs** reading files or sending data over HTTPS, including exfiltration through allowed services like GitHub or npm (`npm publish` included).
- **No coverage for untagged editors** such as VS Code extensions, or for malicious changes to SSH configuration, keys or login items outside the checked hook operations.
- **Kai's own rules can be edited** by any program with your permissions. Kai notices some policy changes made outside Kai (`kai doctor`), never all, and prevents none.
- **Missing Kai fails open.** If Kai's program is missing, agents keep working without its checks. Kai reports that checks are off when it can detect it, and offers repair. This favors continuity over guaranteed enforcement.
- **No browser coverage.** Kai doesn't check AI chat sites in a browser (the Chrome extension was removed; `kai uninstall chrome` removes one an earlier Kai installed).
- **Screen and app control:** Kai stops the commands and tools it recognizes (`screencapture`, `ffmpeg`/`sox` recording, `osascript` telling any app, computer-use tools) and names the app; you allow them per app. A program the agent writes can call the capture APIs directly. macOS grants privacy permissions per app, so every agent run in Terminal, iTerm or Cursor inherits what that app holds (`kai doctor` lists them where it can read them).

How this release was verified: see the [release notes](https://github.com/sameehj/kai/releases).

## Privacy and the local model

Ask Kai's answers are built from Kai's own records by fixed code. A model is optional and only rewords that answer, or picks which kind of question you asked from a fixed list. It can't make decisions, approve anything, change settings or add buttons.

The local model (Qwen3.5 0.8B, about 500 MB) downloads only after you agree, from a pinned version, and Kai checks its SHA-256 before use. It runs on your Mac with no network access. It sees your question and Kai's short answer, never file contents or full commands. Nothing it reads or writes is logged. If the model fails or changes a number, Kai shows its own answer instead. Coverage limits are always written by Kai, not by the model. Delete the model any time from the model menu in Ask Kai.

Activity recording (on by default; turn it off in Settings → General) keeps metadata only — which files agents read or changed and which commands they asked to run — for 7 days.

*Current limit:* the model runs inside the Kai app process. A future version may move it into a separate sandboxed helper.

## Install details

**macOS 13 or later. Linux and Windows aren't supported yet.**

1. **Download** `Kai-Preview-<version>.pkg` from the [Releases page](https://github.com/sameehj/kai/releases), and double-click it.
2. **Open Kai** (Applications → Kai). It connects the agents it finds.
3. **Optional: Internet watching.** In Settings → Internet, choose **Watch**: Kai records where agents connect; nothing is blocked. Approve Kai's network extension when macOS asks:
   - macOS 13–14: System Settings → Privacy & Security, then click Allow next to Kai.
   - macOS 15: System Settings → General → Login Items & Extensions → Network Extensions, then turn Kai on.
4. **Or add Kai's checks from Terminal** (the app already did this for the agents it found):
   ```sh
   kai install all       # or: kai install claude / codex / cursor
   kai doctor            # each agent should show a ✓
   ```

### Verify the download (optional)

Download `Kai-Preview-<version>.pkg.sha256` from the same release into the same folder, then:

```sh
shasum -a 256 -c Kai-Preview-<version>.pkg.sha256            # "Kai-Preview-<version>.pkg: OK"
spctl --assess --type install -vv Kai-Preview-<version>.pkg  # "source=Notarized Developer ID"
```

### Uninstall

**Preferred: Kai → Settings → Uninstall.** It removes your agents' hooks, the Internet filter and Kai's program, checks each step, and lists anything left (sometimes "Restart needed"). Then move Kai.app to the Trash.

If the app is already gone, run `kai uninstall all` in Terminal to remove Kai's hooks from your agents, then reinstall Kai and uninstall from Settings, or [contact us](https://github.com/sameehj/kai/issues).

**Don't delete Kai's files by hand** (for example `sudo rm` of `/usr/local/bin/kai` or the hook launcher). That leaves your agents' hooks behind: they keep working, but nothing is checked, and each call shows "Kai is missing: its checks are off".

From source: `make && sudo make install` (C compiler and `make`).

## What's new

**0.5.1-preview.1:** numbers in the menu bar, "Kai stopped Claude Code's command" wording everywhere, card counts that match Activity, shorter paths, and "Ask about this" opening a new chat. **0.5:** the Now page, one Activity timeline, real agent icons, and a model picker in Ask Kai. Full history: [CHANGELOG.md](CHANGELOG.md).

## Roadmap

- **Next: Files protection.** Planned OS-level file protection, including access outside agent hooks such as scripts an agent writes (in private testing; needs Apple's Endpoint Security entitlement; claimed only once verified).
- **Capture inside agent process trees.** Blocking screen, microphone and camera capture tools started inside an agent's process tree through Endpoint Security, where macOS provides the event.
- Later: team policy, Linux and Windows.

Roadmap items are plans, not delivered guarantees. The historical overview (pre-v0.2, including since-removed features): [docs/OVERVIEW.md](docs/OVERVIEW.md).

## Design references

Kai is designed with reference to, and does not claim compliance with:

- [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) (Zero Trust Architecture): explicit, per-request decisions and least privilege;
- the [Model Context Protocol specification](https://modelcontextprotocol.io/specification): MCP tool calls are named and checked per server and tool;
- the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/): sensitive information disclosure, excessive agency, prompt injection;
- [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325) (TLS recommendations) and [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) (service identity in TLS): how the app's Internet protection names the site a connection is for.

## Contribute

Kai is an early preview, and testers are the most useful contribution right now: install it, use it for a week, and [tell us](https://github.com/sameehj/kai/issues) where it got in your way or what you expected it to catch. Detectors, integrations, documentation and adversarial test cases are welcome too; see [`CONTRIBUTING.md`](CONTRIBUTING.md). Contributors sign a CLA to support the open-source and commercial licensing options.

## License and security

Kai is offered under **GPL-3.0-only** or a separate commercial license. See [`LICENSE`](LICENSE) and [`COMMERCIAL.md`](COMMERCIAL.md). “Kai” and its logo are trademarks; see [`TRADEMARKS.md`](TRADEMARKS.md).

Found a vulnerability? Please use the disclosure process in [`SECURITY.md`](SECURITY.md), not a public issue.
