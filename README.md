<!-- SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial -->

<div align="center">
  <img src="assets/brand/kai-logo-purple-teal.png" alt="Kai shield logo" width="132" />

  # Kai

  ### Kai keeps your keys and passwords away from your AI agents.

  **Your agents can use your `.env` without seeing the values: Claude Code · Codex.**

  **Designed for Zero Trust · Zero Friction · Zero Exposure**

  **2.0.0 · macOS 13+ · Open source**
</div>

Kai runs on your Mac. Its Files protection (a macOS Endpoint Security extension) stops agents from opening your keys, logins and `.env` files; the agent's commands still get the real `.env` values through `kai-mask`, which hides them in what the agent sees. In Claude Code that happens by itself; in any other agent, `kai run -- <command>` and `kai show <file>` do the same, and Kai tells each agent so.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/preview3/mini-dark.png" />
    <img src="docs/screenshots/preview3/mini-light.png" width="420" alt="Kai's mini window: Protecting your secrets. Files: On · Internet: Recording. Today: values hidden and stops. The agents Kai protects. (Fake data.)" />
  </picture>
</p>

## What secrets are sitting in your AI agents' chats?

Check Claude Code, Codex and Cursor. It only reads, and nothing leaves your computer. It says which ones and in which chats, and never prints a whole secret. You don't need Kai for this. macOS and Linux.

```sh
curl -fsSL https://sameehj.github.io/kai/check.sh -o kai-check.sh
less kai-check.sh   # read it first
sh kai-check.sh
sh kai-check.sh --share   # counts only, safe to share
```

**Don't take our word for it.** On a Mac, macOS itself can forbid the script from using the network:

```sh
sandbox-exec -p '(version 1)(allow default)(deny network*)' sh kai-check.sh
```

It tells complete keys from cut-off or made-up ones, but it can't tell whether a key still works. It finds only secret formats that are hard to mistake, so a clean result doesn't mean there are none.

## Kai's limits

> **Limits:** a script can disguise a value before printing it, and Kai won't recognize it. Programs you run can read `.env`, so use test keys where you can. An unknown agent that hides itself counts as you. Internet connections are recorded, not blocked. Kai is not a sandbox. See [coverage](docs/COVERAGE.md) and [known escapes](docs/ESCAPES.md).

## What Kai does

- **Your agents use your `.env` without seeing it.** Your apps get the real values. The agent sees them hidden.
- **macOS blocks agents from your keys, logins and wallets,** also when an agent writes a script to read them: SSH and GPG keys, cloud, GitHub, package and AI logins, browser passwords and cookies, crypto wallets. `git`, `ssh`, `aws`, your browser and your wallet app keep working.
- **It connects Claude Code, Codex and Cursor by itself,** and recognises other agents by their signature, install path or name tag.
- **It tells you what it did:** what was hidden or stopped, and why. `kai why <id>` explains any stop.
- **It stays on your Mac.** No account and no cloud. No AI decides what to block.
- **Internet connections are recorded, not blocked.**

If Kai's program is missing, your agents keep working without its checks, and Kai says so when it can.

What each agent reports and what Kai checks: [docs/COVERAGE.md](docs/COVERAGE.md). What still gets through: [docs/ESCAPES.md](docs/ESCAPES.md).

## The menu-bar app

Kai lives in the menu bar. Click it for its health, today's numbers, your sessions and the latest stop. The full app adds the Now, Activity and Ask views.


- **Status first:** "Protecting your secrets", what is really running (Files, Internet), and what was hidden or stopped today. If something needs you, it says "Needs attention" and has one **Fix** button.
- **Today's numbers:** actions recorded, stops and (while Internet is on) connections.
- **Session rows:** each live session's last action, how long ago, its main count and its stops.
- **Latest stop:** "Kai stopped Claude Code's command · 1h". It opens the decision: what was stopped and why, **Retry would now be** (what Kai would decide if the agent tried again now), the narrow way to allow it, and **Not right** to mark a stop you think was wrong, so it's counted for the study.
  <p align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/stop-detail-dark.png" />
      <img src="assets/screenshots/stop-detail.png" width="560" alt="A stop's decision sheet: Kai stopped Claude Code reading .env; the reason; Retry would now be: stopped; what you can do; Technical details; and the buttons Allow for this session, Not right, Ask about this and Done." />
    </picture>
  </p>
- **Open Kai, Ask, Pause:** open the window, ask a question, or pause Kai's checks for 15 minutes or an hour (they resume by themselves).
- **Repair:** if an agent's hooks need repair, or Kai's program is missing, one click puts back Kai's program and hook launcher. It may ask for your password once.
- **Settings → Uninstall:** the only way to remove Kai (see [Uninstall](#uninstall)).

What each agent reports, and what Kai checks: [docs/COVERAGE.md](docs/COVERAGE.md).

The same from Terminal: `kai why <id>` explains a decision, `kai not-right <id>` marks it as wrong, and `kai stats --export` writes the study summary (counts only, no prompts, paths, commands or code) for you to review and send.

## Privacy and safety

**Ask Kai and the local model.** Ask Kai's answers are built from Kai's own records by fixed code. A model is optional and only rewords that answer, or picks which kind of question you asked from a fixed list. It can't make decisions, approve anything, change settings or add buttons. The local model (Qwen3.5 0.8B, about 500 MB) downloads only after you agree, from a pinned version, and Kai checks its SHA-256 before use. It runs on your Mac with no network access. It sees your question and Kai's short answer, never file contents or full commands. Nothing it reads or writes is logged. If the model fails or changes a number, Kai shows its own answer instead. Coverage limits are always shown by Kai, not by the model. Delete the model any time from the model menu in Ask Kai.

*Current limit:* the model runs inside the Kai app process. A future version may move it into a separate sandboxed helper.

## Install

**macOS 13 or later; Linux and Windows aren't supported.** Works with Claude Code, Codex and Cursor.

1. **Download** `Kai-<version>.pkg` from the [latest release](https://github.com/sameehj/kai/releases/latest); all are on the [Releases page](https://github.com/sameehj/kai/releases), and double-click it. It installs the Kai app and the `kai` command.
2. **Open Kai** (Applications → Kai). It lives in the menu bar. Open Kai: it connects the agents it finds. Turn any off in Settings → Agents. In Setup, turn on **Files** (agents can't open your keys, logins and wallets) and **Internet** (Kai records where agents connect; nothing is blocked).
3. **Approve Kai's extensions** when macOS asks, and Full Disk Access for Files. After an update, macOS may ask for a restart.
   - macOS 13–14: System Settings → Privacy & Security, then click Allow next to Kai.
   - macOS 15: System Settings → General → Login Items & Extensions → Network Extensions, then turn Kai on.
4. **Alternatively, add Kai's checks from Terminal** (the app already did this for the agents it found):
   ```sh
   kai install claude      # and/or: kai install codex, kai install cursor (or: kai install all)
   kai doctor              # each agent should show a ✓
   ```
   Codex runs hooks only after you trust them: open Codex, run `/hooks`, and trust Kai's.

`kai status` shows what's checked, per agent, at any time.

### Verify the download (optional)

Download `Kai-<version>.pkg.sha256` from the same release into the same folder, then:

```sh
shasum -a 256 -c Kai-<version>.pkg.sha256            # "Kai-<version>.pkg: OK"
spctl --assess --type install -vv Kai-<version>.pkg  # "source=Notarized Developer ID"
```

### When Kai stops something

The message says what Kai stopped, why, and the narrow way to allow it if it was intended (one agent, one operation, one target, with an expiry); see [Allow and block, narrowly](#allow-and-block-narrowly). The agent is told the same, and to ask you instead of trying another way.

### Uninstall

**Preferred uninstall: Kai → Settings → Uninstall.** It removes your agents' hooks, the Internet filter and Kai's program, checks each step, and lists anything left (sometimes "Restart needed"). Then move Kai.app to the Trash.

If the app is already gone, run `kai uninstall all` in Terminal to remove Kai's hooks from your agents, then reinstall Kai and uninstall from Settings, or [contact us](https://github.com/sameehj/kai/issues).

**Don't delete Kai's files by hand** (for example `sudo rm` of `/usr/local/bin/kai` or the hook launcher). That leaves your agents' hooks behind: they keep working, but nothing is checked, and each call shows "Kai is missing: its checks are off".

All releases: [github.com/sameehj/kai/releases](https://github.com/sameehj/kai/releases). From source: `make && sudo make install` (C compiler and `make`).

## See it work

```sh
kai demo          # each installed agent's real hook, on a temporary fake secret
kai demo --live   # a real agent session reads the fake secret, and Kai's log confirms the stop
                  # (uses the agent and its model quota)
```

`kai demo` shows the hook works when called. `kai demo --live` also shows the agent calls it, and sets *Live verification* in `kai status`.

## `.env` files: use, not see

In Claude Code, your agent can use your `.env` without seeing the values. Commands run through Kai's shell wrapper (`CLAUDE_CODE_SHELL_PREFIX`), which hides `.env` values in their output (`<kai-hidden:NAME>`); the programs your agent runs still get the real values. Reading `.env` shows the names with the values hidden. To add a setting, run `kai env add NAME=value` in your own Terminal. In Codex, Cursor and other agents, use `kai run -- <command>` and `kai show <file>`. A script can disguise a value before printing it, and Kai won't recognize it, so use test keys where you can.

## Allow and block, narrowly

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

Grants are intended to be scoped to one agent, operation, target and expiry within the supported hook policy. A file grant follows that exact file: if it's replaced or re-linked, the grant stops applying. A read grant doesn't allow writing or uploading the file. `allow-fetch` governs only the agent's fetch tool, never other connections to that host.

## What's checked

Exactly what each agent reports to Kai, at which stage, whether Kai can stop it, the known bypasses, and the evidence (live or synthetic): **[docs/COVERAGE.md](docs/COVERAGE.md)**. `kai status` shows the same per agent: Installed, Configured, Trusted, Self-test and Live verification.

## Known limits

- A script can disguise a value before printing it, and Kai won't recognize it. Programs you run can read `.env`. An unknown agent that hides itself counts as you.
- Hooks run with your permissions, and a program an agent writes can get around them. Files protection covers that for your keys, logins and wallets, not for other files.
- Kai checks only what an agent reports to its hooks: not tool results, not the agent's other model traffic.
- Kai's rules and policy are files a program with your permissions can edit. Kai notices some policy changes made outside Kai (`kai doctor`), never all, and prevents none.
- Internet connections are recorded, not blocked. The clipboard and the screen aren't protected from programs an agent writes. Kai doesn't detect malicious skills.
- No browser coverage: Kai doesn't check AI chat sites in a browser (the Chrome extension was removed). `kai uninstall chrome` removes one an earlier Kai installed.
- Screen and app control: Kai stops the commands and tools it recognizes (`screencapture`, `ffmpeg`/`sox` recording, `osascript` telling any app, computer-use tools) and names the app; you allow them per app. With the Kai app, those allows are made in the app (each agent's page), not with `kai allow-capture`. A program the agent writes can call the capture APIs directly. Kai can't change macOS privacy prompts: macOS grants these permissions per app, so every agent run in Terminal, iTerm or Cursor inherits what that app holds (`kai doctor` lists them where it can read them).

## What “Triple Zero” does — and does not — promise

**Zero Trust** describes the goal of narrow, explicit authorization at supported boundaries; it is **not** a claim of NIST compliance, universal containment or exfiltration prevention. **Zero Exposure** means agents use secrets without seeing them; a disguised value can still get through. **Zero Friction** means designing to avoid needless interruptions; it is **not** a zero-false-positive guarantee. These distinctions matter most when a check is missing, bypassed or disabled.

## Design references

Kai is designed with reference to, and does not claim compliance with:

- [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) (Zero Trust Architecture): explicit, per-request decisions and least privilege;
- the [Model Context Protocol specification](https://modelcontextprotocol.io/specification): MCP tool calls are named and checked per server and tool;
- the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/): sensitive information disclosure, excessive agency, prompt injection;
- [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325) (TLS recommendations) and [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) (service identity in TLS): how the app's Internet protection names the site a connection is for.

## Roadmap

- **Next: Files protection.** OS-level protection for files, closing the gap left by scripts an agent writes, is not included in this release (in private testing).
- **With the app: capture inside agent process trees.** Blocking screen, microphone and camera capture tools started inside an agent's process tree through Endpoint Security, and a notice when an agent host app's privacy permissions change, where macOS provides the event on the target version.
- Later: team policy, Linux, and Windows.

Roadmap items are plans, not delivered guarantees. The historical overview (pre-v0.2, including since-removed features): [docs/OVERVIEW.md](docs/OVERVIEW.md).

## Contribute

Contributions are welcome: detectors, integrations, documentation and adversarial test cases. See [`CONTRIBUTING.md`](CONTRIBUTING.md). Contributors sign a CLA to support the open-source and commercial licensing options.

## License and security

Kai is offered under **GPL-3.0-only** or a separate commercial license. See [`LICENSE`](LICENSE) and [`COMMERCIAL.md`](COMMERCIAL.md). “Kai” and its logo are trademarks; see [`TRADEMARKS.md`](TRADEMARKS.md).

Found a vulnerability? Please use the disclosure process in [`SECURITY.md`](SECURITY.md), not a public issue.