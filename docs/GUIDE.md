<!-- SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial -->

# Using Kai

The details behind the [README](../README.md).

## The menu-bar app

Kai lives in the menu bar. Click it for its health, today's numbers, your sessions and the latest stop. The full app adds the Now, Activity and Ask views.

- **Status first:** "Protecting your secrets", what is really running (Files, Internet), and what was hidden or stopped today. If something needs you, it says "Needs attention" and has one **Fix** button.
- **Today's numbers:** actions recorded, stops and (while Internet is on) connections.
- **Session rows:** each live session's last action, how long ago, its main count and its stops.
- **Latest stop:** "Kai stopped Claude Code's command · 1h". It opens the decision: what was stopped and why, **Retry would now be** (what Kai would decide if the agent tried again now), the narrow way to allow it, and **Not right** to mark a stop you think was wrong, so it's counted for the study.
- **Open Kai, Ask, Pause:** open the window, ask a question, or pause Kai's checks for 15 minutes or an hour (they resume by themselves).
- **Repair:** if an agent's hooks need repair, or Kai's program is missing, one click puts back Kai's program and hook launcher. It may ask for your password once.
- **Settings → Uninstall:** the only way to remove Kai (see [Uninstall](#uninstall)).

What each agent reports, and what Kai checks: [docs/COVERAGE.md](COVERAGE.md).

The same from Terminal: `kai why <id>` explains a decision, `kai not-right <id>` marks it as wrong, and `kai stats --export` writes the study summary (counts only, no prompts, paths, commands or code) for you to review and send.

## Connect agents from Terminal

The app does this for the agents it finds. To do it yourself:

```sh
kai install claude      # and/or: kai install codex, kai install cursor (Grok Build), kai install grok (Grok Build in Terminal), or: kai install all
kai doctor              # each agent should show a ✓
```

Codex runs hooks only after you trust them: in Codex, run `/hooks`, trust Kai, then ask Codex to do anything. `kai status` shows what's checked, per agent, at any time.

## `.env` files: use, not see

In Claude Code, your agent can use your `.env` without seeing the values. Commands run through Kai's shell wrapper (`CLAUDE_CODE_SHELL_PREFIX`), which hides `.env` values in their output (`<kai-hidden:NAME>`); the programs your agent runs still get the real values. Reading `.env` shows the names with the values hidden. To add a setting, run `kai env add NAME=value` in your own Terminal. In Codex, Grok Build and other agents, use `kai run -- <command>` and `kai show <file>`. A script can disguise a value before printing it, and Kai won't recognize it, so use test keys where you can.

## MCP settings

An agent that reads its MCP settings (`.mcp.json`, `~/.claude.json`, `~/.codex/config.toml` and others) sees the servers with their keys hidden. To see a file that way yourself: `kai show <file>`. The app and its servers get the real keys. An MCP server can read the `.env` in its own folder; the agent can't.

## Certificates and test keys

Certificates and public keys are open. A private key in a project is open to your agents when anyone can download it with the project, or when you say it's a test key. Kai asks once per project, and again only for new or changed keys. Keys that Git ignores or doesn't track are listed separately and start unselected. `~/.ssh`, `~/.gnupg`, cloud logins and `.env` are never part of that question.

## Login tools

Kai lets `git`, `ssh`, `aws` and others use their own logins. When it can't verify the copy an agent runs, the agent's command stops and Kai shows a card: allow it with Touch ID and let the agent try again. An allowed copy stays allowed for all agents until the file changes. Tools that run as scripts, such as `aws`, `gcloud` and `npm`, are asked about once a day, in one question. Wallet tools (`solana`, `cast`) are asked about in every agent session. **Keep blocked** lasts until the tool changes; to undo either choice, open Settings → Advanced → Permissions.

## See it work

```sh
kai demo          # each installed agent's real hook, on a temporary fake secret
kai demo --live   # a real agent session reads the fake secret, and Kai's log confirms the stop
                  # (uses the agent and its model quota)
```

`kai demo` shows the hook works when called. `kai demo --live` also shows the agent calls it, and sets *Live verification* in `kai status`.

## When Kai stops something

The message says what Kai stopped, why, and the narrow way to allow it if it was intended (one agent, one operation, one target, with an expiry); see [Allow and block, narrowly](#allow-and-block-narrowly). The agent is told the same, and to ask you instead of trying another way.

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

## Verify the download (optional)

Download `Kai-<version>.pkg.sha256` from the same release into the same folder, then:

```sh
shasum -a 256 -c Kai-<version>.pkg.sha256            # "Kai-<version>.pkg: OK"
spctl --assess --type install -vv Kai-<version>.pkg  # "source=Notarized Developer ID"
```

## Uninstall

**Preferred uninstall: Kai → Settings → Uninstall.** It removes your agents' hooks, the Internet filter and Kai's program, checks each step, and lists anything left (sometimes "Restart needed"). Then move Kai.app to the Trash.

If the app is already gone, run `kai uninstall all` in Terminal to remove Kai's hooks from your agents, then reinstall Kai and uninstall from Settings, or [contact us](https://github.com/sameehj/kai/issues).

**Don't delete Kai's files by hand** (for example `sudo rm` of `/usr/local/bin/kai` or the hook launcher). That leaves your agents' hooks behind: they keep working, but nothing is checked, and each call shows "Kai is missing: its checks are off".

## Ask Kai and the local model

Ask Kai's answers are built from Kai's own records by fixed code. A model is optional and only rewords that answer, or picks which kind of question you asked from a fixed list. It can't make decisions, approve anything, change settings or add buttons. The local model (Qwen3.5 0.8B, about 500 MB) downloads only after you agree, from a pinned version, and Kai checks its SHA-256 before use. It runs on your Mac with no network access. It sees your question and Kai's short answer, never file contents or full commands. Nothing it reads or writes is logged. If the model fails or changes a number, Kai shows its own answer instead. Coverage limits are always shown by Kai, not by the model. Delete the model any time from the model menu in Ask Kai.

*Current limit:* the model runs inside the Kai app process. A future version may move it into a separate sandboxed helper.

## Limits in detail

- A script can disguise a value before printing it, and Kai won't recognize it. Programs you run can read `.env`. An unknown agent that hides itself counts as you.
- Hooks run with your permissions, and a program an agent writes can get around them. Files protection covers that for your keys, logins and wallets, not for other files.
- Kai checks only what an agent reports to its hooks: not tool results, not the agent's other model traffic.
- Kai's rules and policy are files a program with your permissions can edit. Kai notices some policy changes made outside Kai (`kai doctor`), never all, and prevents none.
- Internet connections are recorded, not blocked. The clipboard and the screen aren't protected from programs an agent writes. Kai doesn't detect malicious skills.
- No browser coverage: Kai doesn't check AI chat sites in a browser (the Chrome extension was removed). `kai uninstall chrome` removes one an earlier Kai installed.
- Screen and app control: Kai stops the commands and tools it recognizes (`screencapture`, `ffmpeg`/`sox` recording, `osascript` telling any app, computer-use tools) and names the app; you allow them per app. With the Kai app, those allows are made in the app (each agent's page), not with `kai allow-capture`. A program the agent writes can call the capture APIs directly. Kai can't change macOS privacy prompts: macOS grants these permissions per app, so every agent run in Terminal, iTerm or Cursor inherits what that app holds (`kai doctor` lists them where it can read them).

## Design references

Kai is designed with reference to, and does not claim compliance with:

- [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) (Zero Trust Architecture): explicit, per-request decisions and least privilege;
- the [Model Context Protocol specification](https://modelcontextprotocol.io/specification): MCP tool calls are named and checked per server and tool;
- the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/): sensitive information disclosure, excessive agency, prompt injection;
- [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325) (TLS recommendations) and [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) (service identity in TLS): how the app's Internet protection names the site a connection is for.
