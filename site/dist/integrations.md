---
layout: page
title: "Kai works with your agents"
description: What Kai 2.0 does in Claude Code, Codex, Cursor (now Grok Build), Gemini CLI, OpenCode, Goose, Aider, Windsurf and other AI agents on a Mac.
eyebrow: Integrations
lead: "Kai finds your agents by itself. What it can do depends on what each agent allows, so here is exactly what you get."
permalink: /integrations/
---

<div class="scroll" markdown="1">

| Agent | Connected | Keys, logins and wallets | Using `.env` without seeing it |
|---|---|---|---|
| **Claude Code** | Automatically | Blocked by macOS | Automatically |
| **Codex** | Automatically, then trust it once with `/hooks` | Blocked by macOS | With `kai run -- <command>` |
| **Cursor** (now Grok Build) | Automatically | Blocked by macOS | With `kai run -- <command>` |
| **Gemini CLI, OpenCode, Goose, Aider, Windsurf, Antigravity, Zed, Kiro** | Recognized, not connected | Blocked by macOS | With `kai run -- <command>` |
| **Copilot, Cline** and others inside an editor | No | Only for the programs they start | With `kai run -- <command>` |

</div>

Blocking by macOS needs **Files** turned on in Kai.

**How well we've checked this:** Kai's hooks were tested in real Claude Code and Codex sessions. For Cursor, they were tested with Cursor's own message format, not in a live session. In the fourth row, only Gemini CLI has been checked against a real installed copy. [See every check and its evidence](https://github.com/sameehj/kai/blob/master/docs/COVERAGE.md).

## Claude Code

Nothing to set up. Kai adds its checks when it opens. When Claude runs your app, the app gets the real values from `.env`, and Claude sees `<kai-hidden:DATABASE_URL>`.

## Codex

Kai connects by itself, and Codex then asks for your trust. Run `/hooks` in Codex and trust Kai's. Kai tells Codex about `kai run`, so it usually uses it without being asked.

A value copied from `.env` into an ordinary file can still appear when Codex searches that file.

## Cursor, now Grok Build

Cursor was renamed Grok Build on November 30, 2026. Kai 2.0 knows it by its old name. If Kai doesn't recognize your updated app, [tell us](https://github.com/sameehj/kai/issues).

Cursor doesn't report its own file writes to hooks, so Kai can't show those.

## Everything else

Kai recognizes an agent by its signature, where it's installed, or a name it gives its commands. An unknown agent that hides itself counts as you, and Kai won't stop it.

Is your agent missing? [Ask for it](https://github.com/sameehj/kai/issues).
