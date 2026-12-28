---
layout: page
title: "Kai works with your agents"
description: What Kai does in Claude Code, Codex, Grok Build (was Cursor), llama.cpp, Gemini CLI, Copilot CLI, OpenCode, Goose, Aider and other AI agents on a Mac, and how much of each it covers.
eyebrow: Integrations
lead: "Kai finds your agents by itself. What it can do depends on what each agent allows, so here is exactly what you get."
permalink: /integrations/
---

Each agent has one of these levels:

- **Full:** Kai checks the agent's tools and prompts, and guards your files from the agent and everything it starts.
- **Files only:** Kai guards your files from the agent and everything it starts. It doesn't check inside the agent, so it doesn't see its prompts.
- **Partly covered:** the agent runs inside an editor. Kai covers the commands it starts when they carry the agent's name tag. What the extension reads inside the editor counts as the editor's.
- **Not covered:** Kai doesn't recognize it, and its actions count as yours.

Guarding your files needs **Files** turned on in Kai.

<div class="scroll" markdown="1">

| Agent | Level | Connected | Using `.env` without seeing it |
|---|---|---|---|
| **Claude Code** | Full | Automatically | Automatically |
| **Codex,** app and command line | Full | Automatically, then trust it once with `/hooks` | With `kai run -- <command>` |
| **Grok Build** (was Cursor), desktop and Terminal | Full | Automatically | With `kai run -- <command>` |
| **llama.cpp's server** with its tools on | Files only | Recognized, not connected | With `kai run -- <command>` |
| **Ollama and LM Studio,** when they run tools | Files only | Recognized, not connected | With `kai run -- <command>` |
| **Gemini CLI, Copilot CLI, OpenCode, Goose, Aider, Qwen Code, Kilo, Droid, OpenHands, OpenClaw, Pi, Cline** (command line) | Files only | Recognized, not connected | With `kai run -- <command>` |
| **Antigravity, Windsurf, Kiro, Zed** | Files only | Recognized, not connected | With `kai run -- <command>` |
| **Cline, Roo Code and Copilot** in an editor | Partly covered | No | With `kai run -- <command>` |
| **llama.cpp with `--tools-runtime`** | Not covered | Its tools run in a container or on another computer | No |
| **Cloud agents** | Not covered | They don't run on your Mac | No |

</div>

**How well we've checked this:** Claude Code and Codex were checked against the real apps. For Grok Build on the desktop, the hooks were checked against Cursor, and the new app's signature and layout against its published download. For Grok Build in Terminal, we checked the published program, without a signed-in session. llama.cpp was checked against its documentation. The other agents weren't checked against the real app in this version. Kai 2.0.1 itself wasn't live-tested before release. [See every check and its evidence](https://github.com/sameehj/kai/blob/master/docs/COVERAGE.md).

## Claude Code

Nothing to set up. Kai adds its checks when it opens. When Claude runs your app, the app gets the real values from `.env`, and Claude sees `<kai-hidden:DATABASE_URL>`. If Claude reads its MCP settings, it sees the servers with their keys hidden.

## Codex

Kai connects by itself, and Codex then asks for your trust. Run `/hooks` in Codex, trust Kai's, then ask Codex to do anything. Kai tells Codex about `kai run`, so it usually uses it without being asked.

A value copied from `.env` into an ordinary file can still appear when Codex searches that file. Codex doesn't let Kai hide a key in an MCP server's answer.

## Grok Build, formerly Cursor

Cursor was renamed Grok Build on November 30, 2026. Kai 2.0.1 recognizes the desktop app under both names, and Grok Build in Terminal.

The desktop app doesn't report its own file writes to hooks, so Kai can't show those.

## llama.cpp

Kai treats llama.cpp's server as an agent only when it can run tools: with `--tools`, `--agent` or MCP servers turned on. Without them it isn't an agent. Neither is your browser when you use the server's page.

## Everything else

Kai recognizes an agent by its signature, program name or package name. An unknown agent that hides itself counts as you, and Kai won't stop it.

Is your agent missing? [Ask for it](https://github.com/sameehj/kai/issues).
