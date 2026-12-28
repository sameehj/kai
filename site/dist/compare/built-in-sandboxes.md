---
layout: page
title: "Kai and your agent's own sandbox"
description: What the sandboxes in Claude Code, Codex and Grok Build protect by default, what they leave readable, and what Kai adds on a Mac.
eyebrow: Compare
lead: "Claude Code, Codex and Grok Build can all limit their own commands. Turn that on. Then look at what's left."
checked: December 28, 2026
parent_url: /compare/
parent_title: All comparisons
permalink: /compare/built-in-sandboxes/
---

**The short answer.** Your agent's own sandbox is good at limiting where commands write and connect. By default, all three leave some or all of your secrets readable. Kai does the opposite job: it protects the secrets, for every agent it recognizes, and doesn't limit anything else.

## What each one does by default

<div class="scroll" markdown="1">

| | Claude Code | Codex | Grok Build desktop (was Cursor) | Kai 2.0 |
|---|---|---|---|---|
| **On by default** | No | Yes | Yes, for commands that run in the sandbox | You turn on Files during setup |
| **SSH keys** | Hidden from shell commands | Readable | Readable | Blocked |
| **AWS login** | Hidden from shell commands | Readable | Readable | Blocked |
| **npm and GitHub CLI logins** | Readable | Readable | Readable | Blocked for agents |
| **`.env` in the project** | Readable | Readable | Readable by the agent until you add a `.cursorignore`, according to its support team | Usable, values hidden |
| **Agent's own file tools** | Not in the sandbox | It reads through commands | Not in the sandbox, but the same read setting covers them | Checked |
| **MCP servers on your Mac** | Not in the sandbox | Separate controls | Not covered by ignore files | Blocked from protected keys when the agent starts them. A server can read the `.env` in its own folder |
| **Where commands can write** | Limited to the project and temporary folders | Limited to the project and temporary folders | Limited to the project and temporary folders | **Not limited** |
| **Where commands can connect** | Asks, or your permission mode decides | Off | Built-in list | **Recorded only** |

</div>

You can close many of these gaps yourself. Each agent has its own settings for it, and we keep [ready-made ones to copy]({{ '/templates/' | relative_url }}).

## Claude Code

The sandbox is off until you run `/sandbox`. Since version 2.1.341 it hides common credential folders from shell commands, including `~/.ssh`, `~/.aws` and Google Cloud. That's a real improvement. Some Claude Desktop sessions don't hide them yet.

[Anthropic's documentation](https://code.claude.com/docs/en/sandbox-reference) is clear about the rest. Logins for npm, the GitHub CLI, Docker and Kubernetes stay readable, because everyday commands need them. The Read tool, hooks and MCP servers run outside the sandbox. And Claude can ask to run a command again without the sandbox, which some modes approve for you.

It can also replace some keys with a placeholder and put the real one back when a request leaves for a site you allowed. On a Mac this works for environment variables, not for files. You list each key yourself.

## Codex

The Codex sandbox is on from the start and keeps the network off. It limits writing, not reading: without extra rules, commands can read files across your Mac.

[Permission profiles](https://learn.chatgpt.com/docs/permissions) let you deny `.env` files and folders such as `~/.ssh`. They're in beta, and Codex ignores them if you still use the older `sandbox_mode` setting.

## Grok Build, formerly Cursor

Cursor became Grok Build on November 30, 2026. The desktop app has a sandbox for commands, and its `readBoundary` setting starts at `system`. In that mode [`~/.ssh` is always readable](https://docs.grok.com/build/agents-window/reference/sandbox).

`.env` files are on its default ignore list, but its support team [says that list only affects indexing](https://forum.cursor.com/t/173145). To block the agent's own file access, add them to a `.cursorignore` file. That also [covers terminal commands that run in the sandbox](https://forum.cursor.com/t/162492), if your project is a Git repository. It doesn't cover commands that run outside the sandbox, or MCP servers. These answers are from before the rename, and [the documentation](https://docs.grok.com/build/agents-window/help/customization/ignore-files) still says `.env` is blocked by default, so test it yourself. The separate terminal app has its own sandbox, which is off by default.

## Use both

The two do different jobs:

- **The sandbox** limits writing and connecting.
- **Kai** keeps keys, logins and wallets blocked in every recognized agent, and lets your app use `.env` without the agent seeing it.

We haven't tested Kai with every sandbox setting. If something stops working, [tell us](https://github.com/sameehj/kai/issues).

**Choose only the built-in sandbox if** you use one agent, you're happy to keep its settings up to date, and you don't mind that denying `.env` also denies it to the commands the agent runs.
