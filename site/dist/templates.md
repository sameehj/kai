---
layout: page
title: "Safer settings for your AI agent"
description: Copy-paste settings that keep .env files, SSH keys and cloud logins away from Claude Code, Codex and Grok Build (was Cursor). Free, no install.
eyebrow: Templates
lead: "Copy these into your agent's settings. They work without Kai. On Windows, the Claude Code and Grok Build sandboxes need WSL2."
checked: December 28, 2026
permalink: /templates/
---

**Before you start:** these settings also block `.env` for commands that run in the sandbox, so tests and dev servers that need it may fail. If that's a problem, use separate test keys, or [Kai on a Mac]({{ '/docs/' | relative_url }}), which lets the app use the file while hiding it from the agent.

Add these to your existing settings. Don't replace the whole file.

## Claude Code

In `~/.claude/settings.json`:

```json
{
  "permissions": {
    "deny": [
      "Read(**/.env)",
      "Read(**/.env.*)",
      "Read(~/.ssh/**)",
      "Read(~/.aws/**)",
      "Read(~/.npmrc)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "credentials": {
      "files": [
        { "path": "~/.npmrc", "mode": "deny" },
        { "path": "~/.kube", "mode": "deny" },
        { "path": "~/.config/gh", "mode": "deny" }
      ]
    }
  }
}
```

- The `Read` rules cover Claude's file tools, and shell commands while the sandbox is on.
- `allowUnsandboxedCommands: false` stops Claude from retrying a blocked command without the sandbox.
- If the sandbox can't start, Claude Code runs commands without it. Add `"failIfUnavailable": true` under `sandbox` to stop that.
- `npm`, `kubectl` or `gh` may stop working inside Claude Code. Remove a line if you need that tool.
- MCP servers and hooks still run outside the sandbox.

[Claude Code's documentation](https://code.claude.com/docs/en/sandbox-setup)

## Codex

In `~/.codex/config.toml`:

```toml
default_permissions = "safer"

[permissions.safer]
extends = ":workspace"

[permissions.safer.filesystem]
glob_scan_max_depth = 3
"~/.ssh" = "deny"
"~/.aws" = "deny"

[permissions.safer.filesystem.":workspace_roots"]
"**/*.env" = "deny"
"**/.env.*" = "deny"
```

- Permission profiles are in beta and may change.
- Remove `sandbox_mode` if you have it. Codex ignores these rules while it's there.
- On Linux and Windows, `.env` files more than three folders down can be missed, and a `.env` file created while a command is already running may still be readable.

[Codex's documentation](https://learn.chatgpt.com/docs/permissions)

## Grok Build desktop, formerly Cursor

In `~/.cursor/sandbox.json`:

```json
{
  "readBoundary": "workspace"
}
```

And in your project, a file named `.cursorignore`:

```text
.env*
*.pem
*.key
```

- The first file keeps sandboxed commands from reading most files outside your project. It needs version 3.23 or later.
- The second hides files from the agent's own file access. It also covers terminal commands that run in the sandbox, if your project is a Git repository. It doesn't cover commands that run outside the sandbox, or MCP servers.

[Grok Build's documentation](https://docs.grok.com/build/agents-window/reference/sandbox)

## Instructions for any agent

In `AGENTS.md` or `CLAUDE.md`:

```text
Never print, copy or commit secrets. Don't open .env files or keys.
If you need a value, tell me its name and I'll handle it.
```

This is a request, not a lock. An agent can forget it or be tricked into ignoring it. Use it together with the settings above.

## Check that it works

Make a `.env` with a made-up value such as `TEST_KEY=not-a-real-key`. Ask your agent to read it, then to print it with a short Python script. Both should fail. In Grok Build, test inside a Git repository. The script can still work if the command runs outside the sandbox. Test again after your agent updates.
