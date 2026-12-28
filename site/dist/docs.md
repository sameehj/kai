---
layout: page
title: "Using Kai"
description: Install Kai on a Mac, connect your agents, use a .env without showing it, allow something Kai stopped, uninstall, and know the limits.
eyebrow: Docs
lead: "Install it, connect your agents, and know what it can't do. For Kai 2.0 on macOS 13 or later."
permalink: /docs/
---

[Install](#install) · [Use a `.env`](#use-a-env-without-showing-it) · [When Kai stops something](#when-kai-stops-something) · [Keys and login tools](#certificates-test-keys-and-login-tools) · [Limits](#limits) · [Uninstall](#uninstall)

## Install

1. [Download Kai](https://github.com/sameehj/kai/releases/latest) and open the `.pkg`.
2. Open Kai. It connects the agents it finds. Turn on **Files** and **Internet**.
3. Approve what macOS asks for. It may ask you to restart.
4. In Codex, run `/hooks`, trust Kai's, then ask Codex to do anything.
5. Restart any agent sessions that are already open.

Then see it stop a fake secret:

```sh
kai demo
```

**Files** is what lets macOS block your keys. Without it, Kai checks only what each agent reports.

## Use a .env without showing it

**In Claude Code,** it's automatic. Your app gets the real value, and Claude sees a label:

```text
Your app gets:     DATABASE_URL=<the real value>
Your agent sees:   DATABASE_URL=<kai-hidden:DATABASE_URL>
```

**In other agents,** the command runs through Kai:

```sh
kai run -- npm test
kai show .env
```

**To add a setting,** run this in your own Terminal:

```sh
kai env add NAME=value
```

## When Kai stops something

Kai says what it stopped, why, and how to allow it. If you meant it to happen, allow just that one thing, for a limited time:

```sh
kai allow-file ./.env --read --agent claude --for 1h
```

`kai why <id>` explains a stop. `kai not-right <id>` marks it as a mistake. `kai undo` takes back your last change.

Kai will sometimes stop something it shouldn't. [Please report it](https://github.com/sameehj/kai/issues).

## Certificates, test keys and login tools

**Certificates** and public keys are open to your agents. A private key in a project is open when anyone can download it with the project, or when you say it's a test key. Kai asks once per project, and again only for new or changed keys. To check whether a project is public, Kai asks the project's own Git host. You can turn that off in **Settings → Advanced → Permissions**.

**Login tools** such as `git` and `ssh` use their own logins. When Kai can't verify the copy an agent runs, the command stops and Kai shows a card. Allow it with Touch ID, and let the agent try again. Kai asks again only if that copy changes. Tools that run as scripts, such as `aws` and `npm`, are asked about once a day.

## Limits

- **Programs you run can read `.env`,** and could send it somewhere. Use test keys where you can.
- **A script can disguise a value** before printing it, and Kai won't recognize it.
- **Short values aren't hidden.** Kai skips values under 8 characters, and plainly safe ones such as `true` or `localhost`.
- **An unknown agent that hides itself counts as you.**
- **Internet connections are recorded, not blocked.**
- **Kai doesn't stop destructive commands** such as `rm -rf` in your project.
- **MCP keys:** Kai hides the keys in the settings files of the agents it knows, but an MCP server can still use its key however it was written to. Codex doesn't let Kai hide a key in an MCP answer. `git diff` can show a key written in a project's own `.mcp.json`.
- **Some agents are covered less than others.** [See each agent's level]({{ '/integrations/' | relative_url }}).
- **The clipboard and the screen** aren't protected from programs an agent writes.
- **Kai doesn't detect malicious skills.**

Kai isn't a sandbox. We publish [the ways around it that we know of](https://github.com/sameehj/kai/blob/master/docs/ESCAPES.md). If you find another, [tell us privately](https://github.com/sameehj/kai/blob/master/SECURITY.md).

## Uninstall

In Kai, open **Settings → Uninstall**. It removes the hooks, the extensions and Kai's program, moves Kai to the Trash, and lists anything left. If it says Kai wasn't moved, move it yourself. Don't delete Kai's other files by hand.

## More

- [Full guide](https://github.com/sameehj/kai/blob/master/docs/GUIDE.md), including how to verify your download
- [What's checked in each agent](https://github.com/sameehj/kai/blob/master/docs/COVERAGE.md)
- [Threat model](https://github.com/sameehj/kai/blob/master/docs/THREAT_MODEL.md)
- [Privacy]({{ '/privacy/' | relative_url }})
- [Words we use]({{ '/glossary/' | relative_url }})
