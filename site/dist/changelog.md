---
layout: page
title: "What's new in Kai"
description: Changes in each Kai release, in plain words, with links to the full notes.
eyebrow: Changelog
lead: "The main changes in each release. The full list is on GitHub."
permalink: /changelog/
---

## Free check for Windows · December 2026

The [free check]({{ '/check/' | relative_url }}) for keys in saved chats now runs on Windows 10 and 11, as well as Mac and Linux.

## Kai 2.0.1 · December 28, 2026

**Please update. This version includes security fixes.**

- **Fewer wrong stops with certificates and test keys.** Kai looks at what a `.pem` or `.key` file holds. Certificates are open, and so are keys of a public project. For a private project, Kai asks once whether they're test keys.
- **Approve a login tool once, with Touch ID,** when Kai can't verify your copy of a tool such as GitHub CLI. Tools that run as scripts, such as `aws` and `npm`, are asked about once a day.
- **More agents recognized:** Grok Build (was Cursor) under its new name and in Terminal, llama.cpp's server when its tools are on, Copilot CLI, Cline, Qwen Code, Kilo, Droid, OpenHands, OpenClaw, Roo Code and Pi. [How much of each is covered]({{ '/integrations/' | relative_url }}).
- **MCP settings show their servers with the keys hidden.** Your app and your servers get the real ones.
- **Agents can update themselves and their plugins** without a stop.
- **Pause means paused,** and every stop says what happened in the right words.

**Know this:** this version wasn't installed or live-tested before release. Its automated tests passed, and the package is signed and notarized. Speed during large builds wasn't measured, and most agents weren't tried in the real app.

[Full 2.0.1 notes](https://github.com/sameehj/kai/releases/tag/v2.0.1)

## Kai 2.0.0

- **Your agents can use your `.env` without seeing the values.** Automatic in Claude Code. With `kai run` in other agents.
- **With Files on, macOS itself blocks keys, logins and crypto wallets,** also for scripts an agent writes.
- **Kai finds your agents by itself.**
- **Fewer false stops.** Example keys in scripts and docs no longer stop an agent.
- **Much less CPU** while agents open files.
- **Uninstalling no longer breaks Claude Code.**

[Full 2.0.0 notes](https://github.com/sameehj/kai/blob/master/docs/release/2.0.0.md)

## Earlier versions

[Every release](https://github.com/sameehj/kai/releases) · [Full changelog](https://github.com/sameehj/kai/blob/master/CHANGELOG.md)
