---
layout: page
title: "Kai and hook guards"
description: How Kai differs from HOL Guard, omamori, kiteguard, Agent Guard and Agent credential guard, and why hooks alone can't protect a key from a script.
eyebrow: Compare
lead: "Hooks check what an agent asks to do. Kai uses them too. We also measured what they miss."
checked: December 28, 2026
parent_url: /compare/
parent_title: All comparisons
permalink: /compare/hook-guards/
---

**The short answer.** A hook is a checkpoint inside the agent: before each action, the agent asks a tool like Kai or HOL Guard whether to continue. Hooks are quick, simple and useful. But they see the request, not what happens after. For keys, logins and wallets, Kai adds a second check in macOS itself, once you turn on **Files**.

## What a hook can't see

Ask an agent to run `cat ~/.ssh/id_ed25519`, and a good hook stops it. Now the agent writes a small script that opens the same file, and runs `python3 fix.py`. The hook sees only `python3 fix.py`.

This is true of hooks in general, including Kai's. HOL Guard now adds a sandbox for this on macOS, described below. We test ours in public: **Kai's hooks alone stop [29 of 65 escape attempts](https://github.com/sameehj/kai/blob/master/docs/ESCAPES.md).** Agent credential guard says the same about itself: it sees the command, not what a program does once it's running.

Kai 2.0 adds Files protection for this. You turn it on when you set Kai up. It uses Apple's Endpoint Security, so macOS checks the file when it's opened, whoever opens it: the agent, its command, or its script.

## Side by side

<div class="scroll" markdown="1">

| | Agents | Main job | Script opens your SSH key | `.env` | Where it runs |
|---|---|---|---|---|---|
| **Kai 2.0** | Hooks: Claude Code, Codex, Grok Build (was Cursor). macOS blocking: these and [others]({{ '/integrations/' | relative_url }}) | Keys, logins, wallets and `.env` | **Blocked by macOS,** with Files on | Usable, values hidden | macOS |
| **HOL Guard** | 17 agents | Reviews commands, files, packages, MCP tools | On macOS, its sandbox blocks this for commands it can't prove safe. On by default for Claude Code, Codex and Oh My Pi, but not when the agent's own sandbox is on. Elsewhere, sees only what the agent reports | Reviewed when requested. Blocked for sandboxed commands | macOS, Linux, Windows |
| **omamori** | Claude Code, Codex, Cursor, others in part | Destructive commands | Not its purpose | Not its purpose | macOS |
| **kiteguard** | Claude Code, Cursor, Gemini CLI | Risky commands, keys, personal data | Sees only what the agent reports | Blocked when requested | macOS, Linux. A Windows build is published |
| **Agent Guard** | Claude Code, Codex | Keeping secrets out of output and Git | Sees only what the agent reports | Risky reads blocked, output masked | Apple silicon Macs, Linux |
| **Agent credential guard** | Claude Code, Codex, Cursor | Commands that take credentials | Sees only what the agent reports | No rule for it | macOS |

</div>

## What they do that Kai doesn't

**[HOL Guard](https://github.com/hashgraph-online/hol-guard)** covers more agents through hooks and more kinds of risk: package installs, plugins, MCP servers and browser actions. It also runs on Windows and Linux. On macOS it can run commands in a sandbox with no network, and undo what they changed. It has a paid cloud service for sharing history and team rules, and local protection doesn't need it. Its documentation is open about what it doesn't see for each agent.

**[omamori](https://github.com/yottayoshida/omamori)** protects your work. It sends most `rm -rf` deletions to the Trash, saves your changes before `git reset --hard`, and blocks a forced push. Kai has no rules for these today. We found no rules for secrets in its documentation, so the two can fit together.

**[kiteguard](https://github.com/DhivakaranRavi/kiteguard)** also looks for personal data, such as credit card numbers, in prompts.

**[Agent Guard](https://github.com/94soon/agent-guard)** scans what an agent is about to commit, so a key doesn't end up in Git history. Kai doesn't do that.

**[Agent credential guard](https://github.com/IgorGanapolsky/agent-credential-guard)** is free and open source, with a clear list of the commands it blocks.

## Which should you choose?

**Choose a hook guard if** you want warnings about risky commands, you use Windows or Linux, or you can't install a system extension on your Mac.

**Choose Kai if** your main worry is keys, logins and `.env` files, and you want them protected from scripts as well as from direct requests. HOL Guard's sandbox also covers scripts in some setups on macOS.

Two hook tools can run side by side in most agents. We've only tested Kai's own hooks, so check that both still answer after you install the second.
