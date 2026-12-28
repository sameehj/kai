---
layout: page
title: "Which tool should keep your keys away from your AI agents?"
description: A sourced comparison of Kai with 19 other ways to keep API keys, SSH keys and .env files away from Claude Code, Codex, Grok Build (was Cursor) and other AI agents.
eyebrow: Compare
lead: "Kai and 19 other tools compared: what each one does by default, and where each one beats Kai."
checked: December 28, 2026
permalink: /compare/
---

**Why it matters.** Your agent needs your keys to run your app, fix the deploy and push the code. But once a key shows up in what the agent reads, it's in the conversation: sent to the AI provider, and often saved in plain text on your computer.

**The short answer.** Kai is built for one situation: you use AI agents on your own Mac, you want them to do real work with your keys, and you don't want them to see those keys. With Kai, the agent runs your app and fixes the bug, and the password never reaches the chat.

Three design choices follow from that:

1. **macOS does the blocking.** Once you turn on **Files** in Kai, your SSH keys, cloud logins, browser passwords and wallets are blocked by the operating system, so a script the agent writes is blocked too.
2. **You don't start your agents differently.** No wrapper, no container, no profile for each agent.
3. **Your agent can use a `.env` without seeing it.** Your app gets the real value. The agent sees `<kai-hidden:NAME>`.

<figure class="narrow"><img src="{{ '/assets/screenshots/kai-window-dark.png' | relative_url }}" alt="Kai's menu bar window. Protecting your secrets. Files on, Internet recording. Codex tried to read your SSH key, and Kai stopped it." width="320"><figcaption>Kai in the menu bar. Example data.</figcaption></figure>

Other tools do one or two of these well, and some do things Kai doesn't. If you need strict containment, network blocking, Linux or Windows, or undo, another tool here is the better choice. We say which.

> **What this is based on.** We read each tool's own documentation, and its source code where it's public. We haven't yet run them all side by side. When we do, we'll publish the results, including the tests Kai loses.

## Five ways to solve the problem

<div class="scroll" markdown="1">

| | Kai | Your agent's own sandbox | A sandbox you launch | Hook guards | Password managers |
|---|---|---|---|---|---|
| **Examples** | Kai 2.0 | Claude Code, Codex, Grok Build | Agent Safehouse, nono, Fence, Docker | HOL Guard, omamori, kiteguard | 1Password, Doppler, Infisical |
| **What does the blocking** | macOS, plus agent hooks | The operating system | The operating system or a virtual machine | The agent, before each action. HOL Guard and omamori add their own layer | Nothing is blocked. The key isn't in a file |
| **Blocks a script the agent writes from opening your SSH key** | Yes, once Files is on | Yes, once set up | Yes | Not through hooks: they see the command, not what the script opens. HOL Guard adds a sandbox on macOS for some agents | Yes, if no key file is left on disk |
| **One setup for all your agents** | Yes, for agents Kai recognizes | No, one per agent | Varies. Fence uses one set of rules, nono a profile per agent | Usually | Yes |
| **Agents start the same way** | Yes | Yes | No | Mostly | Your app starts differently |
| **App uses `.env`, agent doesn't see it** | Yes. Automatic in Claude Code, `kai run` in others | Possible for some keys, with setup | Some, by adding keys to web requests | A few hide values in output | Not on its own. There's no plain file, but an agent can still read values you've unlocked |
| **Blocks network connections** | **No, records only** | Yes, or asks first | Most can | Some commands. HOL Guard's sandbox has no network | No |
| **Limits files that aren't secrets** | **No** | Yes, mostly writes | Yes | Some commands | No |

</div>

## Every tool, one row each

What each tool does **by default**, before you add your own rules.

<div class="scroll" markdown="1">

| Tool | How it works | Runs on | Keys in your home folder | `.env` in your project | Network |
|---|---|---|---|---|---|
| **[Kai](https://github.com/sameehj/kai) 2.0** | macOS blocks recognized agents and their scripts; hooks add checks. You turn on Files during setup | macOS 13+ | Blocked, once Files is on | Usable without being seen. Automatic in Claude Code, `kai run` in others | Recorded, not blocked |
| **[Claude Code sandbox](https://code.claude.com/docs/en/sandboxing)** | OS sandbox for shell commands. Off until you turn it on | macOS, Linux, WSL2 | SSH, AWS and some others hidden from shell commands, except in some Claude Desktop sessions. npm, GitHub CLI, Docker and Kubernetes logins stay readable | Readable | Asks, or follows your permission mode |
| **[Codex sandbox](https://learn.chatgpt.com/docs/sandboxing)** | OS sandbox for commands. On by default | macOS, Linux, Windows | Readable until you add a deny rule | Readable until you add a deny rule | Off |
| **[Grok Build sandbox](https://docs.grok.com/build/agents-window/reference/sandbox)** (desktop, was Cursor) | OS sandbox for commands | macOS, Linux | `~/.ssh` readable by default | Readable by the agent until you add a `.cursorignore`, according to its support team | Built-in list of allowed sites |
| **[Agent Safehouse](https://github.com/eugene1g/agent-safehouse)** | You launch the agent inside a macOS sandbox | macOS | Most of your home folder is blocked. GitHub CLI and npm logins stay readable | Readable until you add a deny rule | Open |
| **[nono](https://github.com/nolabs-ai/nono)** | You launch the agent inside an OS sandbox | macOS, Linux, WSL2 | Blocked. The Claude Code profile can use your Mac's login keychain | Readable until you add a rule | Open. Can filter sites |
| **[Fence](https://github.com/fencesandbox/fence)** | You launch any command inside an OS sandbox | macOS, Linux | Most blocked with the `code` template. npm and GitHub CLI logins stay readable | Readable until you add a deny rule | Blocked unless allowed |
| **[sandbox-runtime](https://github.com/anthropics/sandbox-runtime)** (Anthropic) | You launch any command inside an OS sandbox | macOS, Linux, Windows (alpha) | Readable until you add a deny rule | Readable until you add a rule. On Linux it can swap in a placeholder | Blocked unless allowed |
| **[Docker Sandboxes](https://docs.docker.com/sandboxes/)** | The agent runs in a small virtual machine | macOS 14+ (Apple silicon), Windows 11, Ubuntu 24.04+ | Out of reach | Visible if it's in the folder you share | Blocked unless allowed. You pick a starting set of rules |
| **[Leash](https://github.com/strongdm/leash)** (StrongDM) | The agent runs in a container, with written policies | macOS, Linux, WSL | Out of reach unless you share them | Visible in the shared folder | Open until you write rules |
| **[HOL Guard](https://github.com/hashgraph-online/hol-guard)** | Reviews actions through each agent's hooks. On macOS, also runs some commands in a sandbox | macOS, Linux, Windows | Reviewed when the agent asks for them. Blocked for sandboxed commands | Reviewed when the agent asks for it. Blocked for sandboxed commands | Reviews commands. None inside its macOS sandbox |
| **[omamori](https://github.com/yottayoshida/omamori)** | Hooks and command shims against destructive commands | macOS | Not its purpose | Not its purpose | Not its purpose |
| **[kiteguard](https://github.com/DhivakaranRavi/kiteguard)** | Hooks for Claude Code, Cursor and Gemini CLI | macOS, Linux. A Windows build is published | Reads through hooks blocked | Reads through hooks blocked | Some commands |
| **[Agent Guard](https://github.com/94soon/agent-guard)** | Hooks for Claude Code and Codex, plus Git checks | Apple silicon Macs, Linux | Common key files blocked when the agent asks for them | Risky reads blocked, output masked | No |
| **[Agent credential guard](https://github.com/IgorGanapolsky/agent-credential-guard)** | Hooks for Claude Code, Codex and Cursor | macOS | Commands that reach for them blocked | No rule for it | Some commands |
| **[Secure Agent](https://github.com/cavi-ai/secure-agent)** | Hooks, a local proxy and macOS file monitoring | macOS 14+, partly Linux | Mostly watched. Some direct reads are blocked, the rest is a setting | Watched. Blocking is a setting | Watched. Can block keys in traffic you route through it, if you turn it on |
| **[Qpoint](https://qpoint.io/)** | A sensor on each computer | macOS, Windows, Linux | Blocked | Blocked, or read with placeholders | Rules you set |
| **[1Password](https://www.1password.dev/get-started/secure-ai-access)** | Keeps keys in a vault, not in files | Mac and Linux for AI features, partly Windows | Its SSH agent keeps keys out of files | No plain file. Values loaded when needed | No |
| **[LuLu](https://github.com/objective-see/LuLu)** | A firewall for the whole Mac | macOS | No | No | Asks about new apps, then allows or blocks |
| **[Santa](https://github.com/northpolesec/santa)** | Decides which programs run and which files they open | macOS | Only with rules you write | Only with rules you write | Only with its paid service |

</div>

## Where Kai is stronger

**Your agent can use your `.env` without seeing it.** Blocking a `.env` completely also breaks the app that needs it. Kai lets the app have the value and hides it from the agent. It's automatic in Claude Code, and works with `kai run` in others.

**macOS checks every file the agent opens.** With **Files** on, that covers a recognized agent's commands, its scripts, its own file tools and the MCP servers it starts, and macOS blocks them from your keys, logins and wallets. Hooks alone can't do that. If an agent asks to run `python3 fix.py`, a hook sees that line, not the file the script opens. We measured this on ourselves: Kai's hooks alone stop [29 of 65 escape attempts](https://github.com/sameehj/kai/blob/master/docs/ESCAPES.md). That's why Kai 2.0 also uses Apple's Endpoint Security, and [it has limits too]({{ '/docs/#limits' | relative_url }}).

HOL Guard's macOS sandbox, on by default for Claude Code and Codex since 3.63.0, [contains commands it can't prove safe](https://github.com/hashgraph-online/hol-guard/blob/v3.63.0/docs/guard/contained-entry.md) unless the agent's own sandbox is on, while [the agent's own file tools run outside it](https://github.com/hashgraph-online/hol-guard/blob/v3.63.0/docs/guard/silent-sandbox.md) and are checked by its hooks.

**One setup.** Turn it on once. Claude Code, Codex and Grok Build (was Cursor) connect by themselves (Codex also asks you to trust Kai's hooks), and Kai recognizes others. [See every agent]({{ '/integrations/' | relative_url }}).

**No account.** Nothing to sign up for, no cloud, no telemetry, and no AI model deciding what to stop.

## Where another tool is stronger

| You need | Look at |
|---|---|
| To block where agents connect | Fence, nono, Docker Sandboxes, or your agent's own sandbox. Kai only records connections |
| To keep an agent away from everything except one folder | Agent Safehouse, nono or Docker Sandboxes |
| Linux or Windows | nono, HOL Guard, Docker Sandboxes, or your agent's own sandbox |
| To stop `rm -rf`, `git reset --hard` or a forced push | omamori. Fence's `code` template also blocks `git reset` and `git push`. Kai doesn't have rules for these yet |
| To undo what an agent did | nono, started with `--rollback`, or HOL Guard for commands run in its sandbox |
| To check packages, plugins and MCP servers | HOL Guard |
| One system for a whole company | Qpoint, or another product made for security teams |
| No keys in files at all | 1Password, Doppler or Infisical |

## Read the detailed comparisons

- [Kai and your agent's own sandbox]({{ '/compare/built-in-sandboxes/' | relative_url }}): Claude Code, Codex and Grok Build
- [Kai and sandboxes you launch]({{ '/compare/agent-sandboxes/' | relative_url }}): Agent Safehouse, nono, Fence, sandbox-runtime, Docker, Leash
- [Kai and hook guards]({{ '/compare/hook-guards/' | relative_url }}): HOL Guard, omamori, kiteguard, Agent Guard, Agent credential guard
- [Kai and other system-level tools]({{ '/compare/system-level-tools/' | relative_url }}): Qpoint, Secure Agent, Santa, LuLu
- [Kai and password managers]({{ '/compare/password-managers/' | relative_url }}): 1Password, Doppler, Infisical

Not sure which kind you need? [Start with your situation]({{ '/alternatives/' | relative_url }}).

## What we left out

Pillar, Zenity, Operant and Highflame also protect coding agents. They're sold to company security teams, and we haven't reviewed them closely enough to compare them fairly. If we missed a tool, [tell us](https://github.com/sameehj/kai/issues).
