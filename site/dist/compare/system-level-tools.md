---
layout: page
title: "Kai and other system-level tools"
description: How Kai compares with Qpoint, Secure Agent, Santa and LuLu, the tools that work at the level of the computer instead of inside one agent.
eyebrow: Compare
lead: "These tools work underneath the agent, like Kai does. They're the closest to it, and the most different from each other."
checked: December 28, 2026
parent_url: /compare/
parent_title: All comparisons
permalink: /compare/system-level-tools/
---

**The short answer.** Qpoint describes the design closest to Kai's, and it's aimed mainly at companies. Secure Agent shows you the most activity, but starts by watching. Santa is a powerful general tool that needs rules you write. LuLu is a firewall and doesn't protect files.

## Side by side

<div class="scroll" markdown="1">

| | Kai 2.0 | Qpoint | Secure Agent | Santa | LuLu |
|---|---|---|---|---|---|
| **Made for** | One person and their agents | Mostly company IT and security teams. Free plan for up to 10 computers | One person, or several computers | Companies that manage Macs | Anyone with a Mac |
| **Knows which program is an AI agent** | Yes | Yes | Yes | Not by itself | No |
| **Blocks agents from SSH and cloud keys by default** | Yes | Yes, it says | Some direct reads. The rest is watched until you change the setting | No, you write the rules | No |
| **Blocks a script the agent writes** | Yes, for keys, logins and wallets | Yes, it says | Watches it. An optional sandbox that blocks it is in its code, not yet in a release (v1.8.0) | Yes, for files in your rules | No |
| **`.env` used without being seen** | Yes | Can show placeholders | Not in the current release (v1.8.0). Its newest code can put placeholders in web requests you route through it | No | No |
| **Blocks connections** | No, records only | Yes | In traffic you route through it, if you turn it on | Only with its paid service, Workshop | Yes |
| **Runs on** | macOS | macOS, Windows, Linux | macOS 14+, partly Linux | macOS | macOS |
| **Open source** | Yes | Not stated | Yes | Yes | Yes |

</div>

## Qpoint

[Qpoint](https://qpoint.io/) puts a sensor on each computer, under every agent. It says it blocks credential reads by default, can show an agent a `.env` with placeholders, and records which agent and person did what. It also covers Windows, Linux and network rules, which Kai doesn't.

It's aimed at companies, which can install it through their device management. There's also a free plan for individuals and small teams, up to 10 computers, that you request access to. For a company that wants one system for every laptop, it covers more. For one developer on a Mac, Kai is open source, and you can install it without asking for access.

We're relying on Qpoint's own description. We haven't tested it.

## Secure Agent

[Secure Agent](https://github.com/cavi-ai/secure-agent) is a menu bar app with a lot in it: sessions, files, connections, local models and disk cleanup. It uses Apple's Endpoint Security to **watch** files. Its documentation says that part observes and doesn't block. Blocking happens in the agent's hooks, so a script can get past it. Its named rules start in watch mode, though it always blocks some direct reads of keys. Its newest code also has a sandbox you can launch an agent in.

It can look inside traffic you route through it and, if you turn blocking on, stop a key on its way out. Kai can't. If you mainly want to see what your agents do, it shows more than Kai.

## Santa

[Santa](https://northpole.dev) controls which programs run on a Mac and which files they open. It's mature and used by companies. It doesn't recognize AI agents by itself, though its paid service lets you write rules that tag one, such as Claude Code. You'd write and maintain the rules for each agent and each file, and it doesn't hide values in a `.env`.

## LuLu and other firewalls

[LuLu](https://objective-see.org/products/lulu.html) is a free firewall that asks before a new app connects. With its recommended settings, apps you already had are allowed without asking. Kai records connections and doesn't block them, so a firewall adds something Kai doesn't have. But a firewall doesn't protect files, and your agent must be able to reach its AI provider. A key the agent has already read can leave that way.

## Which should you choose?

**On your own Mac,** use Kai for your keys and add a firewall if you want to control connections.

**For a company** with many computers or with Windows and Linux, look at Qpoint and products like it. If you'd like to use Kai with your team, [tell us what you need](https://github.com/sameehj/kai/issues).
