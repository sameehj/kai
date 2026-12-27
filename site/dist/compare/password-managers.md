---
layout: page
title: "Kai and password managers"
description: How Kai differs from 1Password, Doppler and Infisical for keeping API keys away from AI agents, and why the two work well together.
eyebrow: Compare
lead: "A password manager takes keys out of your files. Kai protects the ones that are still there."
checked: December 28, 2026
parent_url: /compare/
parent_title: All comparisons
permalink: /compare/password-managers/
---

**The short answer.** If you can move every key out of your files, do it. That's the cleanest fix. Most of us still have a `.env`, an SSH key, a cloud login and a browser full of passwords on the same Mac as our agents. Kai is for those.

## Side by side

<div class="scroll" markdown="1">

| | Kai 2.0 | 1Password | Doppler, Infisical |
|---|---|---|---|
| **Where your keys live** | Where they are now | In your vault | In their service, or on your own servers (Infisical, or Doppler's enterprise plan) |
| **What you change** | Install it and turn it on | Move keys, then change how apps load them | Move keys, then start apps through their command |
| **The app gets the real value** | Yes | Yes | Yes |
| **The agent sees the value** | Hidden in Claude Code, and with `kai run` elsewhere | Not from its AI connection. `op run` hides values in output. An agent can still read a `.env` that 1Password has unlocked | Doppler's AI connection can read values. Infisical's Agent Vault keeps them from the agent |
| **Old `.env` files and cloud logins on disk** | Protected | Not until you move them | Not until you move them |
| **Passwords saved in your browser** | Blocked for agents | You can move them to 1Password | Not its job |
| **Share keys with a team** | No | Yes | Yes |

</div>

## 1Password

[1Password](https://www.1password.dev/get-started/secure-ai-access) has put real work into AI agents. Its connection for Claude Code, Codex and Grok Build lets an agent set up an environment and see the names of your keys, never the values. It can load a `.env` without saving a plain file, and `op run` hides values in a command's output. 1Password says [the agent can still read the secrets in that file](https://www.1password.dev/security-for-ai) once it's unlocked.

The program you start still receives the real values. That's true of Kai and of every tool here: an app that needs a key has to get it.

## Doppler and Infisical

These are made for teams. Keys are stored in one place and loaded when a command starts, so nothing sits in the project folder. Infisical also has a proxy, [Agent Vault](https://infisical.com/docs/documentation/platform/agent-vault/overview), that adds keys to requests so an agent never holds them.

## They work well together

A good setup on a Mac:

1. Keep new keys in your password manager.
2. Let Kai protect what's still on disk: `.env` files, SSH keys, cloud logins, browser data and wallets.
3. [Check your old chats]({{ '/check/' | relative_url }}). A key you pasted last month is still in there, wherever it lives now.

**Choose only a password manager if** no key on your Mac is in a file, including the ones that tools such as `aws` and `gh` saved for you.
