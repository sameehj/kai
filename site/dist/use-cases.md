---
layout: page
title: "What people use Kai for"
description: Five situations where an AI agent needs your keys but shouldn't see them, and what Kai does in each one.
eyebrow: Use cases
lead: "Five moments when an agent needs to work with something it shouldn't see."
permalink: /use-cases/
---

Blocking keys, logins and wallets needs **Files** turned on in Kai.

## Let an agent run and fix your app

Your app needs a database password. Your agent needs to run the app, read the error and fix it. In Claude Code, Kai gives the app the real password and shows the agent a label. In other agents, use `kai run -- npm test`.

**Know this:** the app itself can still send the password somewhere. Use test keys where you can.

## Let an agent push your code

`git` and `ssh` keep using your SSH key. The agent and the scripts it writes can't open the key file. [How that works]({{ '/blog/let-ai-agents-use-your-ssh-keys-without-handing-them-the-keys/' | relative_url }}).

**Know this:** the agent can still push code. Kai protects the key, not the branch.

## Keep client projects separate from your own logins

You work on several clients' projects from one Mac. Kai blocks your cloud, GitHub and package logins from the agents it recognizes, whichever project they're in.

**Know this:** Kai doesn't separate one client's ordinary files from another's. A sandbox does.

## Keep a crypto wallet on the Mac you code on

Kai blocks agents from the usual locations of common wallet apps and wallet browser extensions. The wallet app keeps working.

**Know this:** a recovery phrase you copied to the clipboard or saved in a normal note isn't protected.

## Find out what has already leaked into your chats

[The free check]({{ '/check/' | relative_url }}) counts the keys in your saved chats on Mac, Linux and Windows. You don't need Kai for it.

## When Kai isn't the right tool

To limit deleting, block connections, or work on Linux or Windows, [see the alternatives]({{ '/alternatives/' | relative_url }}).
