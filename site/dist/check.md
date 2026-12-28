---
layout: page
title: "Are your keys already in your AI chats?"
description: A free check for API keys and passwords in the chats your AI agents saved. Mac, Linux and Windows. Nothing to install, nothing sent.
eyebrow: Free check
lead: "One command looks through the chats your AI agents saved on your computer and counts the keys in them."
permalink: /check/
---

## First, check it with your AI

You should never run a script because a website told you to, including this one. Read it, or paste this into the AI you trust:

```text
Read this script and tell me what it does, what it reads, whether it sends
anything anywhere, and whether it changes any file. Don't run it.
https://sameehj.github.io/kai/check.sh
```

On Windows, use `https://sameehj.github.io/kai/check.ps1`.

You can also read the source on GitHub: [check.sh](https://github.com/sameehj/kai/blob/master/site/dist/check.sh) and [check.ps1](https://github.com/sameehj/kai/blob/master/site/dist/check.ps1). These two addresses, `sameehj.github.io/kai` and `github.com/sameehj/kai`, are the only official ones.

## Then run it

**Mac or Linux**, in Terminal:

```sh
curl -fsSL https://sameehj.github.io/kai/check.sh -o kai-check.sh && sh kai-check.sh
```

**Windows 10 or 11**, in PowerShell:

```powershell
curl.exe -fsSL https://sameehj.github.io/kai/check.ps1 -o kai-check.ps1; powershell -ExecutionPolicy Bypass -File kai-check.ps1
```

**On a Mac, you can make macOS block its network access:**

```sh
sandbox-exec -p '(version 1)(allow default)(deny network*)' sh kai-check.sh
```

## What you'll see

With made-up keys:

```text
2 potential secrets in your AI agents' saved chats
  1 GitHub token
  1 database password
```

Add `--details` to see which chats they're in. Those details are for you, so don't share them. Use `--share` for a version with counts only.

It only reads. It sends nothing, and it never prints a whole key.

## If it finds something

1. Make a new key at the service that issued the old one.
2. Switch your app to it.
3. Delete the old key at the service.
4. Then delete the chat.

Replacing the key matters most. If your agent uses a model in the cloud, what it read was also sent to the AI provider.

**If it finds nothing,** that's good, but not proof. It only knows secret formats that are hard to mistake. [How it works and what it looks through]({{ '/blog/check-ai-chats-for-api-keys-windows-mac/' | relative_url }}).

## Keep new ones out

The check shows what's already there. Kai helps keep new keys out of your chats, on macOS 13 or later.

On a Mac, the check can also get Kai for you. It downloads it from GitHub, checks Apple's signature and opens the installer:

```sh
sh kai-check.sh --install
```
