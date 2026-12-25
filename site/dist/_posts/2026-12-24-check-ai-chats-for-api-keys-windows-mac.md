---
layout: post
title: "Are your API keys in your AI chats? Check on Windows or Mac"
description: One free command looks for API keys and passwords in the chats Claude Code, Codex and Cursor saved on your computer. Now on Windows, as well as Mac and Linux.
category: Release notes
---

You gave your AI agent a key once, so it could finish the job. Maybe you pasted it. Maybe the agent opened a file to see why the deploy failed, and the key was in there.

The job got done, and you moved on. The chat stayed. Claude Code, Codex and Cursor save your chats on your computer, so a key that passed through one can still be sitting there in plain text. Any program that can read that file can read the key, and if the key still works, use it.

You shouldn't have to wonder. **The free Kai check now runs on Windows, as well as Mac and Linux.** It's one command, with nothing to install. It took about a minute on our Windows test laptop. It only reads, it sends nothing, and it never prints a whole key.

## Check your AI chats for API keys

**On Windows 10 or 11**, open PowerShell and paste this:

```powershell
curl.exe -fsSL https://sameehj.github.io/kai/check.ps1 -o kai-check.ps1; powershell -ExecutionPolicy Bypass -File kai-check.ps1
```

**On a Mac or Linux**, open Terminal and paste this:

```sh
curl -fsSL https://sameehj.github.io/kai/check.sh -o kai-check.sh && sh kai-check.sh
```

The more chats you've kept, the longer it takes. With made-up keys, the result looks like this:

```text
2 potential secrets in your AI agents' saved chats
  1 GitHub token
  1 database password
```

That's all it shows at first: how many, and what kind. To see which ones, and in which chats, run it again with `--details` at the end:

```text
  1. GitHub token
     Ends in      ...X4vg
     Got in by    your message, or a file attached to it
     Saved in     ~/.claude/projects/app/a.jsonl
     Seen         2026-12-12
```

The details are for you. Don't share them.

## If it finds something

1. **Make a new key** at the service that issued the old one.
2. **Switch your app to it,** and check that the app still works.
3. **Delete the old key** at the service.
4. **Then delete the chat.**

Replacing the key matters more than deleting the chat. If your agent uses a model in the cloud, what it read was also sent to the AI provider. Once the old key is deleted, every copy of it is useless.

A crypto wallet's key or recovery phrase can't be replaced. Follow your wallet's guide, which usually means moving everything to a new wallet.

**If it finds nothing,** that's good news, but not proof. The check only knows secret formats that are hard to mistake. A password like `sunshine42` looks like any other word.

## What it looks through

The chats these agents save on your computer: Claude Code, Codex, Cursor, Pi, OpenCode, Gemini CLI, Goose, Ollama and LM Studio. On Mac and Linux, it also reads the chats from llama.cpp's web page. It doesn't see chats that exist only on a website, such as claude.ai or chatgpt.com.

It knows 29 kinds of secret. Among them are OpenAI, Anthropic, GitHub, AWS, Google and Stripe keys, private keys such as SSH keys, passwords inside a database address, and crypto wallet keys and phrases.

## Don't take our word for it

You're right to be careful with a command from a web page, above all one that goes looking for your keys. So look at it first.

- **You can read it.** Here is the script for [Windows](https://github.com/sameehj/kai/blob/master/site/dist/check.ps1), and the one for [Mac and Linux](https://github.com/sameehj/kai/blob/master/site/dist/check.sh).
- **The check sends nothing.** After you've downloaded the script, the check itself doesn't use the network. On a Mac, it can offer to download Kai when it's finished, and it goes online only if you say yes.
- **It doesn't change your files.** It doesn't open your login files or your key files either.
- **No AI decides anything.** It uses fixed rules that you can read.
- **Both versions agree.** We gave the Windows script and the Mac and Linux script the same made-up chats, with every kind of secret they know. They gave the same answers, and that test is in [the repository](https://github.com/sameehj/kai/blob/master/tests/check/run_check_ps1_tests.py).

On Windows, `-ExecutionPolicy Bypass` lets this one script run this one time. It doesn't change your computer's settings. If your company manages your computer, its rules may still stop the script.

## Keep the next key out of your chats

The check shows you what's already there. Kai helps keep new keys out: your agents can use your `.env` without seeing the values. Your app gets the real key, and the agent gets a label.

**Kai is for Mac today:** [download it here](https://github.com/sameehj/kai/releases/latest). It's free and open source, and [its limits are written down](https://github.com/sameehj/kai#what-kai-cant-do). A Windows version is [being built in the open](https://github.com/sameehj/kai/pull/19), but it isn't released yet.

The check is ready now, on Windows, Mac and Linux. Run it once, see what's really there, and then decide what to do about it.
