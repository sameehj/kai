<!-- SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial -->

<div align="center">
  <img src="assets/brand/kai-logo-purple-teal.png" alt="Kai logo" width="112" />

  # Kai

  ### Kai keeps your keys and passwords away from your AI agents.

  **Your agents can use your `.env` without seeing the values.**

  **Designed for [Zero Trust · Zero Friction · Zero Exposure](#zero-trust--zero-friction--zero-exposure)**

  [![Latest release](https://img.shields.io/github/v/release/sameehj/kai?label=release&color=14b8a6)](https://github.com/sameehj/kai/releases/latest)
  [![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-7c3aed)](LICENSE)
  ![macOS 13 or later](https://img.shields.io/badge/macOS-13%2B-444?logo=apple)
  ![Written in C and Swift](https://img.shields.io/badge/written_in-C_%2B_Swift-444)

  **Works with**

  <img src="app/macos/Sources/Assets.xcassets/AgentClaude.imageset/claude-spark@2x.png" height="18" alt="" /> Claude Code &nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="app/macos/Sources/Assets.xcassets/AgentOpenAI.imageset/openai-blossom-white@2x.png" /><img src="app/macos/Sources/Assets.xcassets/AgentOpenAI.imageset/openai-blossom-black@2x.png" height="32" alt="" /></picture> Codex &nbsp;&nbsp;
  <picture><source media="(prefers-color-scheme: dark)" srcset="app/macos/Sources/Assets.xcassets/AgentCursor.imageset/cursor-cube-dark@2x.png" /><img src="app/macos/Sources/Assets.xcassets/AgentCursor.imageset/cursor-cube-light@2x.png" height="18" alt="" /></picture> Grok Build (was Cursor) &nbsp;&nbsp;
  [and others](#which-agents)

  **[Check your chats](#are-your-keys-already-in-your-chats) · [Install Kai](#install) · [Limits](#what-kai-cant-do)**
</div>

---

You want your agent to run the app, fix the deploy, finish the job. For that it needs your keys. But once a key shows up in what the agent reads, it's in the conversation: sent to the AI provider, and often saved in plain text on your computer.

You shouldn't have to choose between a useful agent and a private key.

## Are your keys already in your chats?

Find out now. You don't need to install Kai.

**Mac or Linux**, in Terminal:

```sh
curl -fsSL https://sameehj.github.io/kai/check.sh -o kai-check.sh && sh kai-check.sh
```

**Windows 10 or 11**, in PowerShell:

```powershell
curl.exe -fsSL https://sameehj.github.io/kai/check.ps1 -o kai-check.ps1; powershell -ExecutionPolicy Bypass -File kai-check.ps1
```

It looks through the chats that Claude Code, Codex, Grok Build (was Cursor) and [other agents](https://sameehj.github.io/kai/blog/check-ai-chats-for-api-keys-windows-mac/#what-it-looks-through) saved on your computer. It only reads, sends nothing, and never prints a whole key. With made-up keys, it looks like this:

```text
2 potential secrets in your AI agents' saved chats
  1 GitHub token
  1 database password
```

Add `--details` to the end of the command to see which ones, and in which chats:

```text
  1. GitHub token
     Ends in      ...X4vg
     Got in by    your message, or a file attached to it
     Saved in     ~/.claude/projects/app/a.jsonl
     Seen         2026-12-12
```

**Found some?** Replace each one at the service that issued it, then delete the old key. **Found none?** That's good, but not proof: it only knows secret formats that are hard to mistake.

<details>
<summary><b>Don't take our word for it</b></summary>

<br />

Read the script before you run it: [check.sh](site/dist/check.sh) for Mac and Linux, [check.ps1](site/dist/check.ps1) for Windows.

On a Mac, you can also have macOS itself block its network access:

```sh
sandbox-exec -p '(version 1)(allow default)(deny network*)' sh kai-check.sh
```

To share your result, add `--share` to the end of the command. It prints counts only, with no file names.

</details>

The check shows what's already there. Kai helps keep new ones out. The check runs on Mac, Linux and Windows; Kai itself is for Mac today.

## What Kai does

**Your agent uses your `.env`. It doesn't see it.** Your app gets the real value, and the agent gets a label:

```text
Your app gets:     DATABASE_URL=<the real value>
Your agent sees:   DATABASE_URL=<kai-hidden:DATABASE_URL>
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/kai-window-dark.png" />
    <img src="docs/screenshots/kai-window-light.png" width="300" alt="Kai's window. Protecting your secrets. Files: On. Internet: Recording. Codex tried to read your SSH key. Kai stopped it." />
  </picture>
  <br /><sub>Example data.</sub>
</p>

**With Files on, macOS blocks your agents from your keys, logins and wallets.** That covers SSH and GPG keys, cloud, GitHub and package logins, browser passwords and cookies, and crypto wallets. It also covers scripts an agent writes to get at them. `git`, `ssh`, `aws`, your browser and your wallet app keep working.

**You see what happened.** Kai lives in your menu bar and shows what it hid or stopped, and why.

## Install

1. **[Download Kai](https://github.com/sameehj/kai/releases/latest)** and open the `.pkg`.
2. **Open Kai.** It connects the agents it finds. Turn on **Files** and **Internet**.
3. **Approve what macOS asks for.** It may ask you to restart.

In Codex, also run `/hooks` once and trust Kai's. Restart any agent sessions that are already open.

Then watch it stop a real agent hook, using a fake secret:

```sh
kai demo
```

To remove Kai, use **Settings → Uninstall**. [More in the guide](docs/GUIDE.md).

## Which agents?

| Agent | Connected by Kai | Using `.env` without seeing it |
|---|---|---|
| **Claude Code** | Automatically | Automatically |
| **Codex** | Automatically, then trust it once with `/hooks` | With `kai run -- <command>` |
| **Grok Build** (was Cursor), also in Terminal | Automatically | With `kai run -- <command>` |
| Gemini CLI, Copilot CLI, OpenCode, Goose, Aider, Windsurf, Antigravity, Zed, Kiro, Cline, Qwen Code, Kilo, Droid, OpenHands, OpenClaw, Roo Code, Pi, and llama.cpp with its tools on | No, but Kai recognizes them and blocks their access to your keys, logins and wallets | With `kai run -- <command>` |

Kai tells Claude Code, Codex, Gemini CLI, OpenCode and Goose about `kai run`, so you usually don't have to. In the last row, we've checked only Gemini CLI against a real installed copy. Agents that run inside an editor extension, such as Copilot and Cline, are covered only for the programs they start. [Exactly what's checked for each agent](docs/COVERAGE.md).

## Zero Trust · Zero Friction · Zero Exposure

These are what we design for, not a guarantee.

| | What it means for you | What it doesn't mean |
|---|---|---|
| **Zero Trust** | An agent doesn't get your keys just because it runs as you. | Not a sandbox, and not a compliance claim. |
| **Zero Friction** | Your agents and tools should keep working the way they do now. | Kai will sometimes stop something it shouldn't. It says why, and how to allow it. |
| **Zero Exposure** | Your agents use a secret without seeing it. | A script can disguise a value, and Kai won't recognize it. |

## What Kai can't do

- **Programs you run can read `.env`,** and could send it elsewhere. Use test keys where you can.
- **A script can disguise a value** before printing it.
- **An unknown agent that hides itself counts as you.**
- **Internet connections are recorded, not blocked.**
- **Kai doesn't cover the clipboard or the screen** against programs an agent writes, and doesn't detect malicious skills.
- **Kai uses some CPU** while your agents are busy, and may stop a cleanup app from reading browser data.

We publish [the ways around Kai that we know of](docs/ESCAPES.md). If you find another, [tell us privately](SECURITY.md).

## How it's built

- **Open source.** Read every rule Kai uses.
- **Runs on your Mac.** No account, no cloud, no telemetry.
- **Fixed rules, not AI.** No model decides what to stop.
- **The core is written in C,** with one small bundled library ([cJSON](https://github.com/DaveGamble/cJSON)). The app is Swift.
- **Uses Apple's own security system** (Endpoint Security and Network Extension). No kernel extension.
- **Signed and notarized.** [Check your download](docs/GUIDE.md#verify-the-download-optional).

The app can also answer questions about what your agents did. An optional small model, run on your Mac with [llama.cpp](https://github.com/ggml-org/llama.cpp), only rewords those answers, and downloads only if you agree.

To build the command-line tool from source: `make && sudo make install`.

## Help make it better

Did Kai stop something it shouldn't? [Open an issue](https://github.com/sameehj/kai/issues). Found a way around it? [Tell us privately](SECURITY.md). Want to help? See [CONTRIBUTING.md](CONTRIBUTING.md).

If the check found something, tell a friend who uses AI agents. They probably haven't looked.

## License

Kai is free and open source under [GPL-3.0](LICENSE). A [commercial license](COMMERCIAL.md) is also available. "Kai" and its logo are [trademarks](TRADEMARKS.md).

Claude is a trademark of Anthropic, Codex and OpenAI of OpenAI, Cursor of Anysphere, and Grok of xAI. Kai isn't affiliated with or endorsed by them.
