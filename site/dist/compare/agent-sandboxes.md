---
layout: page
title: "Kai and sandboxes you launch"
description: How Kai differs from Agent Safehouse, nono, Fence, Anthropic's sandbox-runtime, Docker Sandboxes and Leash, and when a sandbox is the better choice.
eyebrow: Compare
lead: "A sandbox puts the agent in a box. Kai puts your keys out of reach. They solve different halves of the problem."
checked: December 28, 2026
parent_url: /compare/
parent_title: All comparisons
permalink: /compare/agent-sandboxes/
---

**The short answer.** If you want the strongest limits on an agent, use a sandbox. It can block almost everything except what you allow. The price is that you start each agent through it, and you decide what to allow. Kai limits much less, but it covers the agents you already use, the way you already start them.

## Side by side

<div class="scroll" markdown="1">

| | How you start your agent | Rest of your home folder | `.env` in the project | Network | Undo |
|---|---|---|---|---|---|
| **Kai 2.0** | As usual | Open, except keys, logins and wallets | Usable, values hidden | Recorded only | No |
| **Agent Safehouse** | `safehouse claude` | Mostly blocked | Readable unless you add a rule | Open | No |
| **nono** | `nono run --profile … -- claude` | Only what the profile allows | Readable unless you add a rule | Open. Can filter sites | Yes, with `--rollback` |
| **Fence** | `fence -t code -- claude` | Readable, except listed keys | Readable unless you add a rule | Blocked unless allowed | No |
| **sandbox-runtime** | `srt "command"` | Readable unless you add rules | Readable unless you add a rule | Blocked unless allowed | No |
| **Docker Sandboxes** | With the `sbx` command | Out of reach | Visible if you share that folder | Blocked unless allowed. You pick a starting set of rules | No, but `--clone` works on a private copy |
| **Leash** | `leash claude` | Out of reach unless shared | Visible in the shared folder | Open until you write rules | No |

</div>

## The project folder is the hard part

Every sandbox has to let the agent into your project, or it can't work. That's also where your `.env` is.

So you choose. Leave the file readable, and the agent can see it. Block it, and the app the agent is running usually can't read it either. nono can also give one command access to a file the agent can't open, if you write that rule.

There are good ways around this. nono, Docker and Leash can keep a key outside the box and add it to web requests as they leave. sandbox-runtime can swap in a placeholder: for environment variables, and on Linux for files too. These work well for keys sent to websites, after you set up each one. A database password usually isn't sent that way.

Kai takes another route. The app reads the real `.env`, and Kai hides the values in what comes back to the agent. The limit is that [a script can disguise a value]({{ '/docs/#limits' | relative_url }}), and Kai won't recognize it.

## Tool by tool

**[Agent Safehouse](https://agent-safehouse.dev/docs/overview)** is the closest sandbox for Mac users. It starts by denying everything, then opens what coding needs. SSH keys, browser data and most of your home folder are blocked. The network is open by default, and its authors call it hardening, not a perfect boundary.

**[nono](https://nono.sh/docs)** does the most. Beyond the sandbox it can give each command its own limits, add keys to requests, filter sites, check where skills came from, and restore files if you start it with `--rollback`. If you're ready to learn its profiles, it controls more than Kai does.

**[Fence](https://fencesandbox.com/docs)** is good for running one risky command, such as an install script, with no network. It works with agents too.

**[sandbox-runtime](https://github.com/anthropics/sandbox-runtime)** is the building block behind Claude Code's sandbox. Anthropic calls it a research preview. Reading is allowed everywhere until you add rules.

**[Docker Sandboxes](https://docs.docker.com/sandboxes/security/)** gives the agent its own small computer. That's the strongest separation here. In direct mode the project folder is shared both ways, so the agent's changes can include scripts that later run on your Mac.

**[Leash](https://github.com/strongdm/leash)** uses containers with written policies. It also has a Mac mode built on the same Apple technology as Kai, which its authors [call highly experimental](https://github.com/strongdm/leash/blob/main/docs/MACOS.md). You still start the agent through it.

## Which should you choose?

**Choose a sandbox if** you let agents run for hours without watching, you work on code you don't trust, you need network limits, or you use Linux.

**Choose Kai if** you use several agents or desktop apps, you want no change in how you start them, or your agents need your `.env` to run and test your app.

**Use both if** you want limits around the agent and hidden `.env` values. We haven't tested every combination.
