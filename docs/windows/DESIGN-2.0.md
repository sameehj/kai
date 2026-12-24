<!-- SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial -->
# Kai for Windows 2.0: design

Status: **waiting for the owner's approval**. No product code has been changed for it. Dec 24, 2026.

The goal: an AI may use a login through that login's own tool. It may never see the login itself.

On Windows, **hooks stop, `kai-mask` hides, and Kai Watch only sees.** Nothing here blocks at the system level.

## Decisions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | Turn off Claude Code's PowerShell tool while Kai is connected, so it uses Git Bash? | **Yes.** It's the only way I found that hides a value in every case (section 2). The cost: Claude Code writes Bash instead of PowerShell. Kai's Settings gets a switch to keep PowerShell, which says what then shows. |
| 2 | Let Claude Code's own commands use `.env` directly (`node --env-file=.env app.js`), as on the Mac? Today Windows stops them. | **Yes, but only when the hook sees Kai's wrapper in place.** Otherwise they stay stopped. |
| 3 | Watch protected files by default? | **Yes, if it measures under 1% of one core on average.** It isn't measured yet (section 5). Until then it stays off. |
| 4 | Use one list of login-printing commands for the hooks on Mac and Windows? | **Yes.** The hooks know only `gh`, `git` and `security`. The Mac's longer list is in Files protection, which Windows doesn't have. On the Mac this changes who stops the command, not whether it's stopped. |
| 5 | Continue in PR #19, or open a new draft PR? | **Continue in PR #19, turned into a draft.** It already is the merge step 2 asks for. |

## Fix first

Testing this design turned up one security bug. Its details aren't here: they go to the owner privately, as `SECURITY.md` asks. I recommend making its fix the first commit.

## What the brief had that has changed

| Brief | Now |
|---|---|
| PR #19 is 2e2f99f, based on 0.5.0, with conflicts | It's **3c3224e**: a merge of 2e2f99f and master 1a838ed (2.0.0). No conflicts with that master |
| It has nothing from 2.0 | It has `kai-mask.exe`, `kai run`, `kai show`, `kai env add`, masked Read, search, web and MCP results in Claude Code, and wallets. Still missing: this design's section 2 for shell commands, login owners, agent list in Kai Watch, notifications, the 2.0 app |
| A PostToolUse hook can replace a tool's output | Only when the command **succeeds**. A failed command goes to PostToolUseFailure, whose output I couldn't replace |
| In-process reads skip the prefix | With the prefix set, `cat file` went through it even without the extra setting (2.1.355). The docs say otherwise, so Kai sets both |
| The PowerShell tool is on by default for most accounts | The docs say claude.ai and Console accounts. With an API key on this laptop it was off |
| cli/cli#7023 moved `gh`'s token to Credential Manager | That PR was closed for #7043. The `gh` manual confirms the result: the system credential store, else a plain text file |
| Codex can't block reads on Windows | It can in its elevated mode, with separate Windows users. Its other mode refuses. The reason not to copy it stands: those users don't have the owner's logins |

Confirmed: `install_location()` doesn't know `~/homebrew`, and accepts anything named `gh` under `~/.local/`. Microsoft's security API (WESP) is generally available since Nov 17, but needs Virus Initiative membership and Azure Artifact Signing. Some parts will open to others, with no date.

## 1. Feature table

Results: **Same**, **Works differently**, **Watch only**, **Not possible yet**. "Built" means it's in PR #19 today.

| Mac feature | On Windows | Result | Test |
|---|---|---|---|
| **Secrets in use** | | | |
| `.env` hidden in Claude Code's commands | Shell prefix through `kai-mask`, PowerShell tool off (section 2) | Works differently | 1, 2, 3 |
| `.env` read with the Read tool shows names only | Masked copy. Built | Same | 1 |
| `kai run`, `kai show`, `kai env add` | `kai-mask.exe`. Built | Same | 5 |
| `.env` in Codex and Cursor | Direct reads stopped, with the `kai run` way. A program started without `kai run` can print a value | Works differently | 4, 5 |
| Only `kai-mask` can open `.env`, enforced by macOS | No equivalent | Not possible yet | 10 |
| Values hidden in Grep, Glob, Read, WebFetch, WebSearch and MCP results | PostToolUse. Built | Same in Claude Code | 1, 3 |
| MCP results in Cursor | As on Mac, from Cursor's docs | Same, NOT TESTED live | 4 |
| Results in Codex | Can't be replaced, as on Mac | Same limit | – |
| Background programs keep running while output is hidden | Output ends 2 s after `kai run` ends today. Commit 2 fixes it | Same, once done | 2 |
| Note in each agent's instructions file | Built for Claude Code and Codex; others checked in commit 3 | Same | 4 |
| **Keys and logins** | | | |
| An agent reads a key, login or wallet | Hooks stop it, with Windows paths. Built | Same for connected agents | 9, 13 |
| A script it wrote reads one | Kai Watch sees it, one notification | Watch only | 10 |
| An agent Kai doesn't know reads one | Kai Watch, if it recognises it | Watch only | 10 |
| A login's own tool keeps working | Nothing blocks it; hooks stop only direct reads (section 3) | Same | 6, 7 |
| Commands that print a login | Today only `gh` and `git`. Shared list plus Windows ones | Same for connected agents | 8 |
| Crypto wallets | Windows locations. Built | Same for connected agents | 9 |
| Browser passwords and sessions | Hooks. Built for Chrome, Edge, Brave, Opera, Firefox | Same for connected agents | 9 |
| Agents' own logins stay usable by the agent only | Hooks stop other agents' tools. A script isn't stopped | Works differently | 9, 10 |
| macOS Keychain items | Credential Manager: known commands stopped. Any program running as the owner can ask it | Works differently | 8 |
| Agent and MCP settings, startup files, tool settings that run code can't be changed | Hooks stop agent hook settings and Kai's own files. I haven't checked the others; commit 4 lists and adds what the Mac hooks cover | Works differently | 12 |
| Kai's own files locked | Hooks and the pipe refuse agents. A script running as the owner can still change `~\.kai` | Works differently | 12 |
| **Agents** | | | |
| Finds and connects Claude Code, Codex, Cursor | Built | Same | 14 |
| Wider list, name tags, "Is it an AI agent?" | List and tags in Kai Watch. Reading a tag from a running program works (tested) | Watch only | 10 |
| Your own terminal in an editor is you | Kai Watch today tags all of Cursor's children. Commit 5 copies the Mac rule | Same | 14 |
| **Internet** | | | |
| Records where agents connect | Built | Same | 14 |
| Blocked websites | Hooks stop commands and fetches that name one. The Mac also has a system-level block list | Works differently | 14 |
| **The app** | | | |
| Status from what's really running, one Fix button | Section 4 | Same, honest words | 17 |
| Calm stops, Keep blocked, Allow once | Section 4 | Same | 17 |
| Notifications, items that need the owner | New on Windows | Same | 10, 17 |
| Settings in three pages | Section 4 | Same | 17 |
| Touch ID | Windows Hello, or the Windows password. Built, never clicked through | Same | 17 |
| Quit turns protection off; it reopens after a crash | Hooks run without the app, so quitting changes nothing. The app says so | Works differently | 17 |
| Ask Kai, Activity | Built; follows the new sentences | Same | 17 |
| Copy diagnostics | New on Windows | Same | 17 |
| **Install** | | | |
| Updates over itself | MSI (section 5) | Same | 15 |
| Kai updates its system extensions | None on Windows. The MSI replaces the service | Works differently | 15 |
| Uninstall leaves Claude Code working | Pass-through script stays (section 5) | Same | 15 |
| Free chat check | `check.ps1`: needs only Windows. Written and tested, in its own PR, last | Same, except browser chats of llama.cpp | own test |

## 2. How `.env` stays hidden

### What I tested

The installed Claude Code (2.1.355 in the desktop app, 2.1.303 on the command line) against a fake model server on this laptop. The server asked for fixed commands that print a made-up value, then searched everything sent to the model and every file saved to disk. Both versions gave the same results.

| Case | A: replace output (PostToolUse) | B: rewrite the command | C: shell prefix | C + A, PowerShell off |
|---|---|---|---|---|
| Bash, normal | Hidden | Hidden | Hidden | **Hidden** |
| Bash, `cat` | Hidden | Hidden | Hidden | **Hidden** |
| Bash, command fails | **Visible** | Hidden | Hidden | **Hidden** |
| Bash, long output | Hidden from Claude; **side file on disk visible** | Hidden | Hidden | **Hidden** |
| Bash, times out into the background | Hidden from Claude; **side file visible** | Hidden | Hidden | **Hidden** |
| Bash, background | Hidden from Claude; **side file visible** | Hidden | Hidden | **Hidden** |
| PowerShell, normal | Hidden | Hidden | **Visible** | Tool is off |
| PowerShell, fails | **Visible** | Hidden | **Visible** | Tool is off |
| PowerShell, long or background | Hidden from Claude; **side file visible** | Hidden | **Visible** | Tool is off |
| Permission questions | Same as without Kai | **Adds them**, also for commands the owner allowed | Same as without Kai | Same |
| The owner's deny rules | Kept | **Bypassed**: a denied `cat` ran | Kept | Kept |

**Auto mode: NOT TESTED.** Its safety check needs a signed-in account, and the command line here is signed out. From the docs: Claude Code can refuse a call that a hook changed after auto mode reviewed it, which hits B. A and C don't change the call.

### The choice: C + A, with the PowerShell tool off

- **C** covers every Bash case, on disk too, and changes no permission question.
- **A** stays for what isn't a shell: Read, Grep, Glob, web and MCP results. It's already built.
- **B is out.** A rewrite makes Claude Code judge Kai's command instead of the agent's, so the owner's deny rules stop working.
- **PowerShell off** closes the rest. Neither C nor A covers a failing PowerShell command.

Kai writes this to Claude Code's `settings.json`. I tested that they take effect from there, and that Kai's hook can see the prefix:

```
CLAUDE_CODE_SHELL_PREFIX = C:/Program Files/Kai/bin/kai-shell
CLAUDE_CODE_DISABLE_IN_PROCESS_SHELL_READS = 1
CLAUDE_CODE_USE_POWERSHELL_TOOL = 0
```

- The path goes in **without quotes**. The space works; with quotes every command failed.
- `kai-shell` is a small script that starts `kai-mask.exe`, or plain Bash if that's gone.
- It adds about 115 ms to each command here (24 ms → 140 ms). Target after tuning: under 100 ms.
- If the owner already has a prefix, Kai leaves it and says "Claude Code's commands: not hidden".

### What stays open

1. **No Git for Windows.** Claude Code then has only PowerShell. A still hides normal output; failed commands and side files show. `.env` commands stay stopped, and the app shows one problem with a Fix button: install Git for Windows.
2. **The owner keeps PowerShell on.** The same.
3. A program that changes a value before printing it (as on the Mac).
4. A value that isn't in a `.env` near the project and has no known format (as on the Mac).
5. Claude Code's Monitor tool, commands you type with `!`, and MCP servers started through the prefix: NOT TESTED. Checked in commit 2.
6. Chats saved before Kai was connected. The free chat check finds those.

### Codex and Cursor

Stop direct reads and answer with `kai run -- <command>`. Codex's docs now let a hook rewrite a command, but only by also approving it, which would skip the owner's own approval. So Kai doesn't.

**A program started without `kai run` can print a value.** The Mac doesn't have this gap. It goes in the app's limits and the release notes.

### `kai-mask.exe`

| Case | Plan |
|---|---|
| `.cmd` programs (npm) | Built. Quoting test with spaces, `&`, `%`, `^` and quotes |
| Shell for `kai run "…"` | Git Bash when started from it, else PowerShell 7, else 5.1. Always Git's own Bash by full path: plain `bash` started WSL here |
| cmd | `kai run -- cmd /c …` |
| Encodings | UTF-8 and UTF-16 matched today. Add the old console code pages for values with non-English letters |
| Ctrl+C | Goes to the program; `kai-mask` stays until it ends |
| Exit codes | Kept. PowerShell reports 1 for every failed program unless asked, so Kai asks |
| Programs that keep running | `kai-mask` stays as their output's reader, so nothing is cut off and nothing unhidden gets out |

## 3. Logins and their tools

Hooks stop an agent that reads a login directly or runs a command that prints one, never the tool's normal commands. I ran 17 normal ones (`gh pr comment`, `git push`, `npm publish --dry-run`, `aws s3 ls`, …) through today's hook, as Bash and PowerShell: none was stopped.

### Commands that print a login

| | Today | Plan |
|---|---|---|
| `gh auth token`, `gh auth status -t`, `git credential fill` | Stopped | Keep |
| `git credential-manager get`; `aws configure export-credentials`; `aws configure get aws_secret_access_key`; `gcloud … print-access-token`; `az account get-access-token`; `op read`; `op item get --reveal` | **Allowed** | Stop, from the shared list |
| `gcloud config config-helper`; `docker-credential-* get`; `kubectl config view --raw`; `Get-AzAccessToken`; `Get-Secret -AsPlainText`; `(Get-StoredCredential …).GetNetworkCredential()`; `netsh wlan show profile key=clear`; `certutil -exportPFX`; `Export-PfxCertificate`; `reg save HKLM\SAM` | **Allowed** | Stop, Windows rows |

**Limit:** `gh` keeps its token in Windows Credential Manager. Any program running as the owner can ask for it, and Kai can't stop or see that.

### One shared table

A new `src/login_owners.h`, used by Mac and Windows. Nothing newer exists: no 2.0.1 work on this table is in the repository today. If it lands first, I use that version.

| Column | Example |
|---|---|
| Login | GitHub |
| Files, per system | `%APPDATA%\GitHub CLI\hosts.yml` (to confirm) |
| Its own tool | `gh` |
| Proof on the Mac | as in `storage_wall.c` today |
| Proof on Windows | publisher name, or an administrator-only folder |
| Commands that print it | `auth token`; `auth status -t` |

Each Windows path is confirmed from the vendor's docs or a real install before it goes in. The Mac's checks keep their behaviour in this work; the `~/homebrew` bug is for the Mac 2.0.1.

### Who opened a login (Kai Watch)

| Who | How Kai knows | The owner sees |
|---|---|---|
| The login's own tool | Valid signature from the expected publisher, **or** the file and every folder above it can be changed only by an administrator | Nothing. In Activity |
| Same name, not verified | Scoop, npm, winget portable | "Not verified" in Activity. No alert |
| Any other program | Python, Node, PowerShell, a script | One notification |

- A name or a user-writable folder never proves identity.
- The file's signature is checked by Windows on the program that is running, then remembered by its exact hash.
- Kai judges the program that opens the file. For `node.exe` running npm, both Node and npm's script must be in an administrator-only folder.
- Checked here: Git, Node and Windows' own `ssh` are signed. **Git's bundled `ssh.exe` isn't**, so the folder rule is needed.

Text: "Python opened your SSH key while Claude Code was running it. Kai can't block this on Windows yet. If you didn't expect it, replace the key." One per program, login and agent a day; repeats add to the count.

**The approval record, designed now and unused:** one tool, its own login, an exact file hash, who approved and when. Signed with the app's key after Windows Hello. No screen asks for it in this release.

## 4. The app

![Tray window, a stop, a notification and Settings, in light and dark](design-2.0/mockup.png)

(The page itself: [mockup.html](design-2.0/mockup.html). Names and numbers are made up.)

- **Words.** "Commands: Checked · Files: Watching · Internet: Recording". Never "Protected", and never "On" for Files or Internet. The headline is "Checking your agents".
- **Status** comes from the last hook test, the service's own report and Claude Code's settings. A report older than 90 seconds is a problem, not a state. Each problem gets one Fix button.
- **A stop** is one sentence with **Keep blocked** and **Allow once**. Allow once is one agent, one file, one read, gone after 5 minutes.
- **No card** when it can't be allowed: private keys, Kai's own settings, and `.env` (the agent already has `kai run`). It's in Activity.
- **Repeats** are one row with a count.
- **Settings:** Protection, Agents, General, as on the Mac. Protection adds "What Kai can't do on Windows".
- **Windows Hello** for anything that lowers protection, with the Windows password as the fallback. The current app remembers a confirmation for 30 minutes, as the Mac does.
- **Agents can't approve.** The command line, files and the pipe refuse an agent's process tree. An approval counts only with the app's signature. **Limit:** a program running as the owner could still try to copy that key or click in the app.

## 5. Install and update

**Tested with a running `kai-mask.exe`:** Windows refuses to overwrite or delete it. Renaming it and putting a new one in its place works, and the running one finishes normally.

- The MSI moves a file in use aside and removes it at the next restart. It never closes the owner's programs: by default Windows' installer may close whatever holds a file, which here is an agent's dev server.
- Today the MSI removes the old version before it adds the new one. For those seconds the hooks are missing, and Claude Code goes on without them. The new order replaces the files first.
- Open agents keep working: the paths in their settings don't change.
- `kai-shell` is one script in `Program Files`. Claude Code reads its settings at start, so an open session needs it after an uninstall. It stays behind and only starts Bash. Tested: with `kai-mask` gone, commands still run with their exit codes. Without `kai-shell`, every Bash command failed (exit 127).
- Uninstall removes Kai's three settings and hooks from the agents. If someone deletes Kai by hand, Claude Code's Bash fails until the setting is removed; the docs say how.

**Watching protected files by default: not measured.** It needs an administrator, and the Kai installed on this laptop is using the same recording session. Without it, Kai Watch took 0.13% of one core in November, and 0.04% over 40 s today (the installed 0.5.0).

Limit proposed: **1% of one core on average over 10 minutes, 5% in any minute** of a large build. I found no filter that limits file events to the agents' programs, so Kai Watch gets every file opened and drops most at once. If it goes over, Kai Watch switches to the files that matter most and says so. It never does this silently.

## 6. Order of work

Each is a commit, or a few, with its tests. I report after each in two lines.

1. The security fix (see "Fix first").
2. Hiding in Claude Code: `kai-shell`, the settings, long-running programs, `kai-mask` cases.
3. Codex and Cursor: messages and instructions files.
4. The shared login table, login-printing commands, settings files.
5. Kai Watch: agent list, name tags, who opened it, the measurement.
6. The app.
7. The MSI, the docs, the release notes.
8. The chat check, in its own PR.

## 7. Where Windows is weaker than the Mac

- **A script can read your files.** On the Mac, macOS stops it. On Windows, Kai tells you afterwards.
- **In Codex and Cursor, a command run without `kai run` can print a `.env` value.**
- **An agent Kai isn't connected to isn't stopped at all.**
- **Any program running as you can ask Credential Manager for saved logins.**
- **A script can change Kai's own settings folder.** Kai notices a changed policy; it can't prevent the change.
- **Claude Code needs Git for Windows** for full hiding, and loses its PowerShell tool.
- **Blocked websites** stop commands that name them, not a script's connection.
- **A very short program** can end before Kai Watch reads its name tag.
- **If Kai's program is missing or crashes, agents go on without its checks.** The app says so.

## Test status

These were throwaway tests, not kept in the repository; commit 2 makes the ones for hiding permanent.

Run: the tests in sections 2, 3 and 5, with made-up values in throwaway folders. Not run: anything with a live signed-in agent, auto mode, the MSI over itself, files watching's CPU, Windows Hello, Mac and Linux builds. Cursor's hooks page now redirects to another site, so Cursor facts here come from `docs/COVERAGE.md`.

Sources: Claude Code [hooks](https://code.claude.com/docs/en/hooks), [settings](https://code.claude.com/docs/en/env-vars) and [tools](https://code.claude.com/docs/en/tools-reference); [Codex hooks](https://developers.openai.com/codex/hooks); [Codex deny-read](https://github.com/openai/codex/pull/18202); [WESP](https://techcommunity.microsoft.com/blog/winhec-online-blog/driver-quality-initiative-end-of-year-update/4584202); [`gh auth login`](https://cli.github.com/manual/gh_auth_login); [Windows Installer and running programs](https://learn.microsoft.com/en-us/windows/win32/msi/using-windows-installer-with-restart-manager).
