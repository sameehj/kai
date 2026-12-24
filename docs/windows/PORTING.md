# Porting Kai's C core to Windows

Phase 1 of the Windows port: the C core in `src/` (policy engine, detectors,
redaction, audit log, the `kai` CLI and the agent hooks) built natively with
MSVC on Windows 10/11. The SwiftUI app (`app/macos`), the network extension and
the Endpoint Security storage extension are macOS-only and out of scope.

This file was written before any code changed (the baseline), then extended
with the design that came out of it.

## 1. Baseline: what in `src/` is POSIX-only

Counts are call sites per file at `master` 4c6ac84.

| File | POSIX / macOS-only calls | Windows answer |
|---|---|---|
| util.c | `_NSGetExecutablePath`, `readlink("/proc/self/exe")`, `realpath`, `getcwd`, `getenv("HOME")`, paths assumed to start with `/` | platform layer: exe path, home dir, canonical path |
| audit.c | `flock`(3), `fchmod`(2), `futimes`, `chown`, `geteuid`, `gmtime_r`/`localtime_r`, `mkdir(p, 0700)` | shims (`flock` -> `LockFileEx`; chmod/chown are no-ops, ACLs are checked by `kai status`) |
| policy.c | `fnmatch`(6), `regcomp`, `rename`, `chmod`, `strcasecmp` | `fnmatch` shim; musl regex (vendored); `rename` -> `MoveFileExW(REPLACE_EXISTING)` |
| scan.c | `regexec`(3), `realpath`, `getpwuid`, `getcwd`, `strncasecmp`(17), '/'-only path parsing | musl regex; `realpath` shim on `GetFinalPathNameByHandleW`; Windows path forms canonicalized before matching (section 3) |
| shell.c | bash-only tokenizer (backslash = escape) | new `winshell.c`: cmd.exe and PowerShell readers next to it (section 5) |
| hooks.c | `opendir`/`readdir`(3), `mkdir`(7), `rename`, `strptime`/`timegm`, `getpid` | shims |
| install.c | `lstat`, `S_ISDIR`, `rename`, `fsync`, `access`, `rmdir`, POSIX hook command strings | shims; Windows agent config paths and quoting (section 4) |
| manage.c | `posix_spawn` + `waitpid`, `isatty`, `fsync` | platform spawn (`CreateProcessW`) |
| health.c | `fork`+`execl`+`pipe`+`dup2`+`poll`+`kill`+`waitpid` (runs a hook probe with a timeout), `getpwuid(st_uid)` (owner check), `clock_gettime`, `usleep` | platform `kai_plat_run` (pipes + timeout on `CreateProcessW`); owner check -> ACL check |
| demo.c | `fork`/`execvp`/`pipe`/`poll`/`mkdtemp`/`kill` (`kai demo --live`) | platform spawn; `mkdtemp` shim |
| session.c | `proc_pidinfo` (libproc), `flock`, `kill(pid, 0)`, `rename`(6), `chmod`(4) | platform process info (`OpenProcess`, Toolhelp32) |
| proc.c | libproc / `sysctl(KERN_PROCARGS2)` / `/proc`, code-signing Team ID (Security.framework) | platform process info: `QueryFullProcessImageNameW`, Toolhelp32 parent pid, command line via `NtQueryInformationProcess(ProcessCommandLineInformation)`; no Team ID (Authenticode is a later phase) |
| agent_rules.c | `readpassphrase`, `dlopen`/`dlsym` (macOS LocalAuthentication), `getpwuid`, `realpath`, `fnmatch` | Touch ID path is `__APPLE__` already; `readpassphrase` -> console read with echo off |
| approval_store.c | `pthread_rwlock_*`, `pthread_mutex_*`, `stdatomic` | `SRWLOCK` shim (single-process use; the CLI is single-threaded) |
| activity.c, grant.c, grant_cli.c, report.c, stats.c, status.c | `opendir`/`readdir`, `localtime_r`/`gmtime_r`, `strptime`/`timegm`, `popen` (status) | shims; `popen` -> `_popen` |
| gateway.c | BSD sockets, `pthread_create`, `signal(SIGPIPE)`, libcurl | **not built on Windows**: `kai gateway` (the Internet wall's MCP gateway) is out of scope; `gateway_none.c` says so |
| storaged.c | `popen`/`getline` driving the Endpoint Security extension | **not built on Windows**: `storaged_none.c` (no Files wall on Windows) |
| storage.c, storage_prof.c | `FWRITE` kernel flag, `stdatomic` | builds as is (pure decision code) |
| net.c | `strcasecmp` | shim |

Headers used that MSVC does not have: `unistd.h` (20 files), `dirent.h` (8),
`strings.h` (7), `fnmatch.h` (3), `sys/file.h` (2), `sys/wait.h` (3),
`pwd.h` (2), `poll.h` (2), `pthread.h` (2), `spawn.h`, `regex.h`,
`readpassphrase.h`, `libproc.h`, `sys/socket.h`, `arpa/inet.h`, `curl/curl.h`.

Paths with `/` hard-coded: every protected-path check assumes an absolute path
starts with `/` and splits on `/` (`kai_normalize_path`, `path_matches`,
`under_root`, `kai_path_is_kai_program`, the AGENT_CONTROL suffixes such as
`/.claude/settings.json`). Home is `$HOME`; Kai's home is `~/.kai`.

Signals: `SIGPIPE` is ignored in gateway.c (not built); `kill(pid, 0)` is used
as "is this process alive" (session.c, health.c); `kill(pid, SIGKILL)` ends a
probe that timed out. `/dev/null` and `/dev/tty` appear in health.c and
demo.c.

## 2. Design: the platform layer

Two pieces, both only compiled on Windows; the macOS/Linux build and the
Makefile are unchanged except for the new portable files.

1. **`compat/win/` - POSIX shim headers** (`unistd.h`, `dirent.h`,
   `strings.h`, `fnmatch.h`, `sys/file.h`, `sys/time.h`, `pwd.h`, `regex.h`,
   ...) put first on the include path by CMake on Windows only. They declare
   the small POSIX surface the engine uses and map it to the CRT or to
   functions in `src/platform_win.c`. The engine files keep their POSIX
   spelling and gain no `#ifdef _WIN32`.
2. **`src/platform.h`** - the things that are *different*, not just spelled
   differently, with `platform_posix.c` and `platform_win.c`:
   - `kai_plat_home()`: `$HOME`, or `%USERPROFILE%` on Windows.
   - `kai_plat_canonical(path, cwd)`: the canonical form every protected-path
     match uses (section 3).
   - `kai_plat_path_is_abs()`, `kai_plat_exe_path()`.
   - `kai_plat_run()`: run a program with stdin text, capture stdout, with a
     timeout (health probes, `kai demo`, `kai policy` approvals).
   - `kai_plat_pid_alive()`, process info for `proc.c`.
   - `kai_plat_policy_acl_ok()`: is the policy file writable by other users?

Where an existing file already had `#ifdef __APPLE__ ... #else` (Linux), the
Windows code goes into the platform layer, not a third branch.

## 3. Paths on Windows: one canonical form

Internally Kai keeps paths as `/`-separated strings (`C:/Users/Ann/.ssh/id`).
Windows APIs accept `/`, so files open as they are, and the engine's
`/`-based matching keeps working. Before every protected-path match a path is
canonicalized:

1. Expand `~`, `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%HOMEDRIVE%%HOMEPATH%`,
   `$env:USERPROFILE` (and the other `$env:` names), `$HOME`.
2. `\` -> `/`. Strip `\\?\` and `\\.\`; `\\?\UNC\srv\share` -> `//srv/share`.
3. Make absolute: drive-relative (`C:foo`) and rooted (`\foo`) forms use the
   cwd's drive.
4. Per component: drop an alternate data stream (`.env::$DATA`,
   `id_ed25519:stream` -> base name), strip trailing dots and spaces
   (`.env.` and `.env ` open `.env`), collapse `.` and `..`.
5. If the path (or its deepest existing parent) exists, resolve it with
   `GetFinalPathNameByHandleW`: symlinks, junctions, mount points and 8.3 short
   names (`SAMEEH~1`) come back as the real long path in its on-disk case. The
   non-existing tail is appended.
6. Drive letter upper case. All comparisons ignore case (they already did for
   macOS, G4).

The lexical form (steps 1-4) and the resolved form (step 5) are both checked,
as the existing code already does with `realpath` (`resolved_variant`).

## 4. Settings location

The brief recommended `%USERPROFILE%\.kai` for policy and `%LOCALAPPDATA%\Kai`
for state and logs. Phase 1 keeps **everything** in `%USERPROFILE%\.kai`
(policy, approval key, grants, audit log, activity), as on macOS, because:

- every part of the engine finds its files through `kai_home()`; splitting
  them is a change on every platform, not a Windows one;
- the always-on "Kai's own settings" rule protects `kai_home()` as one tree
  (reads and writes). A second folder would need its own rule, and the audit
  log and grants are as sensitive as the policy.

The program goes to `%LOCALAPPDATA%\Programs\Kai` (`cmake --install`), which
the `kai_program` rule covers (run yes, delete or change no). Open question for
the owner: move logs to `%LOCALAPPDATA%\Kai` later, with its own protection?

## 6. What changed outside the Windows files

Kept small; macOS and Linux behave as before:

- `util.c` `kai_normalize_path` / `kai_expand_home` and `proc.c` (Linux
  `/proc`) call the platform layer; the Linux code moved to `platform_posix.c`.
- `health.c` (hook probe), `demo.c` (`run_capture`), `manage.c` (`open`),
  `agent_rules.c` / `approval_store.c` (stat times): the same code, moved into
  `platform_posix.c` behind `platform.h`.
- `status.c` builds the agent report in a buffer instead of assigning to
  `stdout` (not possible with MSVC).
- `policy.c`: `protect` / `allow` accept a quoted path with spaces; the
  built-in policy gets the platform's extra lines (none on POSIX).
- `hooks.c`, `install.c`, `scan.c`, `status.c`: `kai_plat_is_windows()`
  branches where the behaviour is Windows-only (the Windows command reader,
  hook entry forms, the PowerShell tool matcher, wording about the app).
- Fixed on every platform: a heap use-after-free in `kai_cmd_status_json`.

## 5. Windows shells

The bash reader (`shell.c`) treats `\` as an escape, so `type C:\Users\a\.env`
would reach the checks as `C:Usersa.env`. Windows commands are read by
`winshell.c`, which knows cmd.exe (`^` escapes, `&`, `&&`, `||`, `|`,
`%VAR%`, `cmd /c`) and PowerShell (quotes, backtick escapes, `;`, `|`,
aliases, `$env:VAR`, `-EncodedCommand` base64 UTF-16LE decoding,
`iex (iwr ...)`). Which reader runs depends on the agent's tool (section in
README: Claude Code's Bash tool is Git Bash, its PowerShell tool and Codex/Cursor
use PowerShell); when it isn't known, every reader runs and any hit stops the
command.

## 7. Phase 2: Kai Watch, the app, the installer

- **Kai Watch** (`service/win/kaisvc.c`, `etw.c`): one real-time ETW session
  (Kernel-Process, Kernel-Network, DNS-Client, and Kernel-File only with
  `watch_files on`), event-ID filters in the kernel and a PID pre-check before
  any parsing. The logic is portable C in `src/watch.c` (process tree keyed by
  PID + start time, DNS attribution, protected-file filter), unit-tested
  without ETW. Records go through libkai's audit writer in the macOS Internet
  wall's format. Heartbeat in `%ProgramData%\Kai`, trusted by
  `kai_plat_heartbeat_trusted` only when SYSTEM/Administrators own it and
  nobody else can write it; a heartbeat with `"running": false` is never a
  verified level.
- **Sessions without a Files wall:** `kai_sessions_scan`'s non-Apple branch is
  the same scan on four platform calls (process list, start time, working
  folder from the PEB, terminal/shell host). Linux lists no processes yet, so
  it is unchanged there.
- **The app** (`app/windows`): `Kai.Core` (models, copy rules, Ask Kai, model
  store; xUnit-tested) and `Kai` (WinUI 3, built in code). It reads through
  `kai.exe` and calls `kaicore.dll` (libkai, exported) in-process for what the
  macOS app does in-process (pause, daily counts, audit), so `pause` still has
  no CLI command an agent could run.
- **The installer** (`installer/windows/Kai.wxs`, WiX 5) and
  `scripts/release/build-windows-msi.ps1` (signing from the environment only;
  unsigned builds are named so and never published).
- New policy keys: `on_destructive_command off|ask|block` (Windows shells;
  off by default) and `watch_files off|on`.

## 8. Kai 2.0: `.env` hiding and wallets

- `src/envmask.c` (the engine) is shared. Changed on every platform: a UTF-8
  byte-order mark no longer hides the first name from it, and a UTF-16 file is
  read. Windows only: `.ENV`, `.env.` and `.env::$DATA` are `.env`, and values
  are also matched as UTF-16 output.
- `src/kai_mask_win.c` is `kai_mask_main.c`'s counterpart. `src/maskrun_posix.c`
  holds the fork/exec code that was in `hooks_envmask.c`, unchanged;
  `src/maskrun_win.c` does the same with `CreateProcessW`.
- `kai_envmask_active` (commands may read `.env`) is always 0 on Windows: there
  is no `kai-shell` and no Files wall behind it. `kai_envmask_tools` turns on the
  masked Read and masked tool results.
- `storage_wall.c` compiles (its decisions are unit-tested) but nothing uses it:
  the wallets are ordinary `protect` rules (`kai_plat_default_policy_extra`).
- Quitting Kai doesn't turn the hooks off, unlike macOS 2.0: "Off" is only
  believed from the Files extension's heartbeat, which Windows doesn't have.
- The saved-chats check (`site/dist/check.sh`) runs in Git for Windows: Windows
  chat folders, and Python's SQLite when there is no `sqlite3`. It doesn't read
  llama.cpp's web page in browsers there.
- Not ported: the 2.0 changes to the macOS app.
