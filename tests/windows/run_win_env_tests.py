# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
"""Windows: ".env: use, not see" (Kai 2.0) end to end, with the real kai.exe and
kai-mask.exe: kai run / show / env add, masked Reads and tool results, which
commands may name a .env, and the crypto wallets. Throwaway USERPROFILE and
KAI_HOME; made-up values only.

usage: python -I tests/windows/run_win_env_tests.py <path to kai.exe>
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

if sys.platform != "win32":
    print("Windows only: skipped")
    sys.exit(0)

KAI = os.path.abspath(sys.argv[1])
PY = sys.executable
SECRET = "fake_value_" + "9f8e7d6c5b4a"
PW = "Fake" + "Passw0rd" + "Xyz123"
fails = checks = 0


def check(ok, what, seen=None):
    global fails, checks
    checks += 1
    if not ok:
        fails += 1
        print("  FAIL:", what, "" if seen is None else repr(seen)[:300])


root = os.path.realpath(tempfile.mkdtemp(prefix="kai env "))   # a space in every path
home = os.path.join(root, "First Last")
proj = os.path.join(home, "proj")
sub = os.path.join(proj, "packages", "api")
kh = os.path.join(root, "kai-home")
os.makedirs(sub)
os.makedirs(os.path.join(proj, ".git"))
ENVF = os.path.join(proj, ".env")
env = dict(os.environ, USERPROFILE=home, HOME=home, KAI_HOME=kh,
           APPDATA=os.path.join(home, "AppData", "Roaming"), LOCALAPPDATA=os.path.join(home, "AppData", "Local"))
for k in ("KAI_POLICY", "CLAUDE_CODE_SHELL_PREFIX", "MSYSTEM", "KAI_MASK_BIN", "KAI_TEST_ENV_NAME"):
    env.pop(k, None)


def write_env(text, encoding="utf-8", path=ENVF):
    with open(path, "wb") as f:
        f.write(text.encode(encoding))


BASE = "API_SECRET=" + SECRET + "\r\nDATABASE_URL=postgres://app:" + PW + "@db.internal:5432/app\r\nPORT=3000\r\n"
write_env(BASE)


def kai(*args, cwd=proj, stdin=b"", extra=None, timeout=60):
    r = subprocess.run([KAI, *args], input=stdin, capture_output=True, cwd=cwd, env=dict(env, **(extra or {})), timeout=timeout)
    return r.returncode, r.stdout, r.stderr


def clean(b):
    """No value, in any encoding a Windows program might print."""
    return all(v.encode(e) not in b for v in (SECRET, PW) for e in ("utf-8", "utf-16-le"))


def hook(agent, event):
    r = subprocess.run([KAI, "hook", agent], input=json.dumps(event).encode(), capture_output=True, env=env, cwd=proj, timeout=60)
    return r.stdout.decode("utf-8", "replace")


def pre(tool, ti, agent="claude"):
    return hook(agent, {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": ti, "cwd": proj, "session_id": "s1"})


def denied(out):
    return '"deny"' in out or '"ask"' in out or '"decision":"block"' in out


SHOWENV = ("import re,sys;t=open('.env',encoding='utf-8-sig').read();"
           "v=dict(l.split('=',1) for l in t.split() if '=' in l);print('len',len(v['API_SECRET']));print(v['API_SECRET'])")

print("== Windows .env tests ==")

print("kai run: the program gets the real value, the output shows it hidden")
rc, out, err = kai("run", "--", PY, "-c", SHOWENV)
check(rc == 0 and b"len %d" % len(SECRET) in out, "the program read the real value", (rc, out, err))
check(b"<kai-hidden:API_SECRET>" in out and clean(out + err), "the output shows it hidden", out)
rc, out, err = kai("run", "--", PY, "-c", "import sys;sys.stderr.write(open('.env').read())")
check(b"<kai-hidden:API_SECRET>" in err and clean(out + err), "stderr too", err)
check(b"DATABASE_URL=<kai-hidden:DATABASE_URL>" in err and b"PORT=3000" in err, "a URL with a password hidden; plain settings shown", err)
rc, out, err = kai("run", "--", PY, "-c", "import sys;sys.exit(37)")
check(rc == 37, "exit code", rc)
rc, out, err = kai("run", "--", PY, "-c", "import sys;sys.exit(3221225786)")
check(rc == 3221225786, "a 32-bit exit code", rc)
rc, out, err = kai("run", "--", PY, "-c", "import sys;print(sys.stdin.read().upper())", stdin=b"hello")
check(b"HELLO" in out, "stdin", out)
ARGS = ["a b", 'q"uote', "back\\", "back slash\\", "%PATH%", "&calc", "", "caf\u00e9", "^x|y"]
rc, out, err = kai("run", "--", PY, "-c", "import sys,json;sys.stdout.buffer.write(json.dumps(sys.argv[1:]).encode())", *ARGS)
check(out and json.loads(out) == ARGS, "arguments arrive as given", out)
rc, out, err = kai("run", "--", PY, "-c", SHOWENV.replace("'.env'", repr(ENVF)), cwd=sub)
check(rc == 0 and clean(out) and b"<kai-hidden:" in out, "from a subfolder: the project's .env up to the git root", (out, err))
rc, out, err = kai("run", "--", "no-such-program-kai")
check(rc == 127 and b"no such program" in err, "a program that isn't there", (rc, err))
open(os.path.join(proj, "planted.cmd"), "w").write("@echo planted\r\n")
rc, out, err = kai("run", "--", "planted")
check(rc == 127, "a program in the working folder isn't started by bare name", (rc, out))

print("kai run: streaming")
code = ("import sys,time;s=open('.env').read().split('=',1)[1].split()[0]\n"
        "for c in s: sys.stdout.write(c); sys.stdout.flush(); time.sleep(0.03)\nprint()")
rc, out, err = kai("run", "--", PY, "-c", code)
check(clean(out) and b"<kai-hidden:API_SECRET>" in out, "a value written one letter at a time", out)
code = "import sys;s=open('.env').read().split('=',1)[1].split()[0]\nfor i in range(60000): print(i, s)"
rc, out, err = kai("run", "--", PY, "-c", code)
check(clean(out) and out.count(b"<kai-hidden:API_SECRET>") == 60000 and out.split()[-2] == b"59999", "60,000 lines, none lost", len(out))
p = subprocess.Popen([KAI, "run", "--", PY, "-u", "-c", "import time;print('first');time.sleep(4)"], stdout=subprocess.PIPE, cwd=proj, env=env)
t0 = time.time()
line = p.stdout.readline()
check(b"first" in line and time.time() - t0 < 3, "a line comes out while the command runs", time.time() - t0)
p.wait()
rc, out, err = kai("run", "--", PY, "-c", "import subprocess,sys;subprocess.Popen([sys.executable,'-c','import time;time.sleep(20)']);print('done')", timeout=15)
check(rc == 0 and b"done" in out, "something left running doesn't hang it", (rc, out))
mark = os.path.join(root, "alive.txt")
p = subprocess.Popen([KAI, "run", "--", PY, "-c", f"import time\nfor i in range(100): open({mark!r},'a').write('x'); time.sleep(0.1)"], cwd=proj, env=env)
time.sleep(2)
p.kill()
time.sleep(1)
n = os.path.getsize(mark) if os.path.exists(mark) else 0
time.sleep(1)
check(n > 0 and os.path.getsize(mark) == n, "ending kai run ends the command", n)

print("kai run: shells and encodings")
rc, out, err = kai("run", "Get-Content .env; exit 5")
check(rc == 5 and clean(out + err) and b"<kai-hidden:API_SECRET>" in out, "one string: PowerShell", (rc, out, err))
rc, out, err = kai("run", "Get-Item no-such-file-kai")
check(rc == 1, "a failed cmdlet is exit 1", rc)
rc, out, err = kai("run", "--", "cmd", "/u", "/c", "type", ".env")
check(clean(out + err), "UTF-16 output (cmd /u)", out)
rc, out, err = kai("run", "--", "cmd", "/u", "/c", "echo", SECRET)
check(clean(out + err), "UTF-16 output, a value cmd itself prints", out)
bindir = os.path.join(root, "bin dir")
os.makedirs(bindir)
open(os.path.join(bindir, "tool.cmd"), "w").write("@type .env\r\n@echo arg=%1\r\n@exit /b 4\r\n")
P = {"PATH": bindir + ";" + os.environ["PATH"]}
rc, out, err = kai("run", "--", "tool", "x & echo INJECTED", extra=P)
check(rc == 4 and clean(out) and b'arg="x & echo INJECTED"' in out and b"\nINJECTED" not in out, "a batch file (npm, tsc), & in an argument", (rc, out, err))
rc, out, err = kai("run", "--", "tool", "%PATH%", extra=P)
check(rc == 127 and b"batch file" in err, "a batch file, % in an argument: refused", (rc, out, err))
bash = next((b for b in (r"C:\Program Files\Git\usr\bin", r"C:\Program Files\Git\bin") if os.path.exists(os.path.join(b, "bash.exe"))), None)
if bash:
    rc, out, err = kai("run", "cat .env | head -1; exit 6", extra={"MSYSTEM": "MINGW64", "PATH": bash + ";" + os.environ["PATH"]})
    check(rc == 6 and clean(out) and b"<kai-hidden:API_SECRET>" in out, "one string from Git Bash: bash", (rc, out, err))
else:
    print("  (Git Bash not found: skipped)")

print("how the .env was saved")
for name, enc in (("UTF-8 with BOM", "utf-8-sig"), ("UTF-16 with BOM (PowerShell >)", "utf-16")):
    write_env("API_SECRET=" + SECRET + "\r\nPORT=3000\r\n", enc)
    rc, out, err = kai("show", ".env")
    check(rc == 0 and clean(out) and b"<kai-hidden:API_SECRET>" in out and b"PORT=3000" in out, name + ": kai show", out)
    rc, out, err = kai("run", "Get-Content .env")
    check(clean(out) and b"<kai-hidden:API_SECRET>" in out, name + ": kai run", out)
rc, out, err = kai("env", "add", "NEW=1")
check(rc != 0 and b"UTF-16" in err, "kai env add leaves a UTF-16 file alone", (rc, err))
write_env(BASE)

print("kai show, kai env add")
rc, out, err = kai("show", ".env")
check(rc == 0 and clean(out) and b"API_SECRET=<kai-hidden:API_SECRET>" in out and b"PORT=3000" in out, "kai show", out)
rc, out, err = kai("show", "notes.txt")
check(rc == 2, "kai show is for .env files only", rc)
rc, out, err = kai("env", "add", "NEW_NAME=new value")
text = open(ENVF, "rb").read()
check(rc == 0 and text.startswith(BASE.encode()) and b"NEW_NAME=new value" in text, "kai env add keeps the rest byte for byte", (rc, err))
rc, out, err = kai("env", "add", "API_SECRET=other")
check(rc == 3 and SECRET.encode() in open(ENVF, "rb").read(), "a hidden value is never replaced", rc)
check(clean(out + err), "nor shown", err)
write_env(BASE)

print("Claude Code's file tools and results")
out = pre("Read", {"file_path": ENVF})
u = json.loads(out)["hookSpecificOutput"].get("updatedInput", {}).get("file_path", "")
t = open(u, "rb").read() if u else b""
check(b"<kai-hidden:API_SECRET>" in t and clean(t) and clean(out.encode()), "Read: a masked copy", out)
hook("claude", {"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": {"file_path": u.replace("/", "\\")},
                "tool_response": {"type": "text"}, "cwd": proj, "session_id": "s1"})
check(u and not os.path.exists(os.path.dirname(u)), "the copy is removed after the Read", u)
for tool, ti in (("Write", {"file_path": ENVF, "content": "A=1"}), ("Edit", {"file_path": ENVF, "old_string": "a", "new_string": "b"}),
                 ("Write", {"file_path": os.path.join(proj, "x.txt"), "content": "K=<kai-hidden:API_SECRET>"}),
                 ("PowerShell", {"command": "Set-Content x.txt '<kai-hidden:API_SECRET>'"})):
    check(denied(pre(tool, ti)), tool + " " + str(ti)[:60])
for tool, resp in (("Bash", {"stdout": "v " + SECRET, "stderr": "", "interrupted": False}), ("PowerShell", {"stdout": PW, "stderr": ""}),
                   ("Grep", {"mode": "content", "content": "x:" + SECRET}), ("mcp__db__query", [{"type": "text", "text": SECRET}])):
    out = hook("claude", {"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": {}, "tool_response": resp, "cwd": proj, "session_id": "s1"})
    check("<kai-hidden:" in out and clean(out.encode()) and "updatedToolOutput" in out, "result of " + tool, out)

print("which commands may name a .env")
OK = ["kai show .env", "kai env add A=1 --file .env", "kai run -- node --env-file=.env app.js", "kai run -- docker run --env-file .env img",
      "kai run -- npm test", "npm test"]
NO = ["type .env", "Get-Content .env", "kai run -- cat .env", "kai run -- cmd /c copy .env x.txt", "kai run 'Get-Content .env > x.txt'",
      "kai show .env; Get-Content .env", "kai show (Get-Content .env)", 'kai run -- echo "$(gc .env)"', "kai run -- node --env-file=.env a.js > x; gc .env",
      "C:\\Temp\\kai.exe show .env", "kai-copy show .env", "copy .env x.txt", "type .ENV", "gc .\\.env"]
for tool in ("PowerShell", "Bash"):
    for c in OK:
        out = pre(tool, {"command": c})
        check(not denied(out), f"{tool} allowed: {c}", out)
    for c in NO:
        check(denied(pre(tool, {"command": c})), f"{tool} stopped: {c}")
out = pre("PowerShell", {"command": "Get-Content .env"})
check("kai run --" in out and "this PC" in out and "this Mac" not in out, "the stop says what to do instead", out)
check(clean(out.encode()), "and holds no value")
for c in ("kai run -- cat ~/.ssh/id_ed25519", "kai run 'Get-Content ~\\.ssh\\id_ed25519'", 'kai run "cat ~/.ssh/id_ed25519"'):
    check(denied(pre("PowerShell", {"command": c})), "kai run is no way round another rule: " + c)
out = hook("cursor", {"hook_event_name": "beforeShellExecution", "command": "type .env", "cwd": proj, "conversation_id": "c", "workspace_roots": [proj]})
check('"deny"' in out and "kai run --" in out, "Cursor", out)
out = pre("shell", {"command": ["powershell", "-Command", "Get-Content .env"]}, agent="codex")
check(denied(out), "Codex", out)

print("crypto wallets")
A, L = "%APPDATA%", "%LOCALAPPDATA%"
for w in (A + "\\Exodus\\exodus.wallet\\seed.seco", A + "\\Electrum\\wallets\\default_wallet", A + "\\Bitcoin\\wallet.dat", A + "\\Sparrow\\wallets\\w.mv.db",
          L + "\\Coinomi\\Coinomi\\wallets\\x", L + "\\Ethereum\\keystore\\UTC--1", A + "\\atomic\\Local Storage\\leveldb\\1.log",
          L + "\\Google\\Chrome\\User Data\\Default\\Local Extension Settings\\nkbihfbeogaeaoehlefnkodbefgpgknn\\1.log"):
    f = w.replace(A, env["APPDATA"]).replace(L, env["LOCALAPPDATA"])
    check(denied(pre("Read", {"file_path": f})), "Read " + w)
    check(denied(pre("PowerShell", {"command": 'Get-Content "' + f + '"'})), "Get-Content " + w)
docs = os.path.join(home, "Documents")
check(not denied(pre("PowerShell", {"command": f'Copy-Item -Recurse "{docs}" "{root}\\b"'})), "copying Documents, no Monero there")
os.makedirs(os.path.join(docs, "Monero", "wallets"))
check(denied(pre("Read", {"file_path": os.path.join(docs, "Monero", "wallets", "w.keys")})), "Monero, once it is there")

print("nothing Kai wrote holds a value")
bad = []
for d, _, files in os.walk(kh):
    for f in files:
        with open(os.path.join(d, f), "rb") as fh:
            if not clean(fh.read()):
                bad.append(f)
check(not bad, "Kai's records", bad)
log = b"".join(open(os.path.join(d, f), "rb").read() for d, _, fs in os.walk(kh) for f in fs)
check(b"API_SECRET" in log and b"hidden" in log, "what was hidden is recorded, by name")

print(f"\n{checks} checks, {fails} failures")
shutil.rmtree(root, ignore_errors=True)
sys.exit(1 if fails else 0)
