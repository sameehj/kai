# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
"""Windows: the public check (site/dist/check.sh) on made-up chats in a throwaway
home. Tokens are random, made here.

usage: python -I tests/windows/run_win_check_tests.py
"""
import json
import os
import random
import shutil
import sqlite3
import string
import subprocess
import sys
import tempfile

BASH = r"C:\Program Files\Git\bin\bash.exe"
SH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "site", "dist", "check.sh").replace("\\", "/")
if sys.platform != "win32" or not os.path.exists(BASH):
    print("needs Windows with Git for Windows: skipped")
    sys.exit(0)
h = os.path.realpath(tempfile.mkdtemp(prefix="kai chk "))
rnd = lambda n: "".join(random.SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(n))
tok = {k: "glpat-" + rnd(24) for k in ("claude", "codex", "cursor", "ollama", "goose")}


def put(rel, text):
    p = os.path.join(h, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)


def db(rel, ddl, sql, rows):
    p = os.path.join(h, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    c = sqlite3.connect(p)
    c.execute(ddl)
    c.executemany(sql, rows)
    c.commit()
    c.close()


msg = lambda t: json.dumps({"type": "user", "timestamp": "2026-12-01T10:00:00Z", "message": {"role": "user", "content": "use " + t + " please"}}) + "\n"
put(".claude/projects/p/a.jsonl", msg("nothing") + msg(tok["claude"]))
put(".codex/sessions/2026/s.jsonl", msg(tok["codex"]))
db("AppData/Roaming/Cursor/User/globalStorage/state.vscdb", "CREATE TABLE cursorDiskKV(key TEXT, value BLOB)", "INSERT INTO cursorDiskKV VALUES(?,?)",
   [("bubbleId:c1:b1", json.dumps({"text": "caf\u00e9 " + tok["cursor"]}).encode()), ("composerData:c1", json.dumps({"name": "My chat", "createdAt": 1764580000000}))])
db("AppData/Local/Ollama/db.sqlite", "CREATE TABLE messages(content TEXT, thinking TEXT)", "INSERT INTO messages VALUES(?,?)", [("line1\nkey " + tok["ollama"], None)])
db("AppData/Roaming/Block/goose/data/sessions/sessions.db", "CREATE TABLE messages(content_json TEXT)", "INSERT INTO messages VALUES(?)", [(json.dumps(tok["goose"]),)])
env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_DATA_HOME", "OPENCODE_DB", "GOOSE_PATH_ROOT", "GEMINI_CLI_HOME", "PI_CODING_AGENT_DIR", "LLAMA_HOME")}
env["HOME"] = "/" + h[0].lower() + h[2:].replace("\\", "/")
before = {os.path.join(d, f): os.stat(os.path.join(d, f)).st_mtime_ns for d, _, fs in os.walk(h) for f in fs}


def run(*a):
    r = subprocess.run([BASH, SH, *a], env=env, cwd=h, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")


fails = 0


def check(ok, what, seen=""):
    global fails
    fails += not ok
    print("ok  " if ok else "FAIL", what, "" if ok else seen[-1500:])


try:
    rc, o = run("--json")
    j = json.loads(o) if rc == 0 else {}
    a = {k: v["found"] for k, v in j.get("agents", {}).items()}
    check(a == {"Claude Code": 1, "Codex": 1, "Cursor": 1, "Ollama": 1, "Goose": 1}, "one secret found in each agent", o)
    rc, o = run()
    check(rc == 0 and "5 potential secrets" in o, "the plain report", o)
    check(not any(t in o or t[-4:] in o for t in tok.values()), "the plain report shows no part of a secret", o)
    rc, d = run("--details")
    check(rc == 0 and '"My chat"' in d and all("..." + t[-4:] in d for t in tok.values()), "--details names the Cursor chat and last 4 characters", d)
    check(not any(t in d for t in tok.values()), "--details never shows a whole secret", d)
    after = {os.path.join(p, f): os.stat(os.path.join(p, f)).st_mtime_ns for p, _, fs in os.walk(h) for f in fs}
    check(before == after, "nothing was changed or created")
finally:
    shutil.rmtree(h, ignore_errors=True)
print("failures:", fails)
sys.exit(1 if fails else 0)
