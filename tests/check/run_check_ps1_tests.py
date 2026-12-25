# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
"""Windows: the PowerShell check (site/dist/check.ps1) gives the same answers as the
shell one (site/dist/check.sh) on made-up chats: every kind of secret, whole, cut off
and damaged, in every place chats are kept. Throwaway homes; random values, made here.

check.sh is for macOS and Linux. Here Git's Bash runs it, on a copy of the same chats in
the places Linux keeps them, with a stand-in for the sqlite3 command.

usage: python -I tests/check/run_check_ps1_tests.py
"""
import base64
import hashlib
import json
import os
import random
import re
import shutil
import sqlite3
import string
import subprocess
import sys
import tempfile
import zlib
from concurrent.futures import ThreadPoolExecutor

BASH = r"C:\Program Files\Git\bin\bash.exe"
SITE = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "site", "dist"))
if sys.platform != "win32" or not os.path.exists(BASH):
    print("NOT RUN: needs Windows, with Git for Windows to compare with check.sh")
    sys.exit(0 if sys.platform != "win32" else 1)

R = random.SystemRandom()
AN = string.ascii_letters + string.digits
rnd = lambda n, a=AN: "".join(R.choice(a) for _ in range(n))
HX = "0123456789abcdef"
sha = lambda b: hashlib.sha256(b).digest()


def crc(prefix):
    body = rnd(30)
    c, o = zlib.crc32(body.encode()), ""
    for _ in range(6):
        o, c = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[c % 62] + o, c // 62
    return prefix + body + o


def b58(raw):
    n, o = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        o = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[r] + o
    return o


def xprv():
    d = bytes.fromhex("0488ADE4") + os.urandom(74)
    return b58(d + sha(sha(d))[:4])


WORDS = re.search(r"sub bip_words \{ return qw\((.*?)\)", open(os.path.join(SITE, "check.sh"), encoding="utf-8").read(), re.S).group(1).split()


def phrase(n, good=True):
    ent = os.urandom(n * 4 // 3)
    bits = "".join(f"{b:08b}" for b in ent) + f"{sha(ent)[0]:08b}"[:n // 3]
    w = [WORDS[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11)]
    if not good:
        w[0], w[1] = w[1], w[0]
        w[-1] = WORDS[(WORDS.index(w[-1]) + 1) % 2048]
    return w


def der(t, b):
    n = len(b)
    return bytes([t]) + (bytes([n]) if n < 128 else b"\x82" + n.to_bytes(2, "big")) + b


num = lambda n: der(2, b"\x00" + bytes([R.randrange(128, 256)]) + os.urandom(n - 1))
s4 = lambda b: len(b).to_bytes(4, "big") + b
P256, PRIME = bytes.fromhex("2a8648ce3d030107"), bytes.fromhex("2a8648ce3d0201")


def pem(label, raw, head=""):
    b = base64.b64encode(raw).decode()
    return "\n".join(["-----BEGIN " + label + " PRIVATE KEY-----" if label else "-----BEGIN " + "PRIVATE KEY-----", *([head] if head else []),
                      *[b[i:i + 64] for i in range(0, len(b), 64)], "-----END " + (label + " " if label else "") + "PRIVATE KEY-----"]) + "\n"


def rsa_raw():
    return der(0x30, der(2, b"\0") + num(256) + der(2, b"\1\0\1") + num(255) + num(128) * 1 + num(128) + num(128) + num(128) + num(128))


def ec_raw():
    return der(0x30, der(2, b"\1") + der(4, os.urandom(32)) + der(0xA0, der(6, P256)) + der(0xA1, der(3, b"\0\4" + os.urandom(64))))


def openssh(cipher=b"none", name=b"me@my-laptop"):
    pk = os.urandom(32)
    pub = s4(b"ssh-ed25519") + s4(pk)
    prv = os.urandom(4) * 2 + s4(b"ssh-ed25519") + s4(pk) + s4(os.urandom(32) + pk) + s4(name) + b"\1\2\3"
    if cipher != b"none":
        prv = os.urandom(160)
    return pem("OPENSSH", b"openssh-key-v1\0" + s4(cipher) + s4(b"none") + s4(b"") + (1).to_bytes(4, "big") + s4(pub) + s4(prv))


def keys():
    rsa, ec = rsa_raw(), ec_raw()
    pk8 = der(0x30, der(2, b"\0") + der(0x30, der(6, PRIME) + der(6, P256)) + der(4, ec_raw()))
    ed = der(0x30, der(2, b"\0") + der(0x30, der(6, bytes.fromhex("2b6570"))) + der(4, der(4, os.urandom(32))))
    out = [openssh(), openssh(b"aes256-ctr"), pem("RSA", rsa), pem("EC", ec), pem("", pk8), pem("", ed),
           pem("ENCRYPTED", der(0x30, os.urandom(120))), pem("RSA", os.urandom(1192), "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC," + rnd(32, "0123456789ABCDEF") + "\n")]
    cut = openssh().splitlines()
    out += ["\n".join(cut[:2] + cut[-1:]) + "\n", pem("RSA", rsa_raw()[:-9]), openssh()[:200]]
    return out


def tokens():
    pw = lambda n=14: "q7" + rnd(n)
    good = ["sk-ant-api03-" + rnd(93) + "AA", "sk-ant-oat01-" + rnd(90) + "AA", "sk-proj-" + rnd(74) + "T3BlbkFJ" + rnd(74), "sk-" + rnd(20) + "T3BlbkFJ" + rnd(20),
            crc("ghp_"), crc("gho_"), "github_pat_" + rnd(22) + "_" + rnd(59), crc("npm_"), 'AWS_SECRET_ACCESS_KEY="' + rnd(40) + '"', "AIza" + rnd(35), "GOCSPX-" + rnd(28),
            "glpat-" + rnd(24), "xoxb-" + rnd(10, "123456789") + "-" + rnd(24), "sk_" + "live_" + rnd(24), "sk-or-v1-" + rnd(64, HX), "hf_" + rnd(34, string.ascii_letters),
            "gsk_" + rnd(52), "xai-" + rnd(80), "pplx-" + rnd(48), "b10_" + rnd(12) + "." + rnd(24), "BASETEN_API_KEY=" + rnd(8) + "." + rnd(32), "r8_" + rnd(37),
            "SG." + rnd(22) + "." + rnd(43), "pypi-AgEIcHlwaS5vcmc" + rnd(60), "dop_v1_" + rnd(64, HX), "dapi" + rnd(32, HX), "ntn_" + rnd(11, "123456789") + rnd(35), "lin_api_" + rnd(40),
            "shpat_" + rnd(32, HX), "PRIVATE_KEY=0x" + rnd(64, HX), xprv(), "postgres://app:" + pw() + "@db.acme.com:5432/x", "mongodb+srv://u:" + pw() + "@c0.abcd.mongodb.net/x"]
    odd = ["sk-ant-api03-" + rnd(40), "sk-proj-" + rnd(30), "ghp_" + rnd(36), "npm_" + rnd(36), "ghp_" + "x" * 36, "glpat-your-token-here-1234", xprv()[:-1] + "1", "AIza" + rnd(20),
           "postgres://user:password@localhost/db", "postgres://app:" + pw(3) + "@db.acme.com/x", "redis://:" + pw() + "@cache:6379", "mysql://a:" + pw() + "@10.0.0.4/x", "postgres://a:$PW@db.acme.com/x",
           "postgres://a:" + pw() + "@db.example.com/x", "x" + crc("ghp_"), crc("ghp_") + "Z"]
    return good, odd


def main():
    root = os.path.realpath(tempfile.mkdtemp(prefix="kai ps1 "))
    try:
        return run(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def put(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))


# What check.sh asks of sqlite3: sqlite3 -batch -init /dev/null file:DB?mode=ro&immutable=1 QUERIES
SQLITE3 = """import re, sqlite3, sys
u = re.sub(r"^file:/([A-Za-z])/", lambda m: "file:///" + m.group(1) + ":/", sys.argv[4])
c = sqlite3.connect(u, uri=True)
c.text_factory = bytes
b = lambda v: b"" if v is None else v if isinstance(v, bytes) else str(v).encode()
for q in sys.argv[5].split(";"):
    for r in c.execute(q) if q.strip() else ():
        sys.stdout.buffer.write(b"|".join(map(b, r)) + b"\\n")
"""


def make_db(p, ddl, sql, rows):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    c = sqlite3.connect(p)
    c.executescript(ddl)
    c.executemany(sql, rows)
    c.commit()
    c.close()


def line(text, role="user", day=1):
    c = [{"type": "tool_result", "content": text}] if role == "tool" else text
    return json.dumps({"type": "user" if role == "tool" else role, "timestamp": f"2026-11-{day:02}T10:00:00Z", "message": {"role": "user" if role == "tool" else role, "content": c}}, ensure_ascii=False) + "\n"


def texts():
    good, odd = tokens()
    ks = keys()
    ph = [" ".join(phrase(12)), " ".join(phrase(24)), "\n".join(f"{i + 1}. {w}" for i, w in enumerate(phrase(12))), " ".join(phrase(12, False)), " ".join(phrase(18)) + " extra words here that are not"]
    out = [R.choice(["use ", "caf\u00e9 \u2192 ", "see deploy/prod.yaml\n", "in ~/app/tests/key.pem: "]) + t + R.choice([" please", "\nnext line", ".", "'"]) for t in good + odd]
    return out + ["key:\n" + k for k in ks] + ["my wallet recovery phrase is: " + p for p in ph] + ["seed: " + ph[0] + " " + "pad words " * 700 + ph[1], "nothing here"], ks


def run(root):
    h = os.path.join(root, "home")
    j = lambda *a: os.path.join(h, *a)
    roles = ["user", "assistant", "tool"]
    secrets = []
    t, ks = texts()
    put(j(".claude", "projects", "p one", "a.jsonl"), "".join(line(x, roles[i % 3], i % 28 + 1) for i, x in enumerate(t)))
    secrets += t
    put(j(".claude", "projects", "p one", "sub", "notes.txt"), "\r\n".join(ks[:6]) + "\n" + "    12\u2192" + "\n    13\u2192".join(openssh().splitlines()) + "\n")
    put(j(".claude", "history.jsonl"), line(t[0]) + line(t[3]))           # the same secret in two places counts once
    put(j(".claude", "projects", "p one", "auth.json"), line(tokens()[0][4]))          # a login: never opened
    put(j(".claude", "projects", "p one", "id_ed25519"), openssh())
    put(j(".claude", "projects", "p one", "shot.png"), tokens()[0][4])
    t, _ = texts()
    secrets += t
    put(j(".codex", "sessions", "2026", "r.jsonl"), "".join(line(x) for x in t[::2]))
    make_db(j("AppData", "Roaming", "Cursor", "User", "globalStorage", "state.vscdb"), "CREATE TABLE cursorDiskKV(key TEXT UNIQUE, value BLOB);", "INSERT INTO cursorDiskKV VALUES(?,?)",
            [(f"bubbleId:chat{i % 5}:b{i}", json.dumps({"type": i % 2 + 1, "text": x}).encode()) for i, x in enumerate(t)]
            + [(f"composerData:chat{i}", json.dumps({"name": f"Chat number {i}", "createdAt": 1764580000000})) for i in range(3)] + [("other:x", tokens()[0][4])])
    put(j(".cursor", "projects", "p", "agent-transcripts", "x", "x.jsonl"), line(tokens()[0][11]))
    put(j(".cursor", "projects", "p", "other.json"), line(tokens()[0][11]))            # not a chat
    make_db(j(".local", "share", "opencode", "opencode.db"), "CREATE TABLE part(id, data TEXT); CREATE TABLE account(token TEXT); CREATE TABLE message(data TEXT);", "INSERT INTO part VALUES(1,?)", [(x,) for x in texts()[0]])
    make_db(j("AppData", "Roaming", "Block", "goose", "data", "sessions", "sessions.db"), "CREATE TABLE messages(content_json TEXT);", "INSERT INTO messages VALUES(?)", [(json.dumps(x),) for x in texts()[0]])
    put(j("AppData", "Roaming", "Block", "goose", "data", "logs", "cli", "llm_request.0.jsonl"), "".join(line(x) for x in texts()[0][:9]))
    put(j("AppData", "Roaming", "Block", "goose", "data", "logs", "cli", "other.log"), line(tokens()[0][4]))               # not a chat
    make_db(j("AppData", "Local", "Ollama", "db.sqlite"), "CREATE TABLE messages(content TEXT, thinking TEXT);", "INSERT INTO messages VALUES(?,NULL)", [(x,) for x in texts()[0]])
    put(j(".gemini", "tmp", "k", "chats", "c.json"), "".join(line(x) for x in texts()[0][:20]))
    put(j(".lmstudio", "conversations", "c.json"), "".join(line(x) for x in texts()[0][20:]))
    lin = os.path.join(root, "home sh")                                     # the same chats, where check.sh looks
    shutil.copytree(h, lin)
    for a, b in (("AppData/Roaming/Cursor", ".config/Cursor"), ("AppData/Roaming/Block/goose/data/logs", ".local/state/goose/logs"), ("AppData/Roaming/Block/goose/data", ".local/share/goose"), ("AppData/Local/Ollama", "Library/Application Support/Ollama")):
        os.makedirs(os.path.dirname(os.path.join(lin, b)), exist_ok=True)
        os.rename(os.path.join(lin, a), os.path.join(lin, b))
    tools = os.path.join(root, "tools")
    for f in ("check.sh", "check.ps1"):                                     # as the website serves them, whatever Git did to the line ends
        put(os.path.join(tools, f), open(os.path.join(SITE, f), "rb").read().replace(b"\r\n", b"\n"))
    put(os.path.join(tools, "sqlite3.py"), SQLITE3)
    put(os.path.join(tools, "bin", "sqlite3"), '#!/bin/sh\nexport MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL="*"\nexec "$KAI_TEST_PYTHON" -I "$KAI_TEST_SQLITE3" "$@"\n')
    empty = os.path.join(root, "empty")
    broken = os.path.join(root, "broken")
    os.makedirs(empty)
    put(os.path.join(broken, "AppData", "Roaming", "Cursor", "User", "globalStorage", "state.vscdb"), b"not a database" * 90)

    drop = ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_DATA_HOME", "OPENCODE_DB", "GOOSE_PATH_ROOT", "GEMINI_CLI_HOME", "PI_CODING_AGENT_DIR", "PI_CODING_AGENT_SESSION_DIR", "LLAMA_HOME")

    def go(kind, hm, *a):
        env = {k: v for k, v in os.environ.items() if k not in drop}
        env.update(PYTHONIOENCODING="utf-8", KAI_TEST_PYTHON=sys.executable, KAI_TEST_SQLITE3=os.path.join(tools, "sqlite3.py"))
        if kind == "sh":
            env["PATH"] = os.path.join(tools, "bin") + os.pathsep + env["PATH"]
        env.update(USERPROFILE=hm, HOME="/" + hm[0].lower() + hm[2:].replace("\\", "/"), APPDATA=os.path.join(hm, "AppData", "Roaming"), LOCALAPPDATA=os.path.join(hm, "AppData", "Local"))
        cmd = [BASH, tools.replace("\\", "/") + "/check.sh"] if kind == "sh" else ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(tools, "check.ps1")]
        r = subprocess.run([*cmd, *a], env=env, cwd=root, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r\n", "\n")

    before = {os.path.join(d, f): (os.stat(os.path.join(d, f)).st_mtime_ns, os.path.getsize(os.path.join(d, f))) for d, _, fs in os.walk(root) for f in fs}
    jobs = {"sh": ("sh", lin, "--json"), "ps": ("ps", h, "--json"), "shd": ("sh", lin, "--details"), "psd": ("ps", h, "--details"), "psp": ("ps", h), "e": ("ps", empty), "b": ("ps", broken), "x": ("ps", h, "--nonsense"), "shp": ("ps", h, "--details", "--share")}
    with ThreadPoolExecutor(4) as ex:
        got = {k: v for k, v in zip(jobs, ex.map(lambda a: go(*a), jobs.values()))}
    after = {os.path.join(d, f): (os.stat(os.path.join(d, f)).st_mtime_ns, os.path.getsize(os.path.join(d, f))) for d, _, fs in os.walk(root) for f in fs}

    # Windows PowerShell itself writes this one at every start, whatever it runs.
    own = os.path.join("AppData", "Local", "Microsoft", "Windows", "PowerShell", "StartupProfileData-NonInteractive")
    for k in [k for k in after if any(k == os.path.join(x, own) for x in (h, empty, broken))]:
        after.pop(k)

    fails = 0

    def check(ok, what, seen=""):
        nonlocal fails
        fails += not ok
        print("ok  " if ok else "FAIL", what, "" if ok else str(seen)[:1500])

    a = json.loads(got["sh"][1])
    try:
        b = json.loads(got["ps"][1])
    except ValueError:
        check(False, "check.ps1 runs", got["ps"])
        return fails
    for k in ("potential", "possible", "whole", "skipped", "types", "agents"):
        check(a[k] == b[k], f"the same {k} as check.sh ({a[k] if isinstance(a[k], int) else len(a[k])})", (a[k], b[k]))
    check(len(a["types"]) == 29, "every kind of secret is in the test", sorted(a["types"]))

    field = re.compile(r"^     (Fingerprint|Ends in|Server|Length|Key name|File nearby|Got in by|Seen|Cursor chat|Kai ID) +(.*?)(?:, started .*)?$", re.M)
    fa, fb = (sorted(field.findall(got[k][1])) for k in ("shd", "psd"))
    check(fa == fb and len(fa) > 200, f"--details: the same {len(fa)} facts", [x for x in fa if x not in fb][:5] + ["|"] + [x for x in fb if x not in fa][:5])
    saved = re.compile(r"^     Saved in +(.*)$", re.M)
    sa, sb = (sorted(x.replace("~/AppData/Roaming/Block/goose/data/logs", "~/.local/state/goose/logs") for x in saved.findall(got[k][1])) for k in ("shd", "psd"))
    check(sa == sb and any("goose/logs" in x for x in sb), "--details: the same files", (sa, sb))
    whole = [v for s in secrets for v in re.findall(r"[A-Za-z0-9_.+/-]{24,}", s) if "/" not in v]
    check(len(whole) > 100 and not any(v in got[k][1] for v in whole for k in ("psd", "psp", "ps", "shp")), "never a whole secret")
    check(got["psp"][0] == 0 and "potential secrets" in got["psp"][1] and "..." not in got["psp"][1] and "~/" not in got["psp"][1], "the plain report: counts only", got["psp"])
    check(got["shp"][0] == 0 and "potential secrets" in got["shp"][1] and "Which ones" not in got["shp"][1] and "~/" not in got["shp"][1], "--share: counts only, whatever else was asked", got["shp"])
    check(got["e"][0] == 0 and "weren't found here" in got["e"][1], "no chats", got["e"])
    check(got["b"][0] == 0 and "couldn't be read" in got["b"][1] and "No known secret" not in got["b"][1], "a broken database is never 'nothing found'", got["b"])
    check(got["x"][0] == 2 and "usage" in got["x"][1], "a wrong option", got["x"])
    check(before == after, "nothing was changed or created", [os.path.relpath(k, root) for k in set(before) ^ set(after)] + [os.path.relpath(k, root) for k in before if k in after and before[k] != after[k]])
    return fails


n = main()
print("failures:", n)
sys.exit(1 if n else 0)
