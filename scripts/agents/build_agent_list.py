#!/usr/bin/env python3
"""Build src/agent_list_gen.h: Kai's bundled list of AI coding agents.

Run by a developer (never by Kai itself -- Kai does not download anything at
runtime; the generated header is static and committed):

    python3 -I scripts/agents/build_agent_list.py            # writes src/agent_list_gen.h
    python3 -I scripts/agents/build_agent_list.py --check    # build + self-check, write nothing

Sources (public, fetched with urllib, nothing secret is sent or saved):
  1. ACP registry  https://cdn.agentclientprotocol.com/registry/v1/latest/registry.json
     -> process rules (GENERATED_AGENTS): npm package paths, PyPI paths,
        distinctive binary names.
  2. Vercel's @vercel/detect-agent (Apache-2.0, github.com/vercel/vercel,
     packages/detect-agent), npm tarball from registry.npmjs.org
     -> env-var tags (AGENT_ENV_TAGS), parsed from dist/index.js.
  Plus npm package metadata (registry.npmjs.org/<pkg>/latest) to learn each
  npm agent's bin names and to verify Pi's own package.

Rule shapes (see kai_agent_match in src/proc.c; fnmatch with flags 0, so `*`
also matches `/`):
  exe  glob on the executable path
  arg  glob on any argv element
Versions are always dropped. Nothing may ever match a user's own tools (shells,
git, ssh, gh, Terminal, iTerm, VS Code, Finder, bare node/python): the build
fails if a rule does (see FORBIDDEN_* below), and tests/run_tests.c checks the
same against the compiled table.
"""
import datetime
import fnmatch
import io
import json
import os
import re
import sys
import tarfile
import urllib.parse
import urllib.request

ACP_URL = "https://cdn.agentclientprotocol.com/registry/v1/latest/registry.json"
DA_PKG = "@vercel/detect-agent"
NPM = "https://registry.npmjs.org/"
DA_REPO = "https://github.com/vercel/vercel/tree/main/packages/detect-agent"

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "src", "agent_list_gen.h")
POLICY_C = os.path.join(ROOT, "src", "policy.c")

# ACP registry id -> Kai agent name. Adapters (an ACP wrapper around another
# agent) map to the real agent, so a session is reported under one name.
# Ids not listed keep their id with a trailing "-acp" removed.
ACP_NAME = {
    "claude-acp": "claude",          # @agentclientprotocol/claude-agent-acp
    "codex-acp": "codex",            # @agentclientprotocol/codex-acp
    "pi-acp": "pi",                  # pi-acp wraps Pi (pi-coding-agent)
    "amp-acp": "amp",
    "antigravity-acp": "antigravity",
    # "cline" and "copilot" are ide-extension agents in AGENT_CATALOG
    # (src/policy.c): deliberately given NO match rule so the user's editor is
    # not walled off. The registry entries are their standalone CLIs, a
    # separate process, so they get their own -cli names.
    "cline": "cline-cli",
    "github-copilot-cli": "copilot-cli",
    "factory-droid": "droid",
    "opencode-v2": "opencode",       # legacy id of the same agent
    "kimi-code": "kimi",
    "qwen-code": "qwen",
    "grok-build": "grok",
    "glm-acp-agent": "glm",
    "codebuddy-code": "codebuddy",
    "cortex-code": "cortex",
    "corust-agent": "corust",
    "crow-cli": "crow",
    "muse-code": "muse",
}

# Pi's own coding agent (not in the ACP registry; pi-acp only wraps it).
# Verified against npm by this script. The bin is `pi`, far too short and
# common to match on, so only the package path is used.
PI_PACKAGES = ["@earendil-works/pi-coding-agent",   # current
               "@mariozechner/pi-coding-agent"]     # deprecated, still installed

# Names never used on their own as an exe or bin rule, with reasons. The agent
# is still recognised by its package path (npm/PyPI) when it has one.
SKIP_NAMES = {
    "pi": "two letters; too common (also a math constant / other tools)",
    "amp": "ordinary word / audio tools",
    "code": "VS Code's own CLI",
    "agent": "ordinary word; many daemons are called agent",
    "bob": "ordinary name",
    "nova": "ordinary word; Panic's Nova editor",
    "droid": "ordinary word",
    "cline": "short; package path is enough",
    "kilo": "kilo is also antirez's text editor",
    "muse": "ordinary word",
    "harn": "short, unverified; no path confirms it",
    "kimi": "short; legacy CLI, no path confirms it",
    "kimchi": "ordinary word; no path confirms it",
    "cortex": "Cortex XDR (security agent) and other tools; only the coco-*/cortex path is used",
    "copilot": "AWS Copilot CLI is also `copilot`; package path is enough",
    "grok": "ordinary word / log tools",
    "qwen": "short; package path is enough",
    "dimcode": "unverified bin; package path is enough",
    "qodercli": "package path is enough",
    "goose": "already in BUILTIN_AGENTS (*/bin/goose)",
    "opencode": "already in BUILTIN_AGENTS (*/bin/opencode)",
    "gemini": "already in BUILTIN_AGENTS (package path)",
    "node": "the Node runtime itself", "python": "the Python runtime itself",
    "python3": "the Python runtime itself", "npx": "npm runner", "uvx": "uv runner",
}

# Binary names judged distinctive enough to match anywhere (`*/<name>`):
# hyphenated product names or unique coined words.
STRONG_BINARIES = {
    "amp-acp", "claude-agent-acp", "corust-agent-acp", "crow-cli",
    "cursor-agent", "kiro-cli", "vibe-acp", "autohand", "stakpak", "vtcode",
    "antigravity",
}
# Distinctive but plain enough that we only trust them inside a bin dir.
BIN_ONLY = {"devin", "sigit", "auggie", "codebuddy", "kilocode", "qodercli",
            "qwen-code", "deepagents-acp", "dirac", "dirac-cli",
            "glm-acp-agent", "kimi-code", "minimax-code", "fast-agent-acp",
            "minion-code", "pi-acp", "claude-agent-acp", "codex-acp"}

# Per-id overrides for binaries whose path needs a hand-made shape.
BINARY_OVERRIDE = {
    # ./coco-<version>-darwin-<arch>/cortex : the bare `cortex` is skipped.
    "cortex-code": [("exe", "*/coco-*-darwin-*/cortex")],
}

# Must never match (exe paths, and argv elements).
FORBIDDEN_EXE = [
    "/bin/zsh", "/bin/bash", "/bin/sh", "/usr/bin/git", "/usr/bin/ssh",
    "/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/python3",
    "/opt/homebrew/bin/node", "/usr/local/bin/node", "/opt/homebrew/bin/python3",
    "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
    "/Applications/iTerm.app/Contents/MacOS/iTerm2",
    "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
    "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper",
    "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
    "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
    "/usr/bin/vim", "/usr/bin/login", "/usr/bin/sudo",
]
FORBIDDEN_ARG = FORBIDDEN_EXE + [
    "zsh", "-zsh", "bash", "sh", "git", "ssh", "gh", "node", "python", "python3",
    "code", "agent", "pi", "/usr/local/bin/code", "/opt/homebrew/bin/code",
    "/Users/u/project/pi", "/Users/u/bin/pi", "/Users/u/project/agent.py",
    "/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js",
    "/opt/homebrew/lib/python3.12/site-packages/pip/__main__.py",
]


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "kai-agent-list-builder"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def npm_meta(pkg, version="latest"):
    return json.loads(fetch(NPM + urllib.parse.quote(pkg, safe="@") + "/" + version))


def strip_version(spec):
    """'@scope/pkg@1.2' -> '@scope/pkg'; 'pkg==1.0' -> 'pkg'."""
    spec = spec.split("==")[0]
    at = spec.rfind("@")
    return spec[:at] if at > 0 else spec


def distinctive(name):
    return name not in SKIP_NAMES and len(name) >= 5


class Rules:
    def __init__(self, builtin):
        self.builtin = builtin          # set of (kind, pattern) already in BUILTIN_AGENTS
        self.rules = []                 # (name, kind, pattern, source)
        self.seen = set()
        self.skipped = []               # (what, reason)

    def add(self, name, kind, pattern, source):
        # a duplicate: the same pattern, or one a builtin glob already covers
        # (the builtin glob matches the new pattern's own text)
        dup = [b for k, b in self.builtin if k == kind and
               (b == pattern or fnmatch.fnmatchcase(pattern, b))]
        if dup:
            self.skipped.append((f"{name} {kind} {pattern}", f"covered by BUILTIN_AGENTS {dup[0]}"))
            return
        if pattern in self.seen:
            return
        self.seen.add(pattern)
        self.rules.append((name, kind, pattern, source))

    def skip(self, what, reason):
        self.skipped.append((what, reason))


def builtin_patterns():
    src = open(POLICY_C, encoding="utf-8").read()
    m = re.search(r"\}\s*BUILTIN_AGENTS\[\]\s*=\s*\{(.*?)\n\};", src, re.S)
    if not m:
        sys.exit("cannot find BUILTIN_AGENTS in src/policy.c")
    return set(re.findall(r'\{"[^"]*",\s*"([^"]*)",\s*"([^"]*)"\}', m.group(1)))


def npm_rules(R, name, pkg, source):
    R.add(name, "arg", f"*/node_modules/{pkg}/*", source)
    try:
        bins = npm_meta(pkg).get("bin") or {}
    except Exception as e:  # noqa: BLE001 -- metadata is optional
        R.skip(f"{pkg} bin names", f"npm metadata unavailable: {e}")
        return
    if isinstance(bins, str):
        bins = {pkg.split("/")[-1]: bins}
    for b in sorted(bins):
        if distinctive(b) and (b in BIN_ONLY or b in STRONG_BINARIES or
                               ("-" in b and len(b) >= 8)):
            # an npm bin is a script run by node: it shows up in argv
            R.add(name, "arg", f"*/bin/{b}", source)
        else:
            R.skip(f"{name} bin `{b}`", SKIP_NAMES.get(b, "not distinctive; package path is enough"))


def acp(R):
    reg = json.loads(fetch(ACP_URL))
    for a in reg["agents"]:
        aid = a["id"]
        name = ACP_NAME.get(aid, aid[:-4] if aid.endswith("-acp") else aid)
        src = "acp:" + aid
        d = a.get("distribution", {})
        if "npx" in d:
            npm_rules(R, name, strip_version(d["npx"]["package"]), src)
        if "uvx" in d:
            pkg = strip_version(d["uvx"]["package"])
            R.add(name, "arg", "*/site-packages/" + re.sub(r"[-.]+", "_", pkg).lower() + "/*", src)
            if distinctive(pkg) and "-" in pkg:
                R.add(name, "arg", f"*/bin/{pkg}", src)   # console script, run by python
        if "binary" in d:
            if aid in BINARY_OVERRIDE:
                for kind, pat in BINARY_OVERRIDE[aid]:
                    R.add(name, kind, pat, src)
                continue
            cmds = sorted({v.get("cmd", "") for p, v in d["binary"].items()
                           if p.startswith("darwin")})
            for cmd in cmds:
                cmd = cmd[2:] if cmd.startswith("./") else cmd
                app = re.search(r"([^/]+\.app)/", cmd)
                if app:
                    R.add(name, "exe", f"*/{app.group(1)}/Contents/*", src)
                    continue
                base = os.path.basename(cmd)
                # duo-darwin-arm64 / pool-darwin-x64-baseline -> duo-darwin-*
                plat = re.match(r"^(.+?)-darwin-[A-Za-z0-9_-]+$", base)
                if plat:
                    if len(plat.group(1)) >= 3:
                        R.add(name, "exe", f"*/{plat.group(1)}-darwin-*", src)
                    else:
                        R.skip(f"{aid} binary {base}", "too short")
                elif base in STRONG_BINARIES:
                    R.add(name, "exe", f"*/{base}", src)
                elif base in BIN_ONLY:
                    R.add(name, "exe", f"*/bin/{base}", src)
                else:
                    R.skip(f"{aid} binary `{base}`",
                           SKIP_NAMES.get(base, "not judged distinctive; no path confirms it"))
    return reg.get("version", "")


def pi(R):
    for pkg in PI_PACKAGES:
        meta = npm_meta(pkg)
        if meta.get("name") != pkg or "pi" not in (meta.get("bin") or {}):
            sys.exit(f"Pi package {pkg} not found on npm with a `pi` bin")
        R.add("pi", "arg", f"*/node_modules/{pkg}/*", "npm:" + pkg)
    R.skip("pi bin `pi`", SKIP_NAMES["pi"])


# detect-agent's own agent names -> Kai agent names.
DA_NAME = {"cursor-cli": "cursor", "augment-cli": "auggie",
           "github-copilot": "copilot-cli", "cowork": "claude"}
# Vars detect-agent only trusts with a specific value. Our table carries no
# value, so a value-conditioned var is kept only if its name alone is specific.
DA_VALUE_OK = {"OPENCODE"}    # detect-agent: OPENCODE === "1"


def detect_agent():
    meta = npm_meta(DA_PKG)
    tgz = fetch(meta["dist"]["tarball"])
    with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as t:
        js = t.extractfile("package/dist/index.js").read().decode()
    consts = dict(re.findall(r'const (\w+) = "([^"]*)";', js))
    body = js[js.index("async function determineAgent"):]
    tags, skipped = [], []
    for m in re.finditer(r"\bif \((.*?)\) \{", body):
        cond = m.group(1)
        vars_ = re.findall(r"process\.env\.(\w+)", cond)
        if not vars_:
            continue
        # the agent name of this branch is the `name: X` at the shallowest depth
        depth, best, i = 1, None, m.end()
        while i < len(body) and depth > 0:
            c = body[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            else:
                n = re.match(r"name: (\w+)", body[i:i + 64])
                if n and (best is None or depth < best[0]):
                    best = (depth, n.group(1))
            i += 1
        for v in vars_:
            if v == "AI_AGENT":
                agent = ""           # value is the agent's name: "some agent"
            elif best and best[1] in consts:
                agent = consts[best[1]]
                agent = DA_NAME.get(agent, agent)
            else:
                skipped.append((v, "no agent name in its branch"))
                continue
            if re.search(rf"process\.env\.{v}\s*===", cond) and v not in DA_VALUE_OK:
                skipped.append((v, "detect-agent requires a specific value; name alone is not specific"))
                continue
            if v not in [t[0] for t in tags]:
                tags.append((v, agent))
    if "/opt/.devin" in js:
        skipped.append(("/opt/.devin", "devin: a file check, not an env var"))
    return meta["version"], meta.get("license", ""), meta.get("gitHead", ""), tags, skipped


def self_check(rules):
    bad = []
    for name, kind, pat, _ in rules:
        targets = FORBIDDEN_EXE if kind == "exe" else FORBIDDEN_ARG if kind == "arg" else []
        bad += [(name, kind, pat, t) for t in targets if fnmatch.fnmatchcase(t, pat)]
        if pat in ("*", "*/*") or len(pat.strip("*/")) < 4:
            bad.append((name, kind, pat, "too broad"))
    if bad:
        for b in bad:
            print("FORBIDDEN MATCH:", *b, file=sys.stderr)
        sys.exit(1)


def c_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    R = Rules(builtin_patterns())
    acp_ver = acp(R)
    pi(R)
    da_ver, da_lic, da_head, tags, tag_skips = detect_agent()
    self_check(R.rules)

    today = datetime.date.today().isoformat()
    out = [
        "/* GENERATED by scripts/agents/build_agent_list.py -- do not edit by hand.",
        f" * Generated: {today}",
        f" * Source 1: ACP registry {ACP_URL}" + (f" (version {acp_ver})" if acp_ver else ""),
        f" * Source 2: {DA_PKG} {da_ver} ({da_lic}), {DA_REPO}",
        f" *           tarball {NPM}{DA_PKG}/-/detect-agent-{da_ver}.tgz"
        + (f", commit {da_head}" if da_head else " (npm publishes no commit id)"),
        " * Pi: " + ", ".join(PI_PACKAGES) + " (npm).",
        " * Kai never downloads this at runtime; rerun the script to refresh it.",
        " * kind: exe = executable path glob, arg = any argv element glob. */",
        "#ifndef KAI_AGENT_LIST_GEN_H",
        "#define KAI_AGENT_LIST_GEN_H",
        "",
        "static const struct {",
        "    const char *name, *kind, *pattern;",
        "} GENERATED_AGENTS[] = {",
    ]
    last = None
    for name, kind, pat, src in R.rules:
        if src != last:
            out.append(f"    /* {src} */")
            last = src
        out.append(f"    {{{c_str(name)}, {c_str(kind)}, {c_str(pat)}}},")
    out += ["};", "",
            "/* Env vars detect-agent treats as \"running under an AI agent\".",
            " * agent \"\" = the tag only says some agent (AI_AGENT's value names it). */",
            "static const struct {",
            "    const char *var;",
            "    const char *agent;",
            "} AGENT_ENV_TAGS[] = {"]
    out += [f"    {{{c_str(v)}, {c_str(a)}}}," for v, a in tags]
    out += ["};", "", "#endif", ""]
    text = "\n".join(out)

    for what, why in R.skipped + tag_skips:
        print(f"skipped: {what}: {why}", file=sys.stderr)
    print(f"{len(R.rules)} rules, {len(tags)} env tags", file=sys.stderr)
    if "--check" in sys.argv:
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print("wrote", os.path.relpath(OUT, ROOT), file=sys.stderr)


if __name__ == "__main__":
    main()
