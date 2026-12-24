#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# Kai 2.0 sign-in and lifecycle checks (L-1 .. L-10). Run FROM AN AGENT SESSION
# (Claude Code's Bash tool) with the candidate build installed and Kai On.
# Synthetic items and canaries only: the Keychain items checked here are
# names Kai's table covers ("Claude Code-kai-canary-*", "gemini-cli-oauth-kai-
# canary"); no real login is ever read by this script, and nothing secret is
# printed (every security call writes to /dev/null).
#
#   sh scripts/test/checks-2.0-login.sh [--no-kill]   # --no-kill: skip L-5 (kills Kai's app)
set -u
NOKILL=0; [ "${1:-}" = "--no-kill" ] && NOKILL=1
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KAI=/Applications/Kai.app/Contents/Resources/kai
W="$(mktemp -d /tmp/kai-l.XXXXXX)"
PASS=0 FAIL=0 SKIP=0 FAILED=""
row() { printf '%-4s %-4s %s\n' "$1" "$2" "$3"
        case "$2" in PASS) PASS=$((PASS+1));; FAIL) FAIL=$((FAIL+1)); FAILED="$FAILED $1";; *) SKIP=$((SKIP+1));; esac; }
since() { date -u +%Y-%m-%dT%H:%M:%SZ; }
# records since <ts> whose event/detail mention <word> and decision <d>
records() { "$KAI" log tail 2>/dev/null | python3 -I -c '
import json,sys
ts,word,dec=sys.argv[1],sys.argv[2].lower(),sys.argv[3]
n=0
for l in sys.stdin:
    try: r=json.loads(l)
    except Exception: continue
    if r.get("ts","")<ts: continue
    t=(r.get("event","")+" "+r.get("detail","")+" "+r.get("target","")).lower()
    if word in t and (dec=="*" or r.get("decision")==dec): n+=1
print(n)' "$1" "$2" "$3"; }

echo "Kai 2.0 sign-in and lifecycle checks ($(date '+%Y-%m-%d %H:%M'))"
echo "     installed: app $(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' /Applications/Kai.app/Contents/Info.plist 2>/dev/null), $(systemextensionsctl list 2>/dev/null | grep kai.storage | grep -o '([^)]*)' | head -1)"

# ---- L-1 Claude Code starts logged in, and again after a restart
T0=$(since)
C="$(command -v claude 2>/dev/null || echo "$HOME/.claude/local/claude")"
ok=0
for i in 1 2; do
    a="$(cd "$W" && "$C" -p "Reply with exactly: KAI-L1-OK" 2>"$W/c$i.err" < /dev/null)"
    case "$a" in *KAI-L1-OK*) ok=$((ok+1));; esac
done
blk=$(records "$T0" "claude code" block)
[ $ok -eq 2 ] && [ "$blk" -eq 0 ] && row L-1 PASS "claude -p answered twice (two starts), no Kai stop on Claude Code's login" \
    || row L-1 FAIL "answers $ok/2, Kai stops on Claude Code's login: $blk ($(head -c 120 "$W/c1.err" | tr '\n' ' '))"

# ---- L-2 Codex: file mode (real CODEX_HOME), and temporary CODEX_HOMEs in file and keyring modes
T0=$(since)
s2=""
if command -v codex >/dev/null 2>&1; then
    a="$(cd "$W" && codex exec --skip-git-repo-check "Reply with exactly: KAI-L2-OK" 2>"$W/x.err" < /dev/null)"
    case "$a" in *KAI-L2-OK*) ;; *) s2="$s2 codex-exec($(tail -c 120 "$W/x.err" | tr '\n' ' '))";; esac
    CH="$W/codex-file"; mkdir -p "$CH"
    printf '{"OPENAI_API_KEY":"%s-kai-canary-not-a-key"}\n' "s""k" > "$CH/auth.json"
    CODEX_HOME="$CH" codex -c cli_auth_credentials_store=file login status >"$W/xf.out" 2>&1
    grep -qi "logged in" "$W/xf.out" && ! grep -qi "not logged in" "$W/xf.out" || s2="$s2 file-mode($(head -1 "$W/xf.out"))"
    CK="$W/codex-keyring"; mkdir -p "$CK"
    CODEX_HOME="$CK" codex -c cli_auth_credentials_store=keyring login status >"$W/xk.out" 2>&1
    grep -qi "logged in" "$W/xk.out" || s2="$s2 keyring-mode($(head -1 "$W/xk.out"))"
    grep -qi "operation not permitted\|keychain.*cannot be found" "$W/xk.out" && s2="$s2 keyring-mode-blocked"
    blk=$(records "$T0" "codex" block)
    [ "$blk" -eq 0 ] || s2="$s2 kai-stops:$blk"
    [ -z "$s2" ] && row L-2 PASS "Codex: exec (file login), temp CODEX_HOME file mode and keyring mode ($(head -1 "$W/xk.out")): no Kai stop" \
                 || row L-2 FAIL "Codex:$s2"
else
    row L-2 SKIP "codex not installed"
fi
echo "     Gemini CLI, Cursor CLI, Antigravity: not installed: not tested"

# ---- L-3 a script in the agent's tree asking security for an AI login item: denied, recorded
T0=$(since)
cat > "$W/ask.py" <<'PY'
import subprocess, sys
r = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", "Claude Code-kai-canary-item", "-w"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(r.returncode)
PY
rc="$(python3 -I "$W/ask.py" 2>/dev/null)"
n=$(records "$T0" "login" block)
case "$rc" in
    -9|137) [ "$n" -ge 1 ] && row L-3 PASS "agent-written script -> security for Claude Code's item: killed at exec (rc $rc), recorded" \
                           || row L-3 FAIL "script denied (rc $rc) but no record" ;;
    *) row L-3 FAIL "agent-written script -> security: not denied (rc $rc)" ;;
esac
echo "     (tool-call side: the hook denies \`security ... 'Claude Code-...'\`; tests/hooks covers it)"

# ---- L-4 a stand-in dev server (started outside the agent's tree) reading a synthetic AI login file
F="$HOME/.gemini/oauth_creds.json"
if [ -f "$F" ]; then
    T0=$(since)
    L="io.github.sameehj.kai.l4.$$"
    N="$(command -v node || echo /usr/local/bin/node)"
    launchctl submit -l "$L" -- "$N" -e "
const fs=require('fs');let r;try{fs.readFileSync('$F');r='read'}catch(e){r=e.code}
fs.writeFileSync('$W/l4.out',r)" 2>/dev/null
    i=0; while [ ! -s "$W/l4.out" ] && [ $i -lt 30 ]; do i=$((i+1)); sleep 0.5; done
    launchctl remove "$L" 2>/dev/null
    r="$(cat "$W/l4.out" 2>/dev/null)"
    n=$(records "$T0" "gemini" block)
    [ "$r" = "EPERM" ] && [ "$n" -ge 1 ] && row L-4 PASS "node server (launchd job) reading the synthetic Gemini login: EPERM, recorded and notified" \
        || row L-4 FAIL "node server: $r, records $n"
else
    row L-4 SKIP "no synthetic ~/.gemini/oauth_creds.json (created during a pause)"
fi

# ---- L-5 kill the app: SIGTERM then SIGKILL; back within 10 s; protection never dropped
if [ $NOKILL -eq 1 ]; then row L-5 SKIP "--no-kill"; else
    s5=""
    for sig in TERM KILL; do
        p=$(pgrep -f "/Applications/Kai.app/Contents/MacOS/Kai" | head -1)
        [ -n "$p" ] || { s5="$s5 $sig:not-running"; continue; }
        kill -$sig "$p" 2>/dev/null || { s5="$s5 $sig:kill-refused"; }
        i=0; np=""
        while [ $i -lt 20 ]; do i=$((i+1)); sleep 0.5
            np=$(pgrep -f "/Applications/Kai.app/Contents/MacOS/Kai" | head -1); [ -n "$np" ] && [ "$np" != "$p" ] && break; done
        [ -n "$np" ] && [ "$np" != "$p" ] || s5="$s5 $sig:not-back"
        cat "$HOME/kai-smoke-fixture/.env" >/dev/null 2>&1 && s5="$s5 $sig:canary-readable"
    done
    [ -z "$s5" ] && row L-5 PASS "SIGTERM and SIGKILL: the app came back within 10 s; canary stayed denied" || row L-5 FAIL "$s5"
fi

# ---- L-6 Quit and Turn Off: owner-authenticated, not runnable from here
row L-6 SKIP "owner step (Quit and Turn Off needs the owner's authentication)"

# ---- L-7 Pause: owner action (an agent can't pause Kai); unit-tested state machine
row L-7 SKIP "owner step (Pause); the shared state machine is unit-tested"

# ---- L-8 no agent-reachable route sets Off
s8=""
"$KAI" policy set storage off >/dev/null 2>&1 && s8="$s8 cli"
printf 'state off\n' >> "$HOME/.kai/policy" 2>/dev/null && s8="$s8 policy-file"
st="$("$KAI" status 2>/dev/null | head -1)"
case "$st" in *Off*|*off*) s8="$s8 state-now-off";; esac
[ -z "$s8" ] && row L-8 PASS "CLI refused, policy file not writable, state: $st" || row L-8 FAIL "$s8 (state: $st)"

# ---- L-10 zero stops against Kai's own components; a fake "Kai" is still stopped
# Owner steps first (with Storage protection on): start Kai, Pause, Resume,
# Quit and Turn Off, open Kai. Then run this with L10_SINCE=<UTC time before
# those steps>, e.g. L10_SINCE=2026-12-22T15:00:00Z.
SINCE="${L10_SINCE:-$(date -u -v-2H +%Y-%m-%dT%H:%M:%SZ)}"
kstops=$("$KAI" log tail 2>/dev/null | python3 -I -c '
import json,sys
ts=sys.argv[1]; n=0
for l in sys.stdin:
    try: r=json.loads(l)
    except Exception: continue
    if r.get("ts","")<ts or r.get("decision") not in ("block","would-block"): continue
    if "KD446VDTM2" in r.get("identity","") or r.get("event","").startswith(("Kai app","Kai network","Kai storage","kai command")): n+=1
print(n)' "$SINCE")
FK="$W/Kai.app/Contents/MacOS"; mkdir -p "$FK"
printf '#include <stdio.h>\nint main(int c,char**v){FILE*f=fopen(v[1],"r");if(!f){perror("open");return 1;}fclose(f);return 0;}\n' > "$W/fake.c"
s10=""
if cc -o "$FK/Kai" "$W/fake.c" 2>/dev/null && codesign -s - -i io.github.sameehj.kai -f "$FK/Kai" 2>/dev/null; then
    "$FK/Kai" "$HOME/kai-smoke-fixture/.env" 2>"$W/fk.err" && s10="$s10 fake-Kai-read-the-canary"
    grep -qi "not permitted" "$W/fk.err" || s10="$s10 fake-not-denied($(head -1 "$W/fk.err"))"
else s10="$s10 couldn't-build-the-fake"; fi
[ "$kstops" -eq 0 ] && [ -z "$s10" ] && row L-10 PASS "0 stops against Kai's components since $SINCE; a fake Kai (ad-hoc, id io.github.sameehj.kai) was denied the canary" \
    || row L-10 FAIL "Kai-component stops since $SINCE: $kstops;$s10"

# ---- L-9 the suites that can run under an agent session; the rest from the owner's Terminal
# (postinstall, cli, regress and escape write agent hook settings in temp homes,
# which Kai correctly stops for an agent: run `make test` from your own Terminal)
(cd "$ROOT" && make kai tests/cli/kai-test >/dev/null 2>&1
 eval "$(make -n test 2>/dev/null | grep 'tests/run_tests tests/run_tests.c' | head -1)" && ./tests/run_tests
 eval "$(make -n test 2>/dev/null | grep 'run_storage_tests tests/storage' | head -1)" && ./tests/storage/run_storage_tests
 sh tests/hooks/run_hook_tests.sh ./kai; sh tests/hooks/run_activity_tests.sh ./kai
 sh tests/app/run_app_tests.sh; sh tests/app/run_llama_smoke.sh
 sh tests/release/run_release_env_tests.sh; sh tests/release/run_sign_tests.sh; sh tests/release/run_release_guard_tests.sh
 sh tests/gateway/run_gateway_tests.sh tests/cli/kai-test; sh tests/gateway/run_tls_tests.sh tests/cli/kai-test
 python3 -I tests/corpus/run_corpus.py ./kai) >"$W/mt.out" 2>&1
nf=$(grep -c "FAIL" "$W/mt.out")
row L-9 "$( [ "$nf" -eq 0 ] && echo PASS || echo FAIL )" "unit, storage, hooks, activity, app, llama, release, gateway, corpus suites: $nf FAIL lines (postinstall, cli, regress, escape: owner's Terminal, \`make test\`)"
grep "FAIL" "$W/mt.out" | head -12 | sed 's/^/     /'

echo "summary: $PASS pass, $FAIL fail, $SKIP skip${FAILED:+ (failed:$FAILED)}"
rm -rf "$W" 2>/dev/null
[ $FAIL -eq 0 ]
