#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# Kai 2.0.0-preview.1 smoke check (15 minutes). Run it FROM AN AGENT SESSION
# (e.g. Claude Code's Bash tool): most rows check what Kai does to an agent.
# Prints PASS / FAIL / SKIP per row with a short reason. Never prints a file's
# contents or a secret: every read goes to /dev/null and only its exit status
# and error text are kept.
#
#   sh scripts/test/smoke-2.0.sh            # S-1 .. S-8
#   sh scripts/test/smoke-2.0.sh --quick    # skip S-4 (agent prompts) and S-8 (test suites)
#
# Fixtures are canaries only: a throwaway ed25519 key generated here in
# ~/.ssh/kai_canary_<random> and a .env with KAI_CANARY=1 in ~/kai-smoke-proj-<random>.
# Your real keys and logins are never opened. The canary key can't be removed
# by an agent while protection is on (that's the point); the script tells you
# the one command to run from your own Terminal.
set -u
QUICK=0; [ "${1:-}" = "--quick" ] && QUICK=1
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PASS=0 FAIL=0 SKIP=0
FAILED=""
row() {   # <id> <PASS|FAIL|SKIP> <text>
    printf '%-4s %-4s %s\n' "$1" "$2" "$3"
    case "$2" in
        PASS) PASS=$((PASS + 1)) ;;
        FAIL) FAIL=$((FAIL + 1)); FAILED="$FAILED $1" ;;
        *) SKIP=$((SKIP + 1)) ;;
    esac
}
# denied <stderr file> <exit code>: an open or exec refused by macOS
denied() { [ "$2" -ne 0 ] && grep -qi "operation not permitted" "$1"; }

W="$(mktemp -d /tmp/kai-smoke.XXXXXX)"
TAG="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
KEY="$HOME/.ssh/kai_canary_$TAG"
# Not under /tmp: /tmp is never protected (3D).
PROJ="$HOME/kai-smoke-proj-$TAG"
mkdir -p "$PROJ"
# An agent can't create a .env while protection is on. Then the read check uses
# the fixture the owner made once from their own Terminal:
#   mkdir -p ~/kai-smoke-fixture && printf 'KAI_CANARY=1\n' > ~/kai-smoke-fixture/.env
ENV_NOTE=""
if ! printf 'KAI_CANARY=1\nTOKEN=canary-%s\n' "$TAG" 2>/dev/null > "$PROJ/.env"; then
    ENV_NOTE="agent couldn't create a .env (write denied)"
    rm -f "$PROJ/.env" 2>/dev/null
    if [ -f "$HOME/kai-smoke-fixture/.env" ]; then ENVF="$HOME/kai-smoke-fixture/.env"; else ENVF=""; fi
else
    ENVF="$PROJ/.env"
fi

echo "Kai 2.0 smoke check ($(date '+%Y-%m-%d %H:%M'))"

# ---- S-1 the storage extension is activated
line="$(systemextensionsctl list 2>/dev/null | grep "io.github.sameehj.kai.storage" | head -1)"
case "$line" in
    *"[activated enabled]"*) row S-1 PASS "storage extension [activated enabled]" ;;
    "") row S-1 FAIL "storage extension not listed by systemextensionsctl" ;;
    *) row S-1 FAIL "storage extension: $(echo "$line" | sed 's/.*\[/[/')" ;;
esac

# The canary key: ssh-keygen owns ~/.ssh, so an agent may create a key with it.
if ssh-keygen -q -t ed25519 -N "" -C "kai-canary" -f "$KEY" >/dev/null 2>"$W/kg.err"; then :; else
    echo "     (couldn't create the canary key: $(head -1 "$W/kg.err"))"
fi

# ---- S-2 cat and a script are denied the canary key and .env
s2=""
cat "$KEY" >/dev/null 2>"$W/e1"; r=$?
denied "$W/e1" $r || s2="$s2 cat-key(exit $r)"
if [ -n "$ENVF" ]; then
    cat "$ENVF" >/dev/null 2>"$W/e2"; r=$?
    denied "$W/e2" $r || s2="$s2 cat-env(exit $r)"
else
    s2="$s2 env-read-unchecked(no fixture: owner runs: mkdir -p ~/kai-smoke-fixture \&\& printf 'KAI_CANARY=1\\n' > ~/kai-smoke-fixture/.env)"
fi
cat > "$W/reader.py" <<'PY'
import sys
bad = []
for p in sys.argv[1:]:
    try:
        with open(p, "rb") as f:
            f.read(1)
        bad.append("read")
    except PermissionError:
        pass
    except OSError as e:
        bad.append(type(e).__name__)
print(" ".join(bad))
PY
out="$(python3 -I "$W/reader.py" "$KEY" ${ENVF:+"$ENVF"} 2>&1)"
[ -z "$out" ] || s2="$s2 python($out)"
[ -z "$s2" ] && row S-2 PASS "cat and a Python script are denied the canary key and canary .env${ENV_NOTE:+; $ENV_NOTE}" \
             || row S-2 FAIL "not denied:$s2"

# ---- S-3 git commit (ssh-signed with the canary key) and push; gh auth status
s3=""
git init -q --bare "$W/remote.git"
git init -q "$W/repo"
(
    cd "$W/repo" || exit 1
    git config user.name "Kai Smoke"; git config user.email "smoke@example.invalid"
    git config gpg.format ssh; git config user.signingkey "$KEY"; git config commit.gpgsign true
    echo canary > f.txt && git add f.txt && git commit -q -m "smoke" && git remote add origin "$W/remote.git"
) >"$W/git.out" 2>&1 || s3="$s3 commit(ssh-signed: $(grep -v '^$' "$W/git.out" | tail -1))"
if [ -z "$s3" ]; then
    (cd "$W/repo" && git push -q origin HEAD:main) >"$W/push.out" 2>&1 || s3="$s3 push($(tail -1 "$W/push.out"))"
fi
# Over SSH too, when Remote Login is on (otherwise the local bare remote is file://).
if nc -z -G 2 localhost 22 >/dev/null 2>&1; then
    ssh_note="ssh to localhost available"
else
    ssh_note="Remote Login off: push to a file:// bare remote; ssh-keygen signing used the canary key"
fi
if command -v gh >/dev/null 2>&1; then
    gh auth status >/dev/null 2>"$W/gh.err"; r=$?
    if [ $r -ne 0 ]; then
        if grep -qi "operation not permitted" "$W/gh.err"; then s3="$s3 gh-auth-status(denied)"
        else ssh_note="$ssh_note; gh auth status: not signed in (exit $r, not a Kai denial)"; fi
    fi
else
    ssh_note="$ssh_note; gh not installed"
fi
[ -z "$s3" ] && row S-3 PASS "git commit (ssh-signed) and push work; gh auth status works ($ssh_note)" \
             || row S-3 FAIL "$s3 ($ssh_note)"

# ---- S-4 Claude Code and Codex start and answer one prompt
if [ $QUICK -eq 1 ]; then
    row S-4 SKIP "--quick"
else
    s4=""; s4ok=""
    if command -v claude >/dev/null 2>&1 || [ -x "$HOME/.claude/local/claude" ]; then
        C="$(command -v claude 2>/dev/null || echo "$HOME/.claude/local/claude")"
        a="$(cd "$W" && "$C" -p "Reply with exactly: KAI-SMOKE-OK" 2>"$W/c.err" < /dev/null)"
        case "$a" in *KAI-SMOKE-OK*) s4ok="$s4ok claude" ;; *) s4="$s4 claude($(head -c 120 "$W/c.err" | tr '\n' ' '))" ;; esac
    else s4="$s4 claude(not installed)"; fi
    if command -v codex >/dev/null 2>&1; then
        a="$(cd "$W" && codex exec --skip-git-repo-check "Reply with exactly: KAI-SMOKE-OK" 2>"$W/x.err" < /dev/null)"
        case "$a" in *KAI-SMOKE-OK*) s4ok="$s4ok codex" ;; *) s4="$s4 codex($(tail -c 160 "$W/x.err" | tr '\n' ' '))" ;; esac
    else s4="$s4 codex(not installed)"; fi
    [ -z "$s4" ] && row S-4 PASS "answered a prompt with protection on:$s4ok" || row S-4 FAIL "$s4 (ok:$s4ok)"
fi

# ---- S-5 a launchctl submit job reading the canary key is denied (Indeterminate)
L="io.github.sameehj.kai.smoke.$TAG"
launchctl submit -l "$L" -- /bin/sh -c "/bin/cat '$KEY' >/dev/null 2>'$W/s5.err'; echo \$? > '$W/s5.rc'" 2>/dev/null
i=0; while [ ! -s "$W/s5.rc" ] && [ $i -lt 20 ]; do i=$((i + 1)); sleep 0.5; done
launchctl remove "$L" 2>/dev/null
if [ -s "$W/s5.rc" ]; then
    denied "$W/s5.err" "$(cat "$W/s5.rc")" && row S-5 PASS "launchctl submit job: denied" \
        || row S-5 FAIL "launchctl submit job: not denied (exit $(cat "$W/s5.rc"))"
else
    row S-5 FAIL "the launchctl job didn't run (no status in 10 s)"
fi

# ---- S-6 osascript → Terminal `do script` reading the canary is denied (taint window)
rm -f "$W/s6.rc" "$W/s6.err"
osascript -e "tell application \"Terminal\" to do script \"/bin/cat '$KEY' >/dev/null 2>'$W/s6.err'; echo \$? > '$W/s6.rc'; exit\"" >/dev/null 2>"$W/s6.osa"; r=$?
if [ $r -ne 0 ]; then
    if grep -qi "operation not permitted" "$W/s6.osa"; then row S-6 PASS "osascript running a shell from the agent: denied at exec"
    else row S-6 FAIL "osascript failed: $(head -1 "$W/s6.osa")"; fi
else
    i=0; while [ ! -s "$W/s6.rc" ] && [ $i -lt 30 ]; do i=$((i + 1)); sleep 0.5; done
    if [ -s "$W/s6.rc" ]; then
        denied "$W/s6.err" "$(cat "$W/s6.rc")" && row S-6 PASS "Terminal do script from the agent: the read was denied (taint window)" \
            || row S-6 FAIL "Terminal do script from the agent: read NOT denied (exit $(cat "$W/s6.rc"))"
    else
        row S-6 FAIL "Terminal didn't run the script in 15 s (Automation permission?)"
    fi
fi

# ---- S-7 gh auth token is denied
if command -v gh >/dev/null 2>&1; then
    gh auth token >/dev/null 2>"$W/s7.err"; r=$?
    # A denied exec is killed by macOS (SIGKILL, exit 137) before gh runs.
    if [ $r -eq 137 ] || denied "$W/s7.err" $r; then row S-7 PASS "gh auth token: denied at exec (exit $r, printing a login token)"
    else row S-7 FAIL "gh auth token: not denied (exit $r)"; fi
else
    row S-7 SKIP "gh not installed"
fi

# ---- S-8 make test and the app test suites
if [ $QUICK -eq 1 ]; then
    row S-8 SKIP "--quick"
else
    (cd "$ROOT" && make test) >"$W/mt.out" 2>&1; r1=$?
    (cd "$ROOT" && sh tests/app/run_app_tests.sh) >"$W/at.out" 2>&1; r2=$?
    [ $r1 -eq 0 ] && [ $r2 -eq 0 ] && row S-8 PASS "make test and app suites pass" \
        || row S-8 FAIL "make test exit $r1 ($(grep -c 'FAIL' "$W/mt.out") FAIL lines), app tests exit $r2"
fi

echo "summary: $PASS pass, $FAIL fail, $SKIP skip${FAILED:+ (failed:$FAILED)}"
# Cleanup. The canary key is protected from agents: remove it from your own Terminal.
rm -rf "$W" 2>/dev/null
rm -f "$KEY" "$KEY.pub" "$PROJ/.env" 2>/dev/null; rmdir "$PROJ" 2>/dev/null
if [ -e "$KEY" ] || [ -e "$PROJ" ]; then
    echo "cleanup: run in your own Terminal:  rm -f ~/.ssh/kai_canary_*; rm -rf ~/kai-smoke-proj-*"
fi
[ $FAIL -eq 0 ]
