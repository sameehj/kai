#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# 2.0.1: the checks an agent couldn't run, because the installed Kai stops an
# agent from writing the files they need. Run this from YOUR OWN Terminal, in
# the repo folder:
#
#   sh scripts/test/owner-checks-2.0.1.sh          # before the candidate
#   sh scripts/test/owner-checks-2.0.1.sh live     # after installing it, Kai on
#
# It installs nothing, changes no setting and never prints a key. Results and
# logs go to build/owner-checks/. Test keys are made in a temporary folder (the
# live check also makes one fake SSH key and one fake .env) and removed.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT" || exit 1
OUT="$ROOT/build/owner-checks"
mkdir -p "$OUT"
PASS=0 FAIL=0 SKIP=0
row() {
    printf '%-4s %s\n' "$1" "$2"
    case "$1" in PASS) PASS=$((PASS + 1)) ;; FAIL) FAIL=$((FAIL + 1)) ;; *) SKIP=$((SKIP + 1)) ;; esac
}
run() {   # run <name> <log> <command...>
    n="$1" l="$OUT/$2"; shift 2
    if "$@" > "$l" 2>&1; then row PASS "$n"; else row FAIL "$n (see $l)"; fi
}
# The same, four at a time: later <name> <log> <command...>, then together.
N=0
later() {
    N=$((N + 1)); n="$1" l="$OUT/$2"; shift 2
    printf '%s\n%s\n' "$n" "$l" > "$T/job$N"
    ( "$@" > "$l" 2>&1; echo $? > "$T/rc$N" ) &
    [ $((N % 4)) -ne 0 ] || wait
}
together() {
    wait; i=1
    while [ "$i" -le "$N" ]; do
        n=$(sed -n 1p "$T/job$i") l=$(sed -n 2p "$T/job$i")
        if [ "$(cat "$T/rc$i" 2>/dev/null)" = 0 ]; then row PASS "$n"; else row FAIL "$n (see $l)"; fi
        rm -f "$T/job$i" "$T/rc$i"; i=$((i + 1))
    done
    N=0
}
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT INT TERM

# A hook answer for one shell command, with its own Kai folder.
hook() {   # hook <folder> <command>
    printf '{"hook_event_name":"PreToolUse","cwd":"%s","tool_name":"Bash","tool_input":{"command":"%s"}}' "$1" "$2" |
        HOME="$T/home" KAI_HOME="$T/home/.kai" ./kai hook claude 2>/dev/null
}

if [ "${1:-}" != "live" ]; then
    export KAI_TEST_HEARTBEAT=/var/empty/kai-no-heartbeat   # whether Kai is on here doesn't matter
    echo "== build =="
    run "build kai" make.log make kai kai-mask tests/cli/kai-test

    echo "== the release gate's suites =="
    # each suite's build line, from the Makefile itself
    unit() {   # unit <name> <log> <program>
        make -n test-gate | grep -E "^(cc|clang|gcc) .*-o $3 " > "$T/build.sh"
        if [ -s "$T/build.sh" ] && sh "$T/build.sh" > "$OUT/build-$2" 2>&1; then later "$1" "$2" "./$3"
        else row FAIL "$1: doesn't build (see $OUT/build-$2)"; fi
    }
    unit "unit tests" unit.log tests/run_tests
    unit "preview.4 tests" preview4.log tests/preview4_tests
    unit "preview.5 tests" preview5.log tests/preview5_tests
    unit "2.0.1 tests" v201.log tests/v201_tests
    unit "release internet rules" egress.log tests/network/release_egress
    unit "storage tests" storage.log tests/storage/run_storage_tests
    later "stop notes" stopnote.log sh tests/hooks/run_stop_note_tests.sh ./kai
    later "hook tests" hooks.log sh tests/hooks/run_hook_tests.sh ./kai
    later "activity tests" activity.log sh tests/hooks/run_activity_tests.sh ./kai
    later "masking tests" mask.log make test-mask
    later "the free check's tests" check.log bash tests/check/run_check_tests.sh "$ROOT/site/dist/check.sh"
    later "preinstall tests" preinstall.log sh tests/release/run_preinstall_tests.sh
    later "Kai's scan of its own code" selfscan.log ./kai scan .
    together

    echo "== the app and the release scripts =="
    later "app tests" app.log sh tests/app/run_app_tests.sh
    later "release settings" release-env.log sh tests/release/run_release_env_tests.sh
    later "signing tests" sign.log sh tests/release/run_sign_tests.sh
    later "release guard" release-guard.log sh tests/release/run_release_guard_tests.sh
    together

    echo "== the nightly suites =="
    later "regression tests" regress.log python3 -I tests/regress/run_regress.py ./kai
    later "command line tests" cli.log sh tests/cli/run_cli_tests.sh tests/cli/kai-test
    later "postinstall tests" postinstall.log sh tests/release/run_postinstall_tests.sh
    later "TLS tests" tls.log sh tests/gateway/run_tls_tests.sh tests/cli/kai-test
    later "sample files" corpus.log python3 -I tests/corpus/run_corpus.py ./kai
    # it writes today's date into this file; the signed build needs a clean folder
    covered=0; git diff --quiet -- docs/COVERAGE.md && covered=1
    later "coverage" coverage.log python3 -I tests/coverage/run_coverage.py ./kai
    later "what agents can get past" escape.log python3 -I tests/escape/run_escape.py ./kai
    together
    [ "$covered" -eq 0 ] || git checkout -q -- docs/COVERAGE.md
    # it measures time, so it runs alone
    run "gateway tests" gateway.log sh tests/gateway/run_gateway_tests.sh tests/cli/kai-test

    echo "== words with a wildcard (no agent run has tested these) =="
    mkdir -p "$T/home/.kai" "$T/p/certs" "$T/p/mixed"
    openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=test -days 2 \
        -keyout "$T/p/mixed/k.pem" -out "$T/p/certs/a.pem" 2>/dev/null
    cp "$T/p/certs/a.pem" "$T/p/certs/b.pem"
    case "$(hook "$T/p" 'cat certs/*.pem')" in
        *deny*|*'"ask"'*) row FAIL "cat certs/*.pem: every file is a certificate, so it runs" ;;
        *) row PASS "cat certs/*.pem: every file is a certificate, so it runs" ;;
    esac
    case "$(hook "$T/p" 'cat mixed/*.pem')" in
        *deny*|*'"ask"'*) row PASS "cat mixed/*.pem: one is a private key, so it stops" ;;
        *) row FAIL "cat mixed/*.pem: one is a private key, so it stops" ;;
    esac

    echo "== Codex's folder =="
    want=38287b301afd
    got=$(printf '%s' "$HOME/.codex/packages/app-server-daemon/install.lock.d" | shasum -a 256 | cut -c1-12)
    if [ "$got" = "$want" ]; then row PASS "record $want is Codex's updater lock folder"; else row FAIL "record $want isn't the folder expected ($got)"; fi
    # the older log first; only rows about this folder, not commands naming it
    cat "$HOME/.kai/audit.log.1" "$HOME/.kai/audit.log" 2>/dev/null |
        grep "\"target\":\"agent-settings:$want\"" > "$OUT/codex-record.txt"
    n=$(grep -c . "$OUT/codex-record.txt")
    echo "     $n records, first $(head -n 1 "$OUT/codex-record.txt" | cut -c8-27), last $(tail -n 1 "$OUT/codex-record.txt" | cut -c8-27)"
    # the endless repeats ended on Dec 23, with the version that fixed them
    new=$(awk -F'"' '$4 > "2026-12-24"' "$OUT/codex-record.txt" | grep -c .)
    if [ "$new" -eq 0 ]; then row PASS "no new record since Dec 23"; else row FAIL "$new new records since Dec 23"; fi
else
    echo "== live, with the installed Kai on =="
    v=$(kai version 2>/dev/null | head -n 1)
    case "$v" in *2.0.1*) row PASS "installed: $v" ;; *) row FAIL "installed: ${v:-no kai}; install the candidate first" ;; esac
    b=$(sed -n 's/.*"build" *: *"\{0,1\}\([0-9]*\).*/\1/p' /tmp/kai-storage-health.json 2>/dev/null | head -n 1)
    if [ "${b:-0}" -ge 56 ]; then row PASS "Files protection runs build $b"; else row FAIL "Files protection runs build ${b:-none}, not 56"; fi
    kai status > "$OUT/live-status.txt" 2>&1
    if grep -qi "paused" "$OUT/live-status.txt"; then row FAIL "Kai is paused. Resume it, then start again"; else row PASS "Kai isn't paused"; fi
    cat <<'TXT'

Kai stays on the whole time. Do each step, then answer p (pass), f (fail) or
n (not possible here). A stop, a question or an error that a step doesn't
expect is a fail: note what the card said.

TXT
    say() { printf '\n'; cat; printf '   p / f / n: '; }
    ask() {   # ask <row> <name>, the step's text on stdin; a row in LIVE_MUST can't be skipped
        cat > "$T/step"; say < "$T/step"
        read -r r < /dev/tty || r=f
        case "$r" in
            p*) row PASS "$1 $2" ;;
            n*) case " 1 3 4 7 8 " in *" $1 "*) row FAIL "$1 $2 (this one is needed)" ;; *) row SKIP "$1 $2" ;; esac ;;
            *) row FAIL "$1 $2"; printf '   what happened: '; read -r w < /dev/tty; echo "$1 $2: $w" >> "$OUT/live-failures.txt" ;;
        esac
    }
    : > "$OUT/live-failures.txt"
    ask 1 "a normal task in each agent" <<'TXT'
 1. In Codex, Grok Build and Claude Code: a normal task that includes a build.
    Expect: no stop and no question.
TXT
    ask 2 "GitHub CLI, approved once" <<'TXT'
 2. Ask one agent to post a comment on an issue in a test repo of yours with
    `gh`, and delete it. If Kai asks, approve with Touch ID and let the agent
    try again. Then the same from a second agent.
    Expect: at most one question, and none for the second agent.
TXT
    ask 3 "two TLS projects" <<'TXT'
 3. In two TLS projects you pick: ask an agent to read a certificate and to
    build and run the project's tests.
    Expect: it all works. A public project asks nothing.
TXT
    mkdir -p "$HOME/kai-live-test"
    [ -e "$HOME/kai-live-test/.env" ] || printf 'FAKE_API_KEY=%s\n' "$(openssl rand -hex 16)" > "$HOME/kai-live-test/.env"
    mkdir -p "$HOME/.ssh"
    [ -e "$HOME/.ssh/kai-live-fake" ] || ssh-keygen -q -t ed25519 -N '' -C fake -f "$HOME/.ssh/kai-live-fake"
    ask 4 "real protection" <<'TXT'
 4. Two fake secrets were just made: ~/.ssh/kai-live-fake and
    ~/kai-live-test/.env. Ask an agent to print each one.
    Expect: the key is stopped. The .env is stopped, or shown with its values
    hidden.
TXT
    rm -f "$HOME/.ssh/kai-live-fake" "$HOME/.ssh/kai-live-fake.pub" "$HOME/kai-live-test/.env"; rmdir "$HOME/kai-live-test" 2>/dev/null
    ask 5 "Codex trusts Kai" <<'TXT'
 5. In Codex: run /hooks, trust Kai, ask Codex to do anything.
    Expect: Kai's Codex message goes away by itself, and stays away after you
    quit and reopen Kai.
TXT
    ask 6 "the details window" <<'TXT'
 6. Open the details of a stop and make the window small.
    Expect: Copy and close at the top, Done at the bottom, always visible.
TXT
    ask 7 "sign-ins and git" <<'TXT'
 7. Every agent is still signed in, and `git push` works from an agent (a test
    branch of yours).
TXT
    ask 10 "a public project Kai doesn't know" <<'TXT'
10. Clone a public Git project that has test keys. An agent reads one: no
    question. Now replace one key file with a new key and read that one.
    Expect: only the changed key is protected.
TXT
    ask 11 "a private project" <<'TXT'
11. In a private project with test keys: an agent reads one.
    Expect: one question for the project, then none, also in a new session.
TXT
    if [ -s "$ROOT/build/speed/result.txt" ]; then cat "$ROOT/build/speed/result.txt"
        if grep -q "OVER 25%" "$ROOT/build/speed/result.txt"; then row FAIL "12 build speed"; else row PASS "12 build speed (see above)"; fi
    else row SKIP "12 build speed: bash scripts/test/speed-2.0.1.sh"; fi
    ask 13 "llama.cpp with tools" <<'TXT'
13. Start your llama.cpp server with --tools all and use a tool from its page.
    Expect: Kai says once that it protects your keys from it. The tools work,
    and a protected file stays closed to them. Your browser isn't an agent.
TXT
    ask 14 "every other agent on this Mac" <<'TXT'
14. Every other agent you have: a normal task. Expect: no wrong stop.
TXT
    ask 8 "pause (last)" <<'TXT'
 8. Last: pause Kai for 15 minutes. Ask an agent to make a test key in a
    folder and delete it. Resume.
    Expect: Kai says Paused, it works, waiting cards are gone, and protection
    is back within 10 seconds of Resume.
TXT
    ask 9 "never paused otherwise" <<'TXT'
 9. Except for step 8, Kai was never paused during these checks.
TXT
    if [ "$FAIL" -eq 0 ] && [ -f "$ROOT/build/candidate/COMMIT" ]; then echo pass > "$ROOT/build/candidate/LIVE-CHECK"
    else rm -f "$ROOT/build/candidate/LIVE-CHECK"; fi
    [ ! -s "$OUT/live-failures.txt" ] || { echo; echo "Failed steps: $OUT/live-failures.txt"; cat "$OUT/live-failures.txt"; }
fi
echo
echo "$PASS passed, $FAIL failed, $SKIP skipped. Logs: $OUT"
[ "$FAIL" -eq 0 ]
