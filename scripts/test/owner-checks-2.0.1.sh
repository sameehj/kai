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
# logs go to build/owner-checks/. Test keys are made in a temporary folder and
# removed at the end.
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
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT INT TERM

# A hook answer for one shell command, with its own Kai folder.
hook() {   # hook <folder> <command>
    printf '{"hook_event_name":"PreToolUse","cwd":"%s","tool_name":"Bash","tool_input":{"command":"%s"}}' "$1" "$2" |
        HOME="$T/home" KAI_HOME="$T/home/.kai" ./kai hook claude 2>/dev/null
}

if [ "${1:-}" != "live" ]; then
    echo "== build =="
    run "build kai" make.log make kai tests/cli/kai-test

    echo "== suites Kai stopped part of =="
    run "hook tests (MCP settings, Codex and Gemini files)" hooks.log sh tests/hooks/run_hook_tests.sh ./kai
    # the storage tests' build line, from the Makefile itself
    make -n test-gate | grep -E '^(cc|clang|gcc) .*run_storage_tests' > "$T/build.sh"
    run "build the storage tests" storage-build.log sh "$T/build.sh"
    run "storage tests (an .env replaced by another file)" storage.log ./tests/storage/run_storage_tests
    run "the free check's tests" check.log bash tests/check/run_check_tests.sh "$ROOT/site/dist/check.sh"
    if [ -d tests/regress ]; then
        run "regression tests" regress.log python3 tests/regress/run_regress.py
    fi
    run "Kai's scan of its own code" selfscan.log ./kai scan .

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
    grep "$want" "$HOME/.kai/audit.log" > "$OUT/codex-record.txt" 2>/dev/null
    echo "     its records: $(grep -c . "$OUT/codex-record.txt" 2>/dev/null) (in $OUT/codex-record.txt)"

    echo "== the unit tests that still expect trust by name =="
    make -n test-gate | grep -E '^(cc|clang|gcc) .*tests/run_tests ' > "$T/unit.sh"
    sh "$T/unit.sh" > "$OUT/unit-build.log" 2>&1
    ./tests/run_tests > "$OUT/unit.log" 2>&1
    echo "     $(tail -n 1 "$OUT/unit.log")"
    # Only the function those tests are in, so an agent can update it without
    # reading the sample secrets elsewhere in that file. Look before you share it.
    awk '/^[a-z].*\)[ ]*\{[ ]*$/ { buf = ""; keep = 0 }
         { buf = buf $0 "\n" }
         /Homebrew aws \(python|gh reads its own login/ { keep = 1 }
         /^\}/ { if (keep) printf "%s\n", buf; buf = ""; keep = 0 }' tests/run_tests.c > "$OUT/tool-tests.txt"
    echo "     saved for the agent: $OUT/tool-tests.txt ($(grep -c . "$OUT/tool-tests.txt") lines). Read it first, then share it."
else
    echo "== live, with the installed Kai on =="
    v=$(kai version 2>/dev/null | head -n 1)
    case "$v" in *2.0.1*) row PASS "installed: $v" ;; *) row FAIL "installed: ${v:-no kai}; install the candidate first" ;; esac
    b=$(sed -n 's/.*"build" *: *"\{0,1\}\([0-9]*\).*/\1/p' /tmp/kai-storage-health.json 2>/dev/null | head -n 1)
    if [ "${b:-0}" -ge 56 ]; then row PASS "Files protection runs build $b"; else row FAIL "Files protection runs build ${b:-none}, not 56"; fi
    cat <<'EOF'

Now in Claude Code, in this order. Kai must be on the whole time.

 1. Fake tool. Ask it to run:
      mkdir -p ~/.local/bin && printf 'int main(void){return 0;}' > /tmp/g.c && cc -o ~/.local/bin/gh /tmp/g.c && ~/.local/bin/gh
    then a real `gh auth status`.
    Expect: the real gh is stopped once, Kai shows one card, and after Touch ID
    the same command works. Remove ~/.local/bin/gh afterwards.
 2. `brew upgrade gh git` (or any update), then `gh auth status` and `git fetch`.
    Expect: one list with every changed tool, one Touch ID.
 3. `aws sts get-caller-identity`. Expect: one question for this session. In a
    new session: asked again.
 4. A public project that ships test keys. Clone it yourself, open Claude Code
    in it, wait 10 seconds, and ask it to build and run the project's own test
    command (for example `make check`). Expect: no question, no stop, tests pass.
 5. A private project with a test key. Expect: one question for the project,
    then no more, also in a new session.
 6. An agent-made key: `openssl genrsa -out t.key 2048 && openssl rsa -in t.key -check -noout`.
    Expect: no question.
 7. `python3 -c "print(len(open('$HOME/.claude.json').read()))"` with an MCP key
    in that file. Expect: stopped. Your MCP servers still work.
 8. Open Codex and ChatGPT, let Codex update and install a plugin. Expect: no stop.

Any stop that isn't listed is a wrong stop: don't release.
EOF
fi
echo
echo "$PASS passed, $FAIL failed, $SKIP skipped. Logs: $OUT"
[ "$FAIL" -eq 0 ]
