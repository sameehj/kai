#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# kai-mask and kai-shell as a shell wrapper: transparent except for hidden
# values. Fake values only; never prints one (compares hashes and counts).
#   sh tests/mask/run_kai_mask_tests.sh ./kai-mask
set -u
M="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SHELLW="$ROOT/scripts/release/kai-shell"
fails=0
pass() { echo "  ok   $1"; }
fail() { echo "  FAIL $1"; fails=$((fails + 1)); }
W="$(mktemp -d /tmp/kai-maskw.XXXXXX)"
# preview.2: Kai's state comes only from the storage extension's verified
# heartbeat; these tests use their own (none = On), not this Mac's.
export KAI_TEST_HEARTBEAT="$W/hb.json"
hb() { printf '{"wall":"storage","mode":"block","paused":%s,"state":"%s"}' "$1" "$2" > "$W/hb.json"; chmod 644 "$W/hb.json"; }
export KAI_TEST_ENV_NAME=kai-test.env      # dev builds only: the installed Kai blocks .env for agents
V1="fake$(printf '_mask')_value_$(printf 'a1b2c3d4e5')"   # built, not a literal
printf 'APP_SECRET=%s\nDEBUG=true\n' "$V1" > "$W/kai-test.env"
cd "$W" || exit 1
h() { shasum -a 256 | cut -c1-16; }

echo "== kai-mask: transparent =="
o="$("$M" 'echo hello; echo "$((6*7))"')"; [ "$o" = "hello
42" ] && pass "plain output unchanged" || fail "plain output: $(printf '%s' "$o" | h)"
"$M" 'exit 7'; [ $? -eq 7 ] && pass "exit code kept" || fail "exit code"
o="$("$M" 'cat kai-test.env; echo "$APP_SECRET"' 2>&1)"
case "$o" in *"$V1"*) fail "a value leaked";; *"<kai-hidden:APP_SECRET>"*) pass "file and printed value hidden";; *) fail "no placeholder";; esac
o="$("$M" 'echo "x $(cat kai-test.env | grep APP | cut -d= -f2) y" >&2; exit 3' 2>&1)"; rc=$?
case "$o" in *"$V1"*) fail "stderr leaked";; *) [ $rc -eq 3 ] && pass "a secret on stderr, then a failure: hidden, exit 3 kept" || fail "rc $rc";; esac
o="$(printf 'line1\nline2\n' | "$M" 'cat; read -r x </dev/null || true')"; [ "$o" = "line1
line2" ] && pass "stdin passes through (piped input)" || fail "stdin"
o="$("$M" 'pwd')"; [ "$o" = "$(pwd -P)" ] || [ "$o" = "$W" ] || [ "$o" = "$(pwd)" ] && pass "working directory unchanged" || fail "cwd"
o="$(FOO_VISIBLE=bar "$M" 'echo $FOO_VISIBLE')"; [ "$o" = "bar" ] && pass "environment unchanged" || fail "env"
# the program gets the real value: compare hashes of what it saw and the file's value
real="$(printf '%s' "$V1" | h)"
seen="$("$M" 'printf %s "$(grep APP_SECRET kai-test.env | cut -d= -f2)" | shasum -a 256 | cut -c1-16')"
[ "$seen" = "$real" ] && pass "a program gets the real value (hash match)" || fail "program value hash"
# partial lines: a prompt without a newline arrives
o="$("$M" 'printf "Password: "; sleep 0.4; echo done')"; [ "$o" = "Password: done" ] && pass "a partial line is flushed" || fail "partial line"
# 50 MB through the wrapper
t0=$(date +%s)
big='head -c 52428800 /dev/zero | tr "\0" "a" | fold -w 100'
n="$("$M" "$big" | shasum -a 256 | cut -c1-16)"
t1=$(date +%s)
want="$(/bin/bash -c "$big" | shasum -a 256 | cut -c1-16)"
[ "$n" = "$want" ] && pass "50 MB of output byte for byte ($((t1 - t0)) s)" || fail "50 MB differs"
# a background job keeps running and the wrapper returns
t0=$(date +%s)
"$M" '(sleep 2; echo late > bg.out) & echo started' > "$W/bg.txt"
t1=$(date +%s)
[ $((t1 - t0)) -lt 2 ] && pass "returns while a background job runs" || fail "waited for the background job"
i=0; while [ ! -s bg.out ] && [ $i -lt 40 ]; do i=$((i + 1)); sleep 0.1; done
[ -s bg.out ] && pass "...and the background job finished (not killed)" || fail "background job killed"
# an MCP-style server: JSON lines in, JSON lines out
o="$(printf '{"jsonrpc":"2.0","id":1}\n' | "$M" 'while read -r l; do echo "$l"; done')"
[ "$o" = '{"jsonrpc":"2.0","id":1}' ] && pass "an MCP-style stdio server works through the wrapper" || fail "mcp stdio"
# signals: SIGTERM reaches the command
"$M" 'trap "echo got-term; exit 9" TERM; sleep 5 & wait' > sig.out & p=$!
sleep 0.5; kill -TERM $p; wait $p; rc=$?
grep -q got-term sig.out && pass "SIGTERM reaches the command (rc $rc)" || fail "signal not forwarded"

echo "== kai-mask: Paused and Off (heartbeat) =="
hb true Paused
o="$("$M" 'cat kai-test.env' 2>&1)"
case "$o" in *"$V1"*) pass "Paused: the command runs as is (Kai paused)";; *) fail "Paused: still masked";; esac
hb false Off
o="$("$M" 'cat kai-test.env' 2>&1)"
case "$o" in *"$V1"*) pass "Off: the command runs as is";; *) fail "Off: still masked";; esac
hb false On
o="$("$M" 'cat kai-test.env' 2>&1)"
case "$o" in *"$V1"*) fail "On: a value leaked";; *) pass "On: masked";; esac
rm -f "$W/hb.json"

echo "== kai-shell =="
o="$(KAI_MASK_BIN="$M" /bin/bash "$SHELLW" 'cat kai-test.env')"
case "$o" in *"$V1"*) fail "kai-shell leaked";; *"<kai-hidden:"*) pass "kai-shell runs commands through kai-mask";; *) fail "kai-shell: no mask";; esac
o="$(KAI_MASK_BIN=/nonexistent/kai-mask /bin/bash "$SHELLW" 'echo works; exit 4')"; rc=$?
[ "$o" = "works" ] && [ $rc -eq 4 ] && pass "kai-mask missing: the command still runs (exit kept)" || fail "fallback: $o rc $rc"
printf 'not a binary' > "$W/broken"; chmod +x "$W/broken"
o="$(KAI_MASK_BIN="$W/broken" /bin/bash "$SHELLW" 'echo works')"
[ "$o" = "works" ] && pass "kai-mask can't start: the command still runs" || fail "broken mask: $o"

cd / && rm -rf "$W"
[ $fails -eq 0 ] && echo "kai-mask tests: all passed" || echo "kai-mask tests: $fails failed"
[ $fails -eq 0 ]
