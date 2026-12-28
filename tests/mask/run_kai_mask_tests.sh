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
export HOME="$W"     # never this Mac's own MCP settings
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
# 2.0.1: API keys in MCP settings (a fake one, made now)
mkdir -p "$W/mp"; MK="$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')"
printf '{"mcpServers": {"notes": {"command": "npx", "env": {"FOO_API_KEY": "%s", "LOG_LEVEL": "debug-everything"}}}}\n' "$MK" > "$W/mp/.mcp.json"
hid() { case "$1" in *"$MK"*) fail "$2: LEAKED";; *notes*FOO_API_KEY*debug-everything*) pass "$2";; *) fail "$2: not shown";; esac; }
hid "$(cd "$W/mp" && "$M" 'cat .mcp.json')" "cat of MCP settings: servers shown, the key hidden"
hid "$("$M" --view "$W/mp/.mcp.json")" "kai show of MCP settings: the same"
o="$(cd "$W/mp" && printf 'notes says FOO_API_KEY=%s debug-everything' "$MK" | "$M" --filter)"; hid "$o" "an MCP answer with the key in it: hidden"
seen="$(cd "$W/mp" && "$M" 'python3 -I -c "import json,hashlib; print(hashlib.sha256(json.load(open(\".mcp.json\"))[\"mcpServers\"][\"notes\"][\"env\"][\"FOO_API_KEY\"].encode()).hexdigest()[:16])"')"
[ "$seen" = "$(printf '%s' "$MK" | h)" ] && pass "...and a program gets the real key (hash match)" || fail "MCP key hash"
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

echo "== kai run, kai show, kai env add (preview.3: any agent) =="
K="$ROOT/kai"
MARK2="<kai-$(printf hidden):APP_SECRET>"
o="$(KAI_MASK_BIN="$M" "$K" run -- cat kai-test.env 2>&1)"
case "$o" in *"$V1"*) fail "kai run: a value leaked";; *"$MARK2"*) pass "kai run -- cat: values hidden";; *) fail "kai run: no placeholder";; esac
o="$(KAI_MASK_BIN="$M" "$K" run 'grep APP_SECRET kai-test.env | cut -d= -f2' 2>&1)"
case "$o" in *"$V1"*) fail "kai run '<shell>': a value leaked";; *"$MARK2"*) pass "kai run '<shell syntax>' works, masked";; *) fail "kai run shell string: $(printf '%s' "$o" | h)";; esac
KAI_MASK_BIN="$M" "$K" run -- sh -c 'exit 7'; [ $? -eq 7 ] && pass "kai run keeps the exit code" || fail "kai run exit code"
o="$(printf 'from-stdin\n' | KAI_MASK_BIN="$M" "$K" run -- cat)"; [ "$o" = "from-stdin" ] && pass "kai run keeps stdin" || fail "kai run stdin"
o="$(KAI_MASK_BIN="$M" "$K" run -- printf '%s|%s' "a b" "it's")"; [ "$o" = "a b|it's" ] && pass "kai run passes arguments as given (spaces, quotes)" || fail "kai run args: $o"
mkdir -p sub && o="$(cd sub && KAI_MASK_BIN="$M" "$K" run -- pwd)"; case "$o" in */sub) pass "kai run keeps the working directory";; *) fail "kai run cwd";; esac
o="$(KAI_MASK_BIN="$M" "$K" run -- python3 -c "import hashlib;v=[l.split('=',1)[1].strip() for l in open('kai-test.env') if l.startswith('APP_SECRET=')][0];print(hashlib.sha256(v.encode()).hexdigest()[:16])")"
[ "$o" = "$(printf '%s' "$V1" | h)" ] && pass "kai run: the program gets the real value (hash)" || fail "kai run: program value"
o="$(KAI_MASK_BIN="$M" "$K" show kai-test.env 2>&1)"
case "$o" in *"$V1"*) fail "kai show: a value leaked";; *APP_SECRET*) pass "kai show: names, values hidden";; *) fail "kai show: no names";; esac
KAI_MASK_BIN="$M" "$K" show README.md >/dev/null 2>&1; [ $? -eq 2 ] && pass "kai show refuses a file that isn't a .env" || fail "kai show non-env"
o="$(KAI_MASK_BIN="$M" "$K" env add NEW_NAME=hello 2>&1)"; rc=$?
[ $rc -eq 0 ] && grep -q '^NEW_NAME=hello$' kai-test.env && pass "kai env add (through kai-mask --env-add): a new name added" || fail "kai env add new: rc $rc"
o="$(KAI_MASK_BIN="$M" "$K" env add APP_SECRET=replaced 2>&1)"; rc=$?
[ $rc -eq 3 ] && grep -q -F "APP_SECRET=$V1" kai-test.env && pass "kai env add refuses to replace a hidden value" || fail "kai env add hidden: rc $rc"
case "$o" in *"$V1"*) fail "kai env add printed a value";; *) pass "kai env add never prints a value";; esac
echo "== kai-mask records what it hid (preview.3) =="
KH="$W/kaihome"; mkdir -p "$KH"
KAI_HOME="$KH" KAI_BIN="$K" "$M" 'cat kai-test.env' >/dev/null 2>&1
for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$KH/audit.log" ] && break; sleep 0.3; done
if grep -q '"rule":"env_values"' "$KH/audit.log" 2>/dev/null && grep -q 'APP_SECRET' "$KH/audit.log"; then pass "one record: names and a count"
else fail "no record"; fi
grep -q -F "$V1" "$KH/audit.log" 2>/dev/null && fail "the record holds a value" || pass "the record holds no value"
grep -q 'cat kai-test.env' "$KH/audit.log" 2>/dev/null && fail "the record holds the command" || pass "the record holds no command"
n0=$(grep -c env_values "$KH/audit.log" 2>/dev/null)
KAI_HOME="$KH" KAI_BIN="$K" "$M" 'echo nothing secret' >/dev/null 2>&1; sleep 1
[ "$(grep -c env_values "$KH/audit.log" 2>/dev/null)" = "$n0" ] && pass "nothing hidden: no record" || fail "record without a hidden value"
KAI_HOME="$KH" KAI_BIN=/nonexistent/kai "$M" 'cat kai-test.env; exit 4' >/dev/null 2>&1; [ $? -eq 4 ] && pass "a failed record changes nothing for the command" || fail "record failure broke the command"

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
case "$(uname):$o" in Linux:*) echo "  skip: kai-shell runs only a Mach-O kai-mask (macOS)";; *"$V1"*) fail "kai-shell leaked";; *"<kai-hidden:"*) pass "kai-shell runs commands through kai-mask";; *) fail "kai-shell: no mask";; esac
o="$(KAI_MASK_BIN=/nonexistent/kai-mask /bin/bash "$SHELLW" 'echo works; exit 4')"; rc=$?
[ "$o" = "works" ] && [ $rc -eq 4 ] && pass "kai-mask missing: the command still runs (exit kept)" || fail "fallback: $o rc $rc"
printf 'not a binary' > "$W/broken"; chmod +x "$W/broken"
o="$(KAI_MASK_BIN="$W/broken" /bin/bash "$SHELLW" 'echo works')"
[ "$o" = "works" ] && pass "kai-mask can't start: the command still runs" || fail "broken mask: $o"

echo "== kai-shell is gone (Kai removed by hand) =="
K="$ROOT/kai"; CS="$W/claude-settings.json"
printf '{"env":{"CLAUDE_CODE_SHELL_PREFIX":"%s/gone/kai-shell","CLAUDE_CODE_DISABLE_FILE_MENTIONS":"1","MINE":"1"}}' "$W" > "$CS"
KAI_TEST_SHELL_PATH="$W/gone/kai-shell" KAI_TEST_CLAUDE_SETTINGS="$CS" HOME="$W" "$K" envmask-settings install >/dev/null 2>&1
if grep -q 'CLAUDE_CODE' "$CS" || ! grep -q '"MINE"' "$CS"; then fail "left-over prefix: $(cat "$CS")"
else pass "Kai's own left-over prefix removed, the user's settings kept: commands run again"; fi
printf '{"env":{"CLAUDE_CODE_SHELL_PREFIX":"/opt/mine/wrap"}}' > "$CS"
KAI_TEST_SHELL_PATH="$W/gone/kai-shell" KAI_TEST_CLAUDE_SETTINGS="$CS" HOME="$W" "$K" envmask-settings install >/dev/null 2>&1
grep -q '/opt/mine/wrap' "$CS" && pass "a prefix the user set is never touched" || fail "the user's prefix was removed"

cd / && rm -rf "$W"
[ $fails -eq 0 ] && echo "kai-mask tests: all passed" || echo "kai-mask tests: $fails failed"
[ $fails -eq 0 ]
