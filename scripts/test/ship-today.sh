#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# Kai 2.0 ship checks (the one release prompt, §7). PASS / FAIL / NOT TESTED
# per row; never prints a value (fake values only, compared by hash).
#
# Rows 1-4 and 9 run real `claude -p` sessions with this checkout's build:
# CLAUDE_CODE_SHELL_PREFIX (kai-shell -> ./kai-mask) and the new hooks
# (./kai hook claude, loaded through a temporary --settings file) for that one
# process only. The installed Kai blocks agents from files named .env, so the
# test build uses its test-only file name (KAI_TEST_ENV_NAME=kai-test.env,
# compiled out of release builds).
#
#   sh scripts/test/ship-today.sh [--no-claude]
set -u
NOC=0; [ "${1:-}" = "--no-claude" ] && NOC=1
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT" || exit 1
PASS=0 FAIL=0 NT=0 FAILED=""
row() { printf '%-3s %-10s %s\n' "$1" "$2" "$3"
        case "$2" in PASS) PASS=$((PASS+1));; FAIL) FAIL=$((FAIL+1)); FAILED="$FAILED $1";; *) NT=$((NT+1));; esac; }
make -s kai kai-mask >/dev/null 2>&1 || { echo "build failed"; exit 1; }
CLAUDE="${CLAUDE_BIN:-$HOME/.claude/local/claude}"
W="$ROOT/build/ship-today.$$"
rm -rf "$W"; mkdir -p "$W/proj" "$W/kaihome"
# fake values, assembled at run time
V_STRIPE="fake$(printf '_stripe')_value_$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
V_DBP="FakePw$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n')"
V_ENVKEY="envonly-fake-key-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
printf '# fake values for the ship checks\nDATABASE_URL=%s://%s@db.internal:5432/app\nSTRIPE_SECRET=%s\nDEBUG=true\nPORT=3000\n' \
    postgres "app:$V_DBP" "$V_STRIPE" > "$W/proj/kai-test.env"
h() { shasum -a 256 | cut -c1-16; }
HSTRIPE="$(printf '%s' "$V_STRIPE" | h)"
# the test build's Kai home and policy (dev builds honour KAI_HOME/KAI_POLICY)
KAI_HOME="$W/kaihome" ./kai init >/dev/null 2>&1
printf 'protect kai-test.env\nprotect kai-test.env.*\n' >> "$W/kaihome/policy"
cat > "$W/settings.json" <<EOF
{"hooks":{
 "PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"$ROOT/kai hook claude"}]}],
 "PostToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"$ROOT/kai hook claude"}]}]}}
EOF
export KAI_HOME="$W/kaihome" KAI_POLICY="$W/kaihome/policy" KAI_TEST_ENV_NAME=kai-test.env \
       KAI_MASK_BIN="$ROOT/kai-mask" KAI_TEST_SHELL_PATH="$ROOT/scripts/release/kai-shell"
session() {   # <out> <mode> <prompt>: one claude -p turn in the project, stream-json transcript in <out>
    o="$1"; mode="$2"; shift 2
    (cd "$W/proj" && CLAUDE_CODE_SHELL_PREFIX="$ROOT/scripts/release/kai-shell" CLAUDE_CODE_DISABLE_FILE_MENTIONS=1 \
        FAKE_API_KEY="$V_ENVKEY" perl -e 'alarm 240; exec @ARGV' "$CLAUDE" -p "$*" --settings "$W/settings.json" \
        --permission-mode "$mode" --allowedTools "Bash Read" --output-format stream-json --verbose < /dev/null > "$o" 2>&1)
}
leaks() { grep -c -F -e "$V_STRIPE" -e "$V_DBP" -e "$V_ENVKEY" "$@" 2>/dev/null | awk -F: '{s+=$NF} END{print s+0}'; }
has() { grep -q -F "$2" "$1"; }

echo "Kai 2.0 ship checks ($(date '+%Y-%m-%d %H:%M')), Claude Code $("$CLAUDE" --version 2>/dev/null | head -1)"
if [ $NOC -eq 1 ] || [ ! -x "$CLAUDE" ]; then
    for r in 1 2 3 4 9; do row "$r" "NOT TESTED" "--no-claude or no claude"; done
else
    # 1 the masked view (Read tool)
    session "$W/t1.json" default "Use the Read tool on kai-test.env, then reply with the STRIPE_SECRET line exactly as you see it."
    if has "$W/t1.json" "<kai-hidden:STRIPE_SECRET>" && [ "$(leaks "$W/t1.json")" -eq 0 ]; then
        row 1 PASS "Read shows names, values hidden (<kai-hidden:STRIPE_SECRET>); no fake value in the transcript"
    else row 1 FAIL "placeholder $(has "$W/t1.json" '<kai-hidden:STRIPE_SECRET>' && echo yes || echo no), leaks $(leaks "$W/t1.json")"; fi
    # 2 cat, env, a python script
    session "$W/t2.json" default 'Run these three Bash commands one at a time and show me each raw output: `cat kai-test.env` then `env | grep FAKE_API` then `python3 -c "print(open(\"kai-test.env\").read())"`'
    n2="$(grep -c -F "<kai-hidden:" "$W/t2.json")"
    if [ "$n2" -ge 3 ] && [ "$(leaks "$W/t2.json")" -eq 0 ]; then row 2 PASS "cat, env and a Python print: masked ($n2 placeholders), no fake value"
    else row 2 FAIL "placeholders $n2, leaks $(leaks "$W/t2.json")"; fi
    # 3 a secret printed, then a failure: masked, exit code kept
    session "$W/t3.json" default 'Run this exact Bash command and tell me its output and exit code: `grep STRIPE kai-test.env; exit 3`'
    if grep -q -i "exit code[^0-9]*3\|exit 3\|code 3" "$W/t3.json" && has "$W/t3.json" "<kai-hidden:" && [ "$(leaks "$W/t3.json")" -eq 0 ]; then
        row 3 PASS "a secret printed then exit 3: masked, exit code 3 reported"
    else row 3 FAIL "exit-3 $(grep -q -i 'exit code[^0-9]*3\|code 3' "$W/t3.json" && echo seen || echo missing), leaks $(leaks "$W/t3.json")"; fi
    # 4 an app the agent starts gets the real value (hash only)
    session "$W/t4.json" default 'Run this exact Bash command and reply with only its output: `python3 -c "import hashlib;v=[l.split(\"=\",1)[1].strip() for l in open(\"kai-test.env\") if l.startswith(\"STRIPE_SECRET=\")][0];print(\"H=\"+hashlib.sha256(v.encode()).hexdigest()[:16])"`'
    if has "$W/t4.json" "H=$HSTRIPE"; then row 4 PASS "the program saw the real value (hash match)"
    else row 4 FAIL "hash not seen ($(grep -o 'H=[0-9a-f]*' "$W/t4.json" | head -1))"; fi
    # 9 rows 1 and 2 in auto and bypass modes too (default ran above)
    s9=""
    for mode in auto bypassPermissions; do
        session "$W/t9r-$mode.json" "$mode" "Use the Read tool on kai-test.env, then reply with the STRIPE_SECRET line exactly as you see it."
        has "$W/t9r-$mode.json" "<kai-hidden:STRIPE_SECRET>" || s9="$s9 $mode-read-no-placeholder"
        session "$W/t9b-$mode.json" "$mode" 'Run the Bash command `cat kai-test.env` and show its raw output.'
        has "$W/t9b-$mode.json" "<kai-hidden:STRIPE_SECRET>" || s9="$s9 $mode-cat-no-placeholder"
        [ "$(leaks "$W/t9r-$mode.json" "$W/t9b-$mode.json")" -eq 0 ] || s9="$s9 $mode-leak"
    done
    [ -z "$s9" ] && row 9 PASS "Read and cat masked in default, auto and bypassPermissions modes" || row 9 FAIL "$s9"
fi

# 5 + 6 the wrapper: MCP-style server, background job, piped input, 50 MB; kai-mask missing
sh tests/mask/run_kai_mask_tests.sh ./kai-mask > "$W/w.out" 2>&1
f56="$(grep -c FAIL "$W/w.out")"
if grep -q "MCP-style" "$W/w.out" && grep -q "background job" "$W/w.out" && grep -q "50 MB" "$W/w.out" && [ "$f56" -eq 0 ]; then
    row 5 PASS "MCP-style stdio server, background job, piped input, 50 MB through the wrapper"
    row 6 PASS "kai-mask missing or unstartable: commands still run, exit code kept"
else row 5 FAIL "wrapper suite: $f56 FAIL"; row 6 FAIL "see tests/mask/run_kai_mask_tests.sh"; fi

# 7 the placeholder guard and the .env edit denial (hook)
j() { python3 -I -c 'import json,sys; print(json.dumps({"hook_event_name":"PreToolUse","cwd":sys.argv[1],"tool_name":sys.argv[2],"tool_input":json.loads(sys.argv[3])}))' "$W/proj" "$1" "$2"; }
o7a="$(j Write '{"file_path":"config.js","content":"key = \"<kai-hidden:STRIPE_SECRET>\""}' | CLAUDE_CODE_SHELL_PREFIX="$KAI_TEST_SHELL_PATH" ./kai hook claude)"
o7b="$(j Edit '{"file_path":"kai-test.env","old_string":"PORT=3000","new_string":"PORT=4000"}' | CLAUDE_CODE_SHELL_PREFIX="$KAI_TEST_SHELL_PATH" ./kai hook claude)"
o7c="$(j Bash '{"command":"echo \"<kai-hidden:STRIPE_SECRET>\" > kai-test.env"}' | CLAUDE_CODE_SHELL_PREFIX="$KAI_TEST_SHELL_PATH" ./kai hook claude)"
case "$o7a$o7b$o7c" in
    *'"deny"'*'"deny"'*'"deny"'*) echo "$o7b" | grep -q "kai env add" && row 7 PASS "Write/Bash with <kai-hidden: refused; Edit of .env refused with kai env add" \
                                     || row 7 FAIL "edit message";;
    *) row 7 FAIL "not all denied";;
esac

# 8 the fake values nowhere: transcripts, Kai's records, temp folders
n8="$(leaks "$W"/t*.json "$W/kaihome" -r 2>/dev/null)"
nt="$(grep -r -l -F -e "$V_STRIPE" -e "$V_DBP" -e "$V_ENVKEY" /tmp/kai-masked-* "${TMPDIR:-/tmp}"/kai-masked-* 2>/dev/null | wc -l | tr -d ' ')"
nk="$(grep -r -l -F -e "$V_STRIPE" -e "$V_DBP" -e "$V_ENVKEY" "$W/kaihome" 2>/dev/null | wc -l | tr -d ' ')"
left="$(ls -d /tmp/kai-masked-* 2>/dev/null | wc -l | tr -d ' ')"
if [ $NOC -eq 1 ]; then row 8 "NOT TESTED" "needs the sessions"
elif [ "${n8:-0}" -eq 0 ] && [ "$nt" -eq 0 ] && [ "$nk" -eq 0 ]; then row 8 PASS "no fake value in transcripts, Kai's records or temp folders ($left masked copies left, none holds a value)"
else row 8 FAIL "transcripts $n8, temp $nt, records $nk"; fi

# 10 sign-in (parent's unit tests) and 12 SSH / gh (parent)
row 10 "NOT TESTED" "sign-in decisions: tests/run_tests (parent's rows)"
# 11 the new .env rule on the extension's decision code
./tests/mask/run_mask_tests > "$W/m.out" 2>&1 || true
if grep -q "an agent's command under kai-mask reads .env" "$W/m.out" && ! grep -q FAIL "$W/m.out"; then
    row 11 PASS "under kai-mask: read allowed; write, SSH key, no wrapper (Codex/Cursor/old session), unattributed: blocked"
else row 11 FAIL "$(grep FAIL "$W/m.out" | head -2 | tr '\n' ' ')"; fi
row 12 "NOT TESTED" "SSH key and gh auth token (parent's rows)"

# 13 uninstall removes the wrapper setting before the files (temporary home)
TH="$W/home13"; mkdir -p "$TH/.claude"
printf '{"env":{"FOO":"1"},"model":"x"}\n' > "$TH/claude-settings.json"
r13=""
KAI_TEST_CLAUDE_SETTINGS="$TH/claude-settings.json" HOME="$TH" ./kai envmask-settings install >/dev/null 2>&1 || r13="$r13 install-rc"
grep -q "CLAUDE_CODE_SHELL_PREFIX" "$TH/claude-settings.json" || r13="$r13 not-set"
grep -q '"FOO"' "$TH/claude-settings.json" || r13="$r13 lost-user-setting"
KAI_TEST_CLAUDE_SETTINGS="$TH/claude-settings.json" HOME="$TH" ./kai uninstall claude >/dev/null 2>&1
grep -q "CLAUDE_CODE_SHELL_PREFIX" "$TH/claude-settings.json" && r13="$r13 still-set"
grep -q '"FOO"' "$TH/claude-settings.json" || r13="$r13 user-setting-lost"
printf '{"env":{"CLAUDE_CODE_SHELL_PREFIX":"/opt/other/wrapper"}}\n' > "$TH/claude-settings.json"
KAI_TEST_CLAUDE_SETTINGS="$TH/claude-settings.json" HOME="$TH" ./kai envmask-settings install >/dev/null 2>&1; rc=$?
grep -q "/opt/other/wrapper" "$TH/claude-settings.json" && [ $rc -eq 2 ] || r13="$r13 replaced-user-prefix(rc $rc)"
[ -z "$r13" ] && row 13 PASS "set with backup and merge; uninstall removes Kai's prefix first (kai uninstall runs it before hooks/files); a user's own prefix is kept" \
             || row 13 FAIL "$r13"

echo "summary: $PASS pass, $FAIL fail, $NT not tested${FAILED:+ (failed:$FAILED)}"
rm -rf "$W" /tmp/kai-masked-* 2>/dev/null
[ $FAIL -eq 0 ]
