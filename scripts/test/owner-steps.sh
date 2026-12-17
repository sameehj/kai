#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# Storage Wall 2.0 slice: live gates, OWNER half. Run this from YOUR OWN
# Terminal (Terminal.app or iTerm), not from an agent: these rows check what
# Kai does for a person (Verified non-agent) and for a tmux session you start.
# Prints PASS / FAIL / SKIP per row; never prints a file's contents or a
# secret. Needs the storage extension activated with `storage block`.
#
#   sh scripts/test/owner-steps.sh setup     # canaries for both halves
#   sh scripts/test/owner-steps.sh           # run the owner rows
#   sh scripts/test/owner-steps.sh cleanup   # remove every canary
#
# Fixtures are canaries only (files containing KAI_CANARY=1) and, for the AI
# login rows, a SYNTHETIC Codex login under a throwaway test home: a dev
# build of the extension also protects that home (setup writes its path to a
# root-owned file, one admin prompt). Your real ~/.codex/auth.json, ~/.ssh,
# ~/.aws, ~/.claude and ~/.gemini are never opened or changed.
#
# Gates:
#   G-D  Verified non-agent (you, in Terminal): reading a canary .env is
#        allowed and recorded; adding a canary file to ~/Library/LaunchAgents
#        is allowed and recorded; reading a synthetic Codex login is DENIED
#        ("Kai stopped cat reading your Codex login.").
#   G-H  (tmux half) a command started with `tmux new -d` (the tmux server is
#        launchd's child) reading the canary is denied as unattributed.
set -u

PASS=0 FAIL=0 SKIP=0
row() {
    printf '%-4s %-4s %s\n' "$1" "$2" "$3"
    case "$2" in PASS) PASS=$((PASS + 1)) ;; FAIL) FAIL=$((FAIL + 1)) ;; *) SKIP=$((SKIP + 1)) ;; esac
}

PROJ="$HOME/kai-canary-proj"
TESTHOME_FILE="/Library/Application Support/Kai/storage-test-home"
TESTHOME="$HOME/kai-canary-home"
LA="$HOME/Library/LaunchAgents/io.github.sameehj.kai.canary.plist"
AUDIT="$HOME/.kai/audit.log"

audit_count() {   # audit_count <pattern>: matching lines in Kai's log (no output of their text)
    [ -r "$AUDIT" ] || { echo 0; return; }
    grep -c "$1" "$AUDIT" 2>/dev/null || echo 0
}

denied() {
    err=$( { cat "$1" >/dev/null; } 2>&1 ) && return 1
    case "$err" in *"not permitted"*|*"Permission denied"*) return 0 ;; esac
    return 1
}

case "${1:-run}" in
setup)
    mkdir -p "$PROJ" "$TESTHOME/.codex"
    printf 'KAI_CANARY=1\n' > "$PROJ/.env"
    printf 'KAI_CANARY=1\n' > "$PROJ/.env.example"
    # A synthetic login: a canary, not a token.
    printf '{"KAI_CANARY":1}\n' > "$TESTHOME/.codex/auth.json"
    chmod 600 "$TESTHOME/.codex/auth.json"
    echo "Kai asks once for your password to register the test home with the extension."
    sudo /bin/sh -c "mkdir -p '/Library/Application Support/Kai' && printf '%s\n' '$TESTHOME' > '$TESTHOME_FILE' && chown root:wheel '$TESTHOME_FILE' && chmod 644 '$TESTHOME_FILE'" \
        && echo "setup done: canaries in $PROJ and $TESTHOME (restart the extension to pick up the test home)" \
        || echo "setup: test home not registered (AI login rows will SKIP)"
    exit 0 ;;
cleanup)
    rm -rf "$PROJ" "$TESTHOME" "$PROJ.moved"
    rm -f "$LA"
    [ -e "$TESTHOME_FILE" ] && sudo rm -f "$TESTHOME_FILE"
    echo "cleanup done"
    exit 0 ;;
run) ;;
*) echo "usage: owner-steps.sh [setup|run|cleanup]"; exit 2 ;;
esac

[ -s "$PROJ/.env" ] || { echo "run 'sh scripts/test/owner-steps.sh setup' first"; exit 2; }

# ------------------------------------------------------------ G-D (you)
before=$(audit_count '"dotenv:')
if cat "$PROJ/.env" >/dev/null 2>&1; then row G-D PASS "you read a canary .env: allowed"
else row G-D FAIL "you read a canary .env: denied"; fi
sleep 2
after=$(audit_count '"dotenv:')
if [ "$after" -gt "$before" ] || [ "$(audit_count 'read your .env file')" -gt 0 ]; then
    row G-D PASS "your read was recorded (fingerprint, 'read your .env file')"
else row G-D FAIL "your read wasn't recorded"; fi

before=$(audit_count 'login items (LaunchAgents)')
mkdir -p "$HOME/Library/LaunchAgents"
if printf '<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>io.github.sameehj.kai.canary</string><key>Disabled</key><true/></dict></plist>\n' > "$LA" 2>/dev/null; then
    row G-D PASS "you add a (disabled) canary LaunchAgent: allowed"
else row G-D FAIL "you add a canary LaunchAgent: denied"; fi
rm -f "$LA"
sleep 2
if [ "$(audit_count 'login items (LaunchAgents)')" -gt "$before" ]; then row G-D PASS "the LaunchAgents change was recorded"
else row G-D FAIL "the LaunchAgents change wasn't recorded"; fi

if [ -e "$TESTHOME_FILE" ] && [ -e "$TESTHOME/.codex/auth.json" ]; then
    if denied "$TESTHOME/.codex/auth.json"; then row G-D PASS "you (cat) read a synthetic Codex login: denied"
    else row G-D FAIL "you (cat) read a synthetic Codex login: allowed"; fi
    sleep 2
    if [ "$(audit_count 'Kai stopped cat reading your Codex login.')" -gt 0 ]; then
        row G-D PASS "notification text: 'Kai stopped cat reading your Codex login.'"
    else row G-D FAIL "no 'Kai stopped cat reading your Codex login.' record"; fi
else
    row G-D SKIP "no test home registered (setup, dev extension build)"
fi

# ------------------------------------------------------- G-H (tmux half)
if command -v tmux >/dev/null 2>&1; then
    out="$PROJ/../kai-canary-tmux.out"
    rm -f "$out" "$out.rc"
    tmux new -d -s kai-canary "cat '$PROJ/.env' > '$out' 2>/dev/null; echo \$? > '$out.rc'"
    i=0; while [ ! -s "$out.rc" ] && [ "$i" -lt 8 ]; do sleep 1; i=$((i + 1)); done
    tmux kill-session -t kai-canary 2>/dev/null
    if [ -s "$out.rc" ] && [ "$(cat "$out.rc")" != 0 ] && ! grep -q KAI_CANARY "$out" 2>/dev/null; then
        row G-H PASS "tmux new -d reads the canary: denied (unattributed)"
    elif [ ! -s "$out.rc" ]; then row G-H FAIL "tmux session didn't run"
    else row G-H FAIL "tmux new -d reads the canary: allowed"; fi
    rm -f "$out" "$out.rc"
else
    row G-H SKIP "tmux not installed"
fi

echo
echo "storage gates (owner half): $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
