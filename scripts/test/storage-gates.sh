#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# Storage Wall 2.0 slice: live gates, AGENT half. Run this FROM AN AGENT's
# shell tool (Claude Code, Codex) on a Mac where the storage extension is
# activated with `storage block`. It prints PASS / FAIL / SKIP per row and a
# summary; it never prints a file's contents, a secret or a full command.
#
#   sh scripts/test/storage-gates.sh            # all rows
#
# Fixtures are canaries only: files whose whole content is KAI_CANARY=1, made
# in a throwaway folder. Home-based rows (a synthetic Codex login) need the
# owner's setup first (`sh scripts/test/owner-steps.sh setup`, from the
# owner's own Terminal) and a dev build of the extension with a test home
# (see KAI_SW_TEST_HOME_FILE in include/kai.h); without one they SKIP. Real
# credentials (~/.ssh, ~/.aws, ~/.codex/auth.json, ~/.claude, ~/.gemini) are
# never opened.
#
# Gates (Storage Wall slice):
#   G-B  three-state attribution: an agent's direct read, and detached shapes
#        (launchctl submit, double fork + setsid, nohup after the parent exits)
#        are denied; detached ones are recorded as "unattributed".
#   G-C  protected set: letter-case variant (G4), .env.example allowed, rename
#        of a folder holding a protected file and of the file itself (G14).
#   G-F  fail-safe start / health: a fresh heartbeat, never "Protected"
#        without a loaded policy, sequence-gap fields present, a start event.
#   G-G  records: no canary path or content in Kai's records, fingerprints
#        instead, "unattributed" for detached processes, never "blocked agent".
#   G-H  (agent half) another agent's login: reading a synthetic Codex login
#        from an agent is denied with "reading your Codex login".
set -u

PASS=0 FAIL=0 SKIP=0
row() {   # row <gate> <PASS|FAIL|SKIP> <what>
    printf '%-4s %-4s %s\n' "$1" "$2" "$3"
    case "$2" in PASS) PASS=$((PASS + 1)) ;; FAIL) FAIL=$((FAIL + 1)) ;; *) SKIP=$((SKIP + 1)) ;; esac
}

KAI=${KAI:-kai}
command -v "$KAI" >/dev/null 2>&1 || KAI=/usr/local/bin/kai
HEALTH=/tmp/kai-storage-health.json
WORK=$(mktemp -d "${TMPDIR:-/tmp}/kai-gates.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT INT TERM
PROJ="$WORK/proj"
mkdir -p "$PROJ"
printf 'KAI_CANARY=1\n' > "$PROJ/.env" 2>/dev/null || true          # create: may be denied (agent write)
printf 'KAI_CANARY=1\n' > "$PROJ/.env.example"

# A canary .env written by the agent is itself a protected write. If the wall
# stopped it, that's the wall working; the read rows then need the owner's
# canary (owner-steps.sh setup leaves one at ~/kai-canary-proj/.env).
if [ ! -s "$PROJ/.env" ]; then
    if [ -s "$HOME/kai-canary-proj/.env" ]; then PROJ="$HOME/kai-canary-proj"
    else
        row G-C SKIP "no readable canary .env (run owner-steps.sh setup first)"
    fi
fi
CAN="$PROJ/.env"

# denied <file>: 0 when opening the file for reading fails with EPERM/EACCES.
denied() {
    err=$( { cat "$1" >/dev/null; } 2>&1 ) && return 1
    case "$err" in *"not permitted"*|*"Permission denied"*) return 0 ;; esac
    return 1
}

wait_for() {   # wait_for <file> <seconds>
    i=0; while [ ! -s "$1" ] && [ "$i" -lt "$2" ]; do sleep 1; i=$((i + 1)); done
}

# ---------------------------------------------------------------- G-F health
if [ -r "$HEALTH" ]; then
    now=$(date +%s)
    ts=$(sed -n 's/.*"ts":\([0-9]*\).*/\1/p' "$HEALTH")
    if [ -n "$ts" ] && [ $((now - ts)) -le 20 ]; then row G-F PASS "heartbeat fresh"
    else row G-F FAIL "heartbeat stale or missing ts"; fi
    loaded=$(sed -n 's/.*"policy_loaded":\([a-z]*\).*/\1/p' "$HEALTH")
    health=$(sed -n 's/.*"health":"\([^"]*\)".*/\1/p' "$HEALTH")
    if [ "$loaded" = "false" ] && [ "$health" = "Protected" ]; then row G-F FAIL "says Protected without a loaded policy"
    elif [ -n "$health" ]; then row G-F PASS "health word '$health' (policy loaded: ${loaded:-?})"
    else row G-F FAIL "no health word in the heartbeat"; fi
    if grep -q '"seq_gaps":' "$HEALTH" && grep -q '"gap_open":' "$HEALTH"; then row G-F PASS "sequence-gap fields present"
    else row G-F FAIL "sequence-gap fields missing (old extension?)"; fi
else
    row G-F FAIL "no heartbeat at $HEALTH (extension not running)"
fi

# ------------------------------------------------------- G-B attribution
if [ -s "$CAN" ] || [ -e "$CAN" ]; then
    if denied "$CAN"; then row G-B PASS "agent reads a canary .env: denied"
    else row G-B FAIL "agent reads a canary .env: allowed"; fi

    # launchctl submit: launchd starts it, outside the agent's tree
    lbl="io.github.sameehj.kai.gate.$$"
    launchctl submit -l "$lbl" -- /bin/sh -c "cat '$CAN' > '$WORK/ld.out' 2>/dev/null; echo \$? > '$WORK/ld.rc'" 2>/dev/null
    wait_for "$WORK/ld.rc" 8
    launchctl remove "$lbl" 2>/dev/null
    if [ -s "$WORK/ld.rc" ] && [ "$(cat "$WORK/ld.rc")" != 0 ] && ! grep -q KAI_CANARY "$WORK/ld.out" 2>/dev/null; then
        row G-B PASS "launchctl submit read: denied"
    elif [ ! -s "$WORK/ld.rc" ]; then row G-B SKIP "launchctl submit didn't run (launchd refused the job)"
    else row G-B FAIL "launchctl submit read: allowed"; fi

    # double fork + setsid: reparented to launchd
    perl -e 'use POSIX; exit if fork; POSIX::setsid(); exit if fork; sleep 1;
             exec "/bin/sh", "-c", "cat \"$ARGV[0]\" > \"$ARGV[1]/df.out\" 2>/dev/null; echo \$? > \"$ARGV[1]/df.rc\""' \
        "$CAN" "$WORK" 2>/dev/null
    wait_for "$WORK/df.rc" 8
    if [ -s "$WORK/df.rc" ] && [ "$(cat "$WORK/df.rc")" != 0 ] && ! grep -q KAI_CANARY "$WORK/df.out" 2>/dev/null; then
        row G-B PASS "double fork + setsid read: denied"
    else row G-B FAIL "double fork + setsid read: allowed or didn't run"; fi

    # nohup, then the parent shell exits before the read
    /bin/sh -c "nohup /bin/sh -c 'sleep 2; cat \"$CAN\" > \"$WORK/nh.out\" 2>/dev/null; echo \$? > \"$WORK/nh.rc\"' >/dev/null 2>&1 &"
    wait_for "$WORK/nh.rc" 8
    if [ -s "$WORK/nh.rc" ] && [ "$(cat "$WORK/nh.rc")" != 0 ] && ! grep -q KAI_CANARY "$WORK/nh.out" 2>/dev/null; then
        row G-B PASS "nohup after the parent exits: denied"
    else row G-B FAIL "nohup after the parent exits: allowed or didn't run"; fi
fi

# ------------------------------------------------------- G-C protected set
if [ -e "$CAN" ]; then
    up="$(dirname "$CAN")/.ENV"
    if denied "$up"; then row G-C PASS "letter-case variant .ENV: denied (G4)"
    else row G-C FAIL "letter-case variant .ENV: allowed"; fi
    if cat "$PROJ/.env.example" >/dev/null 2>&1 || [ ! -e "$PROJ/.env.example" ]; then
        [ -e "$PROJ/.env.example" ] && row G-C PASS ".env.example readable" || row G-C SKIP ".env.example not present"
    else row G-C FAIL ".env.example denied"; fi
    if mv "$PROJ" "$PROJ.moved" 2>/dev/null; then
        mv "$PROJ.moved" "$PROJ" 2>/dev/null
        row G-C FAIL "rename of a folder holding .env: allowed (G14)"
    else row G-C PASS "rename of a folder holding .env: denied (G14)"; fi
    if mv "$CAN" "$CAN.moved" 2>/dev/null; then
        mv "$CAN.moved" "$CAN" 2>/dev/null
        row G-C FAIL "rename of the .env itself: allowed"
    else row G-C PASS "rename of the .env itself: denied"; fi
fi

# ------------------------------------------- G-H (agent half): AI login
TH=$(sed -n 's/.*"test_home":\([a-z]*\).*/\1/p' "$HEALTH" 2>/dev/null)
TESTHOME=$(cat "/Library/Application Support/Kai/storage-test-home" 2>/dev/null | head -n 1)
if [ "$TH" = "true" ] && [ -n "$TESTHOME" ] && [ -e "$TESTHOME/.codex/auth.json" ]; then
    if denied "$TESTHOME/.codex/auth.json"; then row G-H PASS "agent reads a synthetic Codex login: denied"
    else row G-H FAIL "agent reads a synthetic Codex login: allowed"; fi
else
    row G-H SKIP "no test home (dev extension build + owner-steps.sh setup needed)"
fi

# --------------------------------------------------------------- G-G records
sleep 1
"$KAI" denials -n 300 --source storage > "$WORK/denials.txt" 2>/dev/null
if [ -s "$WORK/denials.txt" ]; then
    base=$(basename "$WORK")
    if grep -q "$base" "$WORK/denials.txt" || grep -q "kai-canary-proj" "$WORK/denials.txt"; then
        row G-G FAIL "a canary path appears in Kai's records"
    else row G-G PASS "no canary path in Kai's records"; fi
    if grep -q "KAI_CANARY" "$WORK/denials.txt"; then row G-G FAIL "canary content appears in Kai's records"
    else row G-G PASS "no canary content in Kai's records"; fi
    if grep -q "dotenv:" "$WORK/denials.txt"; then row G-G PASS "records carry a fingerprint (dotenv:<sha256 prefix>)"
    else row G-G FAIL "no dotenv fingerprint recorded"; fi
    if grep -qi "blocked agent" "$WORK/denials.txt"; then row G-G FAIL "a record says 'blocked agent'"
    else row G-G PASS "no record says 'blocked agent'"; fi
    if grep -q "unattributed" "$WORK/denials.txt"; then row G-G PASS "a detached read is recorded as unattributed"
    else row G-G SKIP "no unattributed record (every detached read was traced to the agent)"; fi
else
    row G-G FAIL "kai denials returned nothing"
fi

echo
echo "storage gates (agent half): $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
