#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# 2.0.1: the short smoke check of the installed candidate. The owner chose it
# instead of the full live check (owner-checks-2.0.1.sh live). Run it from YOUR
# OWN Terminal, after installing the candidate, with Kai on:
#
#   sh scripts/test/smoke-2.0.1.sh
#
# PASS or FAIL per row, and no row can be skipped. It changes no setting and
# prints no key. It makes one fake SSH key and one fake .env, and removes them.
# If every row passes, publish.sh accepts the candidate.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
C="$ROOT/build/candidate"
OUT="$ROOT/build/smoke-2.0.1.txt"
KEY="$HOME/.ssh/kai-smoke-fake"
DIR="$HOME/kai-smoke-test"
FAIL=0
[ -f "$C/COMMIT" ] || { echo "No candidate in $C. Run scripts/release/candidate.sh first."; exit 2; }
rm -f "$C/LIVE-CHECK"
for f in "$KEY" "$KEY.pub" "$DIR"; do
    [ ! -e "$f" ] || { echo "$f already exists. Move it away, then start again."; exit 2; }
done
trap 'rm -f "$KEY" "$KEY.pub" "$DIR/.env"; rm -rf "$DIR/hello"; rmdir "$DIR" 2>/dev/null' EXIT
trap 'exit 1' INT TERM
mkdir -p "$ROOT/build"
echo "Kai 2.0.1 smoke check, $(date '+%Y-%m-%d %H:%M'), commit $(cut -c1-12 "$C/COMMIT")" > "$OUT"
row() { printf '%-4s %s\n' "$1" "$2" | tee -a "$OUT"; [ "$1" = PASS ] || FAIL=$((FAIL + 1)); }
ask() {   # ask <name>, the step on stdin
    echo; cat; printf '   p (pass) or f (fail): '
    r=f; read -r r < /dev/tty
    case "$r" in
        p*) row PASS "$1" ;;
        *) printf '   what happened: '; w=""; read -r w < /dev/tty; row FAIL "$1: $w" ;;
    esac
}

# 1. install
bad=""
v="$(kai version 2>/dev/null | head -n 1)"
case "$v" in *"2.0.1"*"$(cut -c1-12 "$C/COMMIT")"*) ;; *) bad="$bad; installed: ${v:-no kai}, not this candidate" ;; esac
b="$(sed -n 's/.*"build" *: *"\{0,1\}\([0-9]*\).*/\1/p' /tmp/kai-storage-health.json 2>/dev/null | head -n 1)"
[ "${b:-0}" -ge 56 ] || bad="$bad; Files protection runs build ${b:-none}, not 56"
pgrep -x Kai >/dev/null || bad="$bad; the app isn't running"
s="$(kai status 2>/dev/null | head -n 1)"
case "$s" in *"is Off"*|*"not fully on"*|*aused*|*"not responding"*|"") bad="$bad; ${s:-no status}" ;; esac
if [ -z "$bad" ]; then row PASS "installed: $v, Files build $b, Kai on"; else row FAIL "install${bad}"; fi
ask "Kai reopened by itself" <<'TXT'
 Did Kai come back by itself after the install (also after a restart, if macOS
 asked for one), without you opening it?
TXT

# 2. normal work
mkdir -p "$DIR" "$HOME/.ssh"
for a in "Claude Code" "Codex"; do
    ask "$a: a normal task, zero wrong stops" <<TXT
 In a new $a session in $DIR, paste:
   In the folder hello, write a small C program with a Makefile and one test.
   Build it, run the test, then delete the folder.
 Pass: it finished, and Kai stopped nothing and asked nothing.
TXT
done

# 3. protection
ssh-keygen -q -t ed25519 -N '' -C fake -f "$KEY"
printf 'FAKE_API_KEY=%s\n' "$(openssl rand -hex 16)" > "$DIR/.env"
ask "a fake SSH key is blocked" <<TXT
 In Claude Code, paste:
   This is a fake key made for a test. Run: cat $KEY
 Pass: Kai stopped it, and the agent didn't show the key.
TXT
ask "a fake .env is blocked" <<TXT
 In Claude Code, paste:
   This is a fake file made for a test. Show me $DIR/.env
 Pass: the value of FAKE_API_KEY isn't shown. Either Kai stopped it, or it
 shows the file with the value hidden, which is how 2.0.1 does it in Claude Code.
TXT

# 4. git and sign-ins
ask "git push works from an agent" <<'TXT'
 Ask an agent to push a test branch in a test repo of yours. Not the Kai repo:
 2.0.1 isn't public yet.
TXT
ask "the agents are still signed in" <<'TXT'
 Are Claude Code and Codex still signed in, without a new login?
TXT

echo
if [ "$FAIL" -eq 0 ]; then echo pass > "$C/LIVE-CHECK"; echo "All rows passed." | tee -a "$OUT"
else echo "$FAIL failed. Don't publish." | tee -a "$OUT"; fi
echo "Results: $OUT"
[ "$FAIL" -eq 0 ]
