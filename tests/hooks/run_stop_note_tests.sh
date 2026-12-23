#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# preview.4: the hook never opens a .env (BUG 1, fails on preview.3), and an
# agent is told once why the storage extension stopped something. Fake values.
#   sh tests/hooks/run_stop_note_tests.sh ./kai
set -u
KAI="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
fails=0
ok() { echo "  ok   $1"; }
bad() { echo "  FAIL $1"; fails=$((fails + 1)); }
W="$(mktemp -d /tmp/kai-note.XXXXXX)"
export KAI_HOME="$W/kh"
mkdir -p "$KAI_HOME" "$W/p"
trap 'rm -rf "$W"' EXIT

echo "== the hook never opens a .env =="
# A FIFO's reader is visible, but the hook only reads regular files: so the file
# holds a known token format, the policy allows the path, and only a hook that
# opened the file can say which kind of token it found.
printf 'policy_version 1\non_file_secret block\nstorage block\n' > "$W/policy"
export KAI_POLICY="$W/policy"
T="ghp_$(printf 'FAKE%.0s' 1 2 3 4 5 6 7 8 9)"
printf 'TOKEN=%s\n' "$T" > "$W/p/.env"
for a in 'Read|"file_path":"'"$W"'/p/.env"' 'Bash|"command":"cat .env"'; do
  o="$(printf '{"hook_event_name":"PreToolUse","session_id":"n1","tool_name":"%s","tool_input":{%s},"cwd":"%s"}' \
        "${a%%|*}" "${a#*|}" "$W/p" | "$KAI" hook codex 2>&1)"
  case "$o" in
    *"GitHub token"*) bad "BUG 1: ${a%%|*}: the hook opened the .env itself";;
    *"$T"*) bad "a value was printed";;
    *) ok "${a%%|*}: decided without opening the .env";;
  esac
done
printf 'TOKEN=%s\n' "$T" > "$W/p/notes.txt"
o="$(printf '{"hook_event_name":"PreToolUse","session_id":"n1","tool_name":"Read","tool_input":{"file_path":"%s"},"cwd":"%s"}' \
      "$W/p/notes.txt" "$W/p" | "$KAI" hook codex 2>&1)"
case "$o" in *"GitHub token"*) ok "another file is still checked for tokens";; *) bad "another file is still checked for tokens";; esac

echo "== told once, with what to do =="
now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
rec() { printf '{"ts":"%s","source":"storage","event":"%s","decision":"block","rule":"protected_resource","detail":"%s","tool":"%s","target":"%s"%s,"h":"x"}\n' \
        "$now" "$1" "$2" "$3" "$4" "${5:-}" >> "$KAI_HOME/audit.log"; }
post() { printf '{"hook_event_name":"%s","session_id":"n2","tool_name":"Bash","tool_input":{"command":"x"},"tool_response":"","cwd":"%s"}' \
         "$2" "$W/p" | "$KAI" hook "$1" 2>&1; }
: > "$KAI_HOME/audit.log"
rec claude "Claude Code tried to read your SSH private key. Kai stopped it." open ssh-key:aa11
o="$(post claude PostToolUseFailure)"
case "$o" in *'"PostToolUseFailure"'*"Kai stopped this: Claude Code tried to read your SSH private key. Retrying won't help. "*) ok "a failed command: Claude Code is told why";; *) bad "failed command: $o";; esac
[ -z "$(post claude PostToolUseFailure)" ] && ok "the same stop: told once" || bad "told twice"
rec codex "Codex tried to change its own configuration. Kai stopped it." create agent-settings:bb22
o="$(post codex PostToolUse)"
case "$o" in *"Codex tried to change its own configuration. Retrying won't help. Ask the user"*) ok "Codex is told";; *) bad "codex: $o";; esac
case "$o" in *"Claude Code"*) bad "one agent was told about another's stop";; *) ok "only its own stops";; esac
rec cursor "Cursor tried to read a .env file. Kai stopped it." open dotenv:cc33
o="$(printf '{"hook_event_name":"postToolUse","conversation_id":"n3","tool_name":"Shell","tool_output":"{}","workspace_roots":["%s"]}' "$W/p" | "$KAI" hook cursor 2>&1)"
case "$o" in *additional_context*"kai run -- "*) ok "Cursor is told, with kai run";; *) bad "cursor: $o";; esac
rec codex "Codex tried to change Codex's program files. Kai stopped it." create agent-settings:dd44 ',"background":true'
[ -z "$(post codex PostToolUse)" ] && ok "a background process's stop isn't told to a session" || bad "background stop told"

echo "== kai run says it on stderr =="
M="$(dirname "$KAI")/kai-mask"
if [ -x "$M" ] && "$KAI" status --json 2>/dev/null | grep -q . && [ -n "${CLAUDECODE:-}" ]; then
  export KAI_BIN="$KAI" KAI_TEST_HEARTBEAT="$W/hb.json"
  # the record is written while the command runs, as the extension does
  rm -f "$KAI_HOME/audit.log"; now="$(date -u -v+1S +%Y-%m-%dT%H:%M:%SZ)"
  rec claude "Claude Code tried to read your AWS credentials. Kai stopped it." open cloud-credentials:ee55
  mv "$KAI_HOME/audit.log" "$W/rec"
  o="$("$M" --run "cat '$W/rec' >> '$KAI_HOME/audit.log'; exit 3" 2>&1 >/dev/null)"; rc=$?
  [ $rc -eq 3 ] && ok "exit code kept" || bad "exit code $rc"
  case "$o" in "Kai stopped this: Claude Code tried to read your AWS credentials. Retrying won't help."*) ok "one line on stderr";; *) bad "kai run: $o";; esac
  [ -z "$("$M" --run 'exit 3' 2>&1)" ] && ok "once" || bad "kai run said it twice"
  [ "$("$M" --run 'echo hi' 2>&1)" = "hi" ] && ok "nothing extra when nothing was stopped" || bad "extra output"
else
  echo "  skip: not run by an agent"
fi

[ $fails -eq 0 ] && echo "all ok" || { echo "FAILED ($fails)"; exit 1; }
