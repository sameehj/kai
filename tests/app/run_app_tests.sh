#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# Pure app-model tests (no UI, no KaiCore): compiled with swiftc from the app's
# Foundation-only files. Skipped where there is no swiftc (Linux CI).
# Every test binary compiles at once (each `swiftc -O` is mostly one core;
# Dec 22 serially they took 8 min in CI), then the tests run in order.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
command -v swiftc >/dev/null 2>&1 || { echo "app tests: skipped (no swiftc)"; exit 0; }
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
S="$ROOT/app/macos/Sources/KaiBar"
FEED="$S/AuditLog.swift $S/ActivityFeed.swift $S/AskPhraser.swift $S/AskEngine.swift $S/AutoConnect.swift $S/Sessions.swift $S/NowModel.swift $S/ProtectionModel.swift"

# build <name> <tests/app main file> <app sources...>: $OUT/<name>/run, in the background
build() {
    n=$1; m=$2; shift 2
    mkdir -p "$OUT/$n" && cp "$ROOT/tests/app/$m" "$OUT/$n/main.swift"
    ( swiftc -O -o "$OUT/$n/run" "$@" "$OUT/$n/main.swift" > "$OUT/$n/build.log" 2>&1; echo $? > "$OUT/$n/build.rc" ) &
}
build reach    reach_main.swift    "$S/AuditLog.swift" "$S/Reach.swift"
# Decision-card buttons at the popover's width (SwiftUI, offscreen).
build cards    cards_main.swift    "$S/Theme.swift" "$S/Info.swift" "$S/CardActions.swift" "$S/DetailsSheet.swift"
# Notifications: one per waiting card per agent and host (NotifyPlan.swift).
build notify   notify_main.swift   "$S/NotifyPlan.swift"
# Activity: icons, words, merges, scope and duration (ActivityRules.swift).
build activity activity_main.swift "$S/AuditLog.swift" "$S/ActivityRules.swift"
# Needs-you cards in plain words, the copy brief (CardText.swift).
# shellcheck disable=SC2086
build cardtext cardtext_main.swift $FEED "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift" "$S/FirstAnswer.swift"
# 0.4 Ask Kai and Activity: intents, answers from records, one entry per stop.
# shellcheck disable=SC2086
build ask      ask_main.swift      $FEED "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift"
# 0.5 Now, Activity timeline, model chip, icon fallback, footer, deep links.
build now      now_main.swift      "$S/AuditLog.swift" "$S/ActivityFeed.swift" "$S/AskPhraser.swift" "$S/AskEngine.swift" \
    "$S/AutoConnect.swift" "$S/Sessions.swift" "$S/NowModel.swift" "$S/ProtectionModel.swift" "$S/ModelChip.swift" "$S/Routes.swift" \
    "$S/AgentIconSource.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift"
# 0.5.1: who stopped it, card = Activity counts, Internet words, Blocked sites, paths, logos.
# shellcheck disable=SC2086
build v051     v051_main.swift     $FEED "$S/AgentIconSource.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift"
# 2.0 Storage Wall slice: readiness rows and header for the Repair panel.
build storage  storage_main.swift  "$S/StorageReadiness.swift"
# 0.5.3: copied text, stop reasons, true session state, first answers.
# shellcheck disable=SC2086
build v053     v053_main.swift     $FEED "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift" "$S/FirstAnswer.swift"
# 2.0.0-preview.1 Storage Wall: readiness header, storage stop reasons, the
# tool-use line in Ask's first answer, protected-group list parsing.
# shellcheck disable=SC2086
build storage2 storage2_main.swift $FEED "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift" "$S/FirstAnswer.swift" \
    "$S/StorageReadiness.swift" "$S/LifecycleText.swift"
# The app decodes the built kai's real `kai snapshot --json` with its own types.
build sessions sessions_main.swift "$S/Sessions.swift"
# preview.5: updating the extensions, and the words while an old build runs or the safety valve is on.
# shellcheck disable=SC2086
build update   update_main.swift   $FEED "$S/ExtensionUpdate.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift" "$S/StorageReadiness.swift"
build cov      coverage_main.swift "$S/Sessions.swift" "$S/LiveCoverage.swift"
# preview.3: protection lines, stop sentence, repeats, no-card rule, Hidden and stopped.
# shellcheck disable=SC2086
build preview3 preview3_main.swift $FEED "$S/NotifyPlan.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift" "$S/AgentIconSource.swift" "$S/SettingsModel.swift"
# 2.0.1: tools and keys: addresses asked, ids that count, one list.
build tools    tools_main.swift    "$S/PublicKeyCheck.swift" "$S/ToolRequests.swift"
# 2.0.1: the one list of login tools, with the real rules from libkai.
[ -f "$ROOT/libkai.a" ] || make -C "$ROOT" libkai.a > /dev/null
build scan     scan_main.swift     -I "$ROOT/app/macos/KaiCore" "$S/PublicKeyCheck.swift" "$S/ToolRequests.swift" "$S/ToolScan.swift" "$ROOT/libkai.a"
wait

# Any compile failure fails the suite, as before (its log is shown).
for n in reach cards notify activity cardtext ask now v051 storage v053 storage2 sessions cov preview3 update tools scan; do
    cat "$OUT/$n/build.log"
    [ "$(cat "$OUT/$n/build.rc")" = 0 ] || { echo "  FAIL $n: swiftc failed"; exit 1; }
done

rc=0
"$OUT/reach/run" || rc=1
# The card snapshots stay in KAI_CARD_SNAPSHOTS when set.
"$OUT/cards/run" "${KAI_CARD_SNAPSHOTS:-$OUT/cards}" || rc=1
"$OUT/notify/run" || rc=1
"$OUT/activity/run" || rc=1
"$OUT/cardtext/run" || rc=1
"$OUT/ask/run" || rc=1
"$OUT/now/run" || rc=1
"$OUT/v051/run" "$ROOT/app/macos/Sources/Assets.xcassets" || rc=1
"$OUT/storage/run" || rc=1
"$OUT/v053/run" || rc=1
"$OUT/storage2/run" || rc=1
"$OUT/preview3/run" || rc=1
"$OUT/update/run" || rc=1
"$OUT/tools/run" || rc=1
"$OUT/scan/run" || rc=1
# app and CLI can't drift apart: decode the built kai's snapshot
if [ -x "$ROOT/kai" ]; then
    SO="$OUT/snap"
    mkdir -p "$SO/home/.kai"
    KAI_HOME="$SO/home/.kai" "$ROOT/kai" snapshot --json > "$SO/snap.json" || { echo "  FAIL kai snapshot --json"; rc=1; }
    "$OUT/sessions/run" "$SO/snap.json" || rc=1
    "$OUT/cov/run" || rc=1
else
    echo "  FAIL no ./kai to decode (build it first)"; rc=1
fi
# Kai's sounds: every cue KaiSound.swift names ships in kai-sfx/ (the app
# bundles that folder's .wav files as top-level resources).
for cue in $(sed -n 's/.*case [a-zA-Z]* = "\(kai-[a-z-]*\)".*/\1/p' "$S/KaiSound.swift"); do
    if [ -s "$ROOT/kai-sfx/$cue.wav" ]; then echo "  ok   sound $cue.wav ships"; else echo "  FAIL sound $cue.wav missing"; rc=1; fi
done
exit $rc
