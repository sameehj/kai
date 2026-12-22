#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# Pure app-model tests (no UI, no KaiCore): compiled with swiftc from the app's
# Foundation-only files. Skipped where there is no swiftc (Linux CI).
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
command -v swiftc >/dev/null 2>&1 || { echo "app tests: skipped (no swiftc)"; exit 0; }
OUT="$(mktemp -d)"
S="$ROOT/app/macos/Sources/KaiBar"
cp "$ROOT/tests/app/reach_main.swift" "$OUT/main.swift"
swiftc -O -o "$OUT/reach" "$S/AuditLog.swift" "$S/Reach.swift" "$OUT/main.swift" || exit 1
"$OUT/reach"; rc=$?
# Decision-card buttons at the popover's width (SwiftUI, offscreen). The
# snapshots stay in KAI_CARD_SNAPSHOTS when set.
mkdir -p "$OUT/cards"
cp "$ROOT/tests/app/cards_main.swift" "$OUT/cards/main.swift"
swiftc -O -o "$OUT/cards/run" "$S/Theme.swift" "$S/Info.swift" "$S/CardActions.swift" "$OUT/cards/main.swift" || exit 1
"$OUT/cards/run" "${KAI_CARD_SNAPSHOTS:-$OUT/cards}" || rc=1
# Notifications: one per waiting card per agent and host (NotifyPlan.swift).
mkdir -p "$OUT/notify"
cp "$ROOT/tests/app/notify_main.swift" "$OUT/notify/main.swift"
swiftc -O -o "$OUT/notify/run" "$S/NotifyPlan.swift" "$OUT/notify/main.swift" || exit 1
"$OUT/notify/run" || rc=1
# Activity: icons, words, merges, scope and duration (ActivityRules.swift).
mkdir -p "$OUT/activity"
cp "$ROOT/tests/app/activity_main.swift" "$OUT/activity/main.swift"
swiftc -O -o "$OUT/activity/run" "$S/AuditLog.swift" "$S/ActivityRules.swift" "$OUT/activity/main.swift" || exit 1
"$OUT/activity/run" || rc=1
# Needs-you cards in plain words, the copy brief (CardText.swift).
mkdir -p "$OUT/cardtext"
cp "$ROOT/tests/app/cardtext_main.swift" "$OUT/cardtext/main.swift"
swiftc -O -o "$OUT/cardtext/run" "$S/AuditLog.swift" "$S/ActivityFeed.swift" "$S/AskPhraser.swift" "$S/AskEngine.swift" "$S/AutoConnect.swift" \
    "$S/Sessions.swift" "$S/NowModel.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift" "$S/FirstAnswer.swift" "$OUT/cardtext/main.swift" || exit 1
"$OUT/cardtext/run" || rc=1
# 0.4 Ask Kai and Activity: intents, answers from records, one entry per stop.
mkdir -p "$OUT/ask"
cp "$ROOT/tests/app/ask_main.swift" "$OUT/ask/main.swift"
swiftc -O -o "$OUT/ask/run" "$S/AuditLog.swift" "$S/ActivityFeed.swift" "$S/AskPhraser.swift" "$S/AskEngine.swift" "$S/AutoConnect.swift" \
    "$S/Sessions.swift" "$S/NowModel.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$OUT/ask/main.swift" || exit 1
"$OUT/ask/run" || rc=1
# 0.5 Now, Activity timeline, model chip, icon fallback, footer, deep links.
mkdir -p "$OUT/now"
cp "$ROOT/tests/app/now_main.swift" "$OUT/now/main.swift"
swiftc -O -o "$OUT/now/run" "$S/AuditLog.swift" "$S/ActivityFeed.swift" "$S/AskPhraser.swift" "$S/AskEngine.swift" \
    "$S/AutoConnect.swift" "$S/Sessions.swift" "$S/NowModel.swift" "$S/ModelChip.swift" "$S/Routes.swift" \
    "$S/AgentIconSource.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$OUT/now/main.swift" || exit 1
"$OUT/now/run" || rc=1
# 0.5.1: who stopped it, card = Activity counts, Internet words, Blocked sites, paths, logos.
mkdir -p "$OUT/v051"
cp "$ROOT/tests/app/v051_main.swift" "$OUT/v051/main.swift"
swiftc -O -o "$OUT/v051/run" "$S/AuditLog.swift" "$S/ActivityFeed.swift" "$S/AskPhraser.swift" "$S/AskEngine.swift" \
    "$S/AutoConnect.swift" "$S/Sessions.swift" "$S/NowModel.swift" "$S/AgentIconSource.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" \
    "$OUT/v051/main.swift" || exit 1
"$OUT/v051/run" "$ROOT/app/macos/Sources/Assets.xcassets" || rc=1
# 2.0 Storage Wall slice: readiness rows and header for the Repair panel.
mkdir -p "$OUT/storage"
cp "$ROOT/tests/app/storage_main.swift" "$OUT/storage/main.swift"
swiftc -O -o "$OUT/storage/run" "$S/StorageReadiness.swift" "$OUT/storage/main.swift" || exit 1
"$OUT/storage/run" || rc=1
# 0.5.3: copied text, stop reasons, true session state, first answers.
mkdir -p "$OUT/v053"
cp "$ROOT/tests/app/v053_main.swift" "$OUT/v053/main.swift"
swiftc -O -o "$OUT/v053/run" "$S/AuditLog.swift" "$S/ActivityFeed.swift" "$S/AskPhraser.swift" "$S/AskEngine.swift" "$S/AutoConnect.swift" \
    "$S/Sessions.swift" "$S/NowModel.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift" "$S/FirstAnswer.swift" "$OUT/v053/main.swift" || exit 1
"$OUT/v053/run" || rc=1
# 2.0.0-preview.1 Storage Wall: readiness header, storage stop reasons, the
# tool-use line in Ask's first answer, protected-group list parsing.
mkdir -p "$OUT/storage2"
cp "$ROOT/tests/app/storage2_main.swift" "$OUT/storage2/main.swift"
swiftc -O -o "$OUT/storage2/run" "$S/AuditLog.swift" "$S/ActivityFeed.swift" "$S/AskPhraser.swift" "$S/AskEngine.swift" "$S/AutoConnect.swift" \
    "$S/Sessions.swift" "$S/NowModel.swift" "$S/KaiWords.swift" "$S/StorageGroups.swift" "$S/CardText.swift" "$S/FirstAnswer.swift" \
    "$S/StorageReadiness.swift" "$S/LifecycleText.swift" "$OUT/storage2/main.swift" || exit 1
"$OUT/storage2/run" || rc=1
rm -rf "$OUT"
# The app decodes the built kai's real `kai snapshot --json` with its own
# types, so app and CLI can't drift apart.
if [ -x "$ROOT/kai" ]; then
    SO="$(mktemp -d)"
    mkdir -p "$SO/home/.kai"
    KAI_HOME="$SO/home/.kai" "$ROOT/kai" snapshot --json > "$SO/snap.json" || { echo "  FAIL kai snapshot --json"; rc=1; }
    cp "$ROOT/tests/app/sessions_main.swift" "$SO/main.swift"
    swiftc -O -o "$SO/run" "$S/Sessions.swift" "$SO/main.swift" || exit 1
    "$SO/run" "$SO/snap.json" || rc=1
    cp "$ROOT/tests/app/coverage_main.swift" "$SO/cov.swift"
    mkdir -p "$SO/cov" && cp "$SO/cov.swift" "$SO/cov/main.swift"
    swiftc -O -o "$SO/cov/run" "$S/Sessions.swift" "$S/LiveCoverage.swift" "$SO/cov/main.swift" || exit 1
    "$SO/cov/run" || rc=1
    rm -rf "$SO"
else
    echo "  FAIL no ./kai to decode (build it first)"; rc=1
fi
# Kai's sounds: every cue KaiSound.swift names ships in kai-sfx/ (the app
# bundles that folder's .wav files as top-level resources).
for cue in $(sed -n 's/.*case [a-zA-Z]* = "\(kai-[a-z-]*\)".*/\1/p' "$S/KaiSound.swift"); do
    if [ -s "$ROOT/kai-sfx/$cue.wav" ]; then echo "  ok   sound $cue.wav ships"; else echo "  FAIL sound $cue.wav missing"; rc=1; fi
done
exit $rc
