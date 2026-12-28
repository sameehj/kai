#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# 2.0.1, by hand (needs the network): no question for a public project's keys.
#   sh tests/app/run_public_project_tests.sh <clone> [<clone>...] <small clone>
# The clones are fresh ones; the last one is changed by the test.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
[ $# -gt 0 ] || { sed -n 3,6p "$0"; exit 2; }
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
S="$ROOT/app/macos/Sources/KaiBar"
[ -f "$ROOT/libkai.a" ] || make -C "$ROOT" libkai.a > /dev/null
cp "$ROOT/tests/app/public_main.swift" "$OUT/main.swift"
swiftc -O -o "$OUT/run" -I "$ROOT/app/macos/KaiCore" "$S/PublicKeyCheck.swift" "$S/ToolRequests.swift" "$S/ToolScan.swift" "$OUT/main.swift" "$ROOT/libkai.a"
"$OUT/run" "$@"
