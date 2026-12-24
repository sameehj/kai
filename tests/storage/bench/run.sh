#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# Builds and runs the Files extension's per-event benchmark in a temporary home.
#   sh tests/storage/bench/run.sh [seconds per case] [agent|other|fork]
set -eu
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"; cd "$ROOT"
W="${KAI_BENCH_DIR:-$(mktemp -d)}"; mkdir -p "$W/obj" "$W/home"
SRC="$(sed -n '/^  libkai:/,/^  KaiNetwork:/p' app/macos/project.yml | sed -n 's|^ *- path: ../../||p')"
for f in $SRC; do
    clang -c -O2 -g -std=c11 -Iinclude -Ithird_party/cjson -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE -DKAI_RELEASE=1 "$f" -o "$W/obj/$(basename "$f" .c).o" &
done; wait
swiftc -O -g -DKAI_BENCH -DKAI_STORAGE_ENFORCE -I app/macos/KaiCore -Xcc -Iinclude app/macos/Storage/StorageClient.swift \
    tests/storage/bench/main.swift "$W"/obj/*.o -lEndpointSecurity -lbsm -framework Security -framework SystemConfiguration -o "$W/bench"
HOME="$W/home" "$W/bench" "$@"
