#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# The package's preinstall: which version may go over which.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; T="$(mktemp -d)"; fails=0
t() {   # installed new allowed(0)/refused(1)
    sed "s/@VERSION@/$2/" "$ROOT/scripts/release/preinstall" > "$T/pre"
    printf '#!/bin/sh\necho "kai %s (release build)"\n' "$1" > "$T/kai"; chmod +x "$T/kai"
    KAI_PREINSTALL_BIN="$T/kai" sh "$T/pre" 2>/dev/null; rc=$?
    [ $rc -eq "$3" ] && echo "  ok   $2 over $1: $([ "$3" = 0 ] && echo allowed || echo refused)" || { echo "  FAIL $2 over $1: rc $rc"; fails=$((fails+1)); }
}
t 2.0.0-preview.5 2.0.0 0; t 2.0.0 2.0.0-preview.5 1; t 2.0.0 2.0.0 0; t 2.0.0 2.0.1 0; t 2.0.1 2.0.0 1
t 0.5.2-preview.1 2.0.0 0; t 2.0.0 2.1.0-preview.1 0; t 2.0.0-preview.10 2.0.0-preview.9 1; t 2.10.0 2.9.0 1; t "" 2.0.0 0
rm -rf "$T"; [ $fails -eq 0 ]
