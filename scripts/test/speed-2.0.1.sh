#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# How much slower is a clean build with Kai on? Run it in YOUR OWN Terminal, on
# a large C project you already have. It cleans and builds that project.
#
#   bash scripts/test/speed-2.0.1.sh <project folder> "<clean command>" "<build command>"
#   e.g.  ... ~/src/openssl "make clean" "make -j8"
#
# Each way is built twice: as an agent's build with Kai on, then with Files
# off. You switch Files off and on in Kai's Settings when it asks. "As an
# agent": the build carries an agent's name tag (QWEN_CODE=1), so Kai checks it
# as it checks an agent's, and Activity may show it as Qwen Code.
set -eu
[ $# -eq 3 ] && [ -d "$1" ] || { sed -n '4,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
DIR="$1" CLEAN="$2" BUILD="$3"
OUT="$(cd "$(dirname "$0")/../.." && pwd)/build/speed"; mkdir -p "$OUT"
EXT=io.github.sameehj.kai.storage
cpu() {   # seconds of CPU the Files extension has used, 0 when it isn't running
    ps -axo time=,comm= | awk -v e="$EXT" 'index($0, e) { n = split($1, t, ":"); s = 0; for (i = 1; i <= n; i++) s = s * 60 + t[i]; r += s } END { printf "%.1f", r }'
}
now() { python3 -I -c 'import time; print(f"{time.time():.2f}")'; }
one() {   # one <name>: a clean build; prints seconds and Kai's CPU seconds
    ( cd "$DIR" && sh -c "$CLEAN" ) > "$OUT/$1.log" 2>&1 || true
    c0=$(cpu) t0=$(now)
    ( cd "$DIR" && QWEN_CODE=1 sh -c "$BUILD" ) >> "$OUT/$1.log" 2>&1 || { echo "The build failed: $OUT/$1.log" >&2; exit 1; }
    t1=$(now) c1=$(cpu)
    awk -v a="$t0" -v b="$t1" -v c="$c0" -v d="$c1" 'BEGIN { printf "%.1f %.1f\n", b - a, d - c }'
}
pgrep -qf "$EXT" || { echo "Files protection isn't running. Turn it on in Kai first."; exit 1; }
echo "A first build, not counted (fills the disk cache) ..."; one warm >/dev/null
echo "Kai on, twice ...";  a=$(one on1);  echo "  $a"; b=$(one on2);  echo "  $b"
printf 'Now turn Files OFF in Kai (Settings, Files), then press Return. '; read -r _
echo "Files off, twice ..."; c=$(one off1); echo "  $c"; d=$(one off2); echo "  $d"
printf 'Now turn Files back ON in Kai, then press Return. '; read -r _
sleep 5
if pgrep -qf "$EXT"; then echo "Files is running again."; else echo "FILES IS STILL OFF. Turn it on now."; fi
printf '%s\n%s\n%s\n%s\n' "$a" "$b" "$c" "$d" | awk '
    { t[NR] = $1; k[NR] = $2 }
    END { on = (t[1] + t[2]) / 2; off = (t[3] + t[4]) / 2; p = (on - off) * 100 / off
          printf "\nKai on:    %.1f s (%.1f, %.1f)\nFiles off: %.1f s (%.1f, %.1f)\nSlower by: %.1f%%\nKai used %.1f s of CPU per build (%.0f%% of one core)\n",
                 on, t[1], t[2], off, t[3], t[4], p, (k[1] + k[2]) / 2, (k[1] + k[2]) * 50 / on
          print (p <= 10 ? "PASS: 10% or less" : p <= 25 ? "OVER 10%: one fix, or a known limit" : "OVER 25%: do not publish") }' | tee "$OUT/result.txt"
echo "Saved: $OUT/result.txt"
