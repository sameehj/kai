#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# The signed, notarized candidate, in one command. Run it in YOUR OWN Terminal:
#
#   bash scripts/release/candidate.sh
#
# It finds the Developer ID certificates, the three provisioning profiles and
# the notary profile on this Mac, builds from the current commit, and prints
# where the package is. It prints names and paths only, never a key or a
# password. It installs nothing, tags nothing and pushes nothing.
# Any value it finds can be set by hand: KAI_TEAM, KAI_DEVID_APP,
# KAI_DEVID_INSTALLER, KAI_APP_PROFILE, KAI_EXT_PROFILE, KAI_STORAGE_PROFILE,
# KAI_NOTARY_PROFILE. More folders to look for profiles in: arguments.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^#define KAI_VERSION "\(.*\)"/\1/p' include/kai.h)"
export KAI_TEAM="${KAI_TEAM:-KD446VDTM2}"
bad=0
need() { echo "  MISSING  $1"; bad=1; }

echo "== Kai $VERSION candidate, commit $(git rev-parse --short=12 HEAD)"
[ -z "$(git status --porcelain)" ] || { echo "The folder has changes that aren't committed:"; git status --short; exit 2; }
for t in xcodebuild xcodegen xcrun codesign lipo pkgbuild productbuild; do
    command -v "$t" >/dev/null || need "$t (a build tool)"
done

echo "== certificates"
cert() {   # cert <kind>: the full name of this team's newest valid one
    security find-identity -v 2>/dev/null | sed -n "s/.*\"\($1: .*($KAI_TEAM)\)\".*/\1/p" | sort -u | head -n 1
}
[ -n "${KAI_DEVID_APP:-}" ] || KAI_DEVID_APP="$(cert 'Developer ID Application')"
[ -n "${KAI_DEVID_INSTALLER:-}" ] || KAI_DEVID_INSTALLER="$(cert 'Developer ID Installer')"
if [ -n "$KAI_DEVID_APP" ]; then echo "  found    $KAI_DEVID_APP"; else need "a Developer ID Application certificate for $KAI_TEAM"; fi
if [ -n "$KAI_DEVID_INSTALLER" ]; then echo "  found    $KAI_DEVID_INSTALLER"; else need "a Developer ID Installer certificate for $KAI_TEAM"; fi

echo "== provisioning profiles"
MAIN="$(cd "$(git rev-parse --git-common-dir)/.." && pwd)"
LIST="$(mktemp)"
trap 'rm -f "$LIST" "$LIST.plist"' EXIT
for d in "$@" "$HOME/Library/MobileDevice/Provisioning Profiles" \
         "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles" \
         "$ROOT" "$MAIN" "$MAIN/.." "$HOME/Downloads" "$HOME/Desktop" "$HOME/Documents"; do
    [ -d "$d" ] && find "$d" -maxdepth 2 -name '*.provisionprofile' -print 2>/dev/null
done | sort -u > "$LIST"
# profile <bundle id>: the Developer ID profile for it that expires last
profile() {
    best="" bestx=""
    while IFS= read -r f; do
        security cms -D -i "$f" > "$LIST.plist" 2>/dev/null || continue
        pb() { /usr/libexec/PlistBuddy -c "Print $1" "$LIST.plist" 2>/dev/null; }
        id="$(pb ':Entitlements:com.apple.application-identifier' || pb ':Entitlements:application-identifier' || true)"
        [ "$id" = "$KAI_TEAM.$1" ] || continue
        [ "$(pb ':ProvisionsAllDevices' || true)" = "true" ] || continue   # Developer ID, not a development one
        x="$(plutil -extract ExpirationDate raw "$LIST.plist" 2>/dev/null || true)"
        [[ "$x" > "$(date -u +%Y-%m-%dT%H:%M:%SZ)" ]] || continue
        if [ -z "$best" ] || [[ "$x" > "$bestx" ]]; then best="$f" bestx="$x"; fi
    done < "$LIST"
    printf '%s' "$best"
}
pick() {   # pick <variable> <bundle id>
    v="${!1:-}"
    [ -n "$v" ] || v="$(profile "$2")"
    if [ -n "$v" ] && [ -f "$v" ]; then export "$1=$v"; echo "  found    $2: $v"; else need "a Developer ID provisioning profile for $2"; fi
}
pick KAI_APP_PROFILE io.github.sameehj.kai
pick KAI_EXT_PROFILE io.github.sameehj.kai.network
pick KAI_STORAGE_PROFILE io.github.sameehj.kai.storage

echo "== notary profile"
np=""
for n in "${KAI_NOTARY_PROFILE:-}" kai-notary kai notary notarytool "$KAI_TEAM"; do
    [ -n "$n" ] || continue
    if xcrun notarytool history --keychain-profile "$n" >/dev/null 2>&1; then np="$n"; break; fi
done
if [ -n "$np" ]; then echo "  found    $np"; else need "a notary profile (or no internet). Name it with KAI_NOTARY_PROFILE=..., or make one: xcrun notarytool store-credentials kai-notary"; fi

[ $bad -eq 0 ] || { echo; echo "Nothing was built. Fix what is missing and run it again."; exit 2; }
export KAI_DEVID_APP KAI_DEVID_INSTALLER KAI_NOTARY_PROFILE="$np"

echo "== build, sign, notarize (Apple's part can take a while)"
LOG="$ROOT/build/candidate.log"
mkdir -p "$ROOT/build"
if ! sh scripts/release/build-preview-pkg.sh "$VERSION" --candidate > "$LOG" 2>&1; then
    tail -n 25 "$LOG"; echo; echo "The candidate wasn't built. The whole log: $LOG"; exit 1
fi
OUT="$ROOT/build/candidate"
rm -rf "$OUT"; mkdir -p "$OUT"
cp "build/release/Kai-$VERSION.pkg" build/release/SHA256SUMS build/release/BUILDINFO.txt "$OUT/"
git rev-parse HEAD > "$OUT/COMMIT"
cat "$OUT/BUILDINFO.txt"
echo; echo "SHA-256: $(cut -d' ' -f1 "$OUT/SHA256SUMS")"
echo; echo "Ready. Restart the Mac once, then install it with:"
echo; echo "  open \"$OUT/Kai-$VERSION.pkg\""
echo; echo "Then the live check: sh scripts/test/owner-checks-2.0.1.sh live"
