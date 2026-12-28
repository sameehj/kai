#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# Kai release package: Kai.app with its network and (2.0) storage system
# extensions (Developer ID signed, notarized, stapled; Step 7) and a Universal (arm64 + x86_64),
# macOS 13+ `kai` CLI, in a signed, notarized and stapled .pkg, plus SHA-256
# checksums. One tagged commit in, one artifact out. Every check is fatal.
#
#   KAI_TEAM=TEAMID \
#   KAI_DEVID_APP="Developer ID Application: Name (TEAMID)" \
#   KAI_DEVID_INSTALLER="Developer ID Installer: Name (TEAMID)" \
#   KAI_APP_PROFILE=Kai_DeveloperID.provisionprofile \
#   KAI_EXT_PROFILE=KaiNetwork_DeveloperID.provisionprofile \
#   KAI_STORAGE_PROFILE=Kai_Storage_Developer_ID.provisionprofile \
#   KAI_NOTARY_PROFILE=kai-notary \
#   make release            # = sh scripts/release/build-preview-pkg.sh <version>
#
# Without the Developer ID identities and a notarytool keychain profile
# (xcrun notarytool store-credentials kai-notary ...) it REFUSES to make a
# release. `--test` makes an unsigned package for local install tests only,
# named *-UNSIGNED-TEST.pkg so it can't be mistaken for a release.
# `--candidate` (scripts/release/candidate.sh) makes the same signed, notarized
# package from a clean commit that isn't tagged or pushed yet. After its live
# check, publish.sh publishes that exact file, once its commit is on master
# with release-gate green.
set -eu
VERSION="${1:?usage: build-preview-pkg.sh <version> [--test|--candidate]}"
MODE="${2:-release}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/build/release"
STAGE="$OUT/stage"
cd "$ROOT"

if [ "$MODE" != "--test" ]; then
    for v in KAI_TEAM KAI_DEVID_APP KAI_DEVID_INSTALLER KAI_APP_PROFILE KAI_EXT_PROFILE KAI_STORAGE_PROFILE KAI_NOTARY_PROFILE; do
        eval "[ -n \"\${$v:-}\" ]" || { echo "release needs $v (see the top of this script), or --test"; exit 2; }
    done
    [ -z "$(git status --porcelain)" ] || { echo "release needs a clean tree (one tagged commit)"; exit 2; }
fi
if [ "$MODE" = "--candidate" ]; then
    echo "candidate: $(git rev-parse HEAD), not tagged, not pushed by this script"
elif [ "$MODE" != "--test" ]; then
    tag="v$VERSION"
    [ "$(git describe --exact-match --tags 2>/dev/null || true)" = "$tag" ] || {
        echo "HEAD must be tagged $tag"; exit 2; }
    # The tag must be master as published, and the required CI job (release-gate)
    # must have passed on it. Other workflows (release.yml, nightly) aren't required.
    git fetch -q origin master --tags || { echo "can't fetch origin to check the tag"; exit 2; }
    head=$(git rev-parse HEAD); tagc=$(git rev-parse "$tag^{commit}"); masterc=$(git rev-parse origin/master)
    [ "$tagc" = "$head" ] && [ "$tagc" = "$masterc" ] || {
        echo "$tag ($tagc) must be origin/master HEAD ($masterc) and checked out"; exit 2; }
    ci=$(gh api "repos/{owner}/{repo}/commits/$tagc/check-runs?per_page=100" \
           --jq '[.check_runs[] | select(.app.slug=="github-actions" and .name=="release-gate")] | "\(length) \([.[] | select(.conclusion!="success")] | length)"' 2>/dev/null) \
        || { echo "can't read CI results for $tagc (gh api)"; exit 2; }
    set -- $ci
    [ "${1:-0}" -gt 0 ] && [ "${2:-1}" -eq 0 ] || {
        echo "CI hasn't passed on $tagc: $ci (check runs, not-passed). Wait for green CI on master."; exit 2; }
    echo "build guard: $tag = origin/master = $tagc, CI passed ($1 check runs)"
fi

grep -q "#define KAI_VERSION \"$VERSION\"" include/kai.h || {
    echo "include/kai.h KAI_VERSION isn't \"$VERSION\""; [ "$MODE" = "--test" ] || exit 2; }

# Kai's program goes in a root-owned folder (Nov 15: /usr/local/bin is often
# the user's, so a kai there can be removed by any program the user runs). The
# launcher runs the real path. /usr/local/bin is NOT in the payload: listing it
# would let the installer apply root:wheel to the user's Homebrew folder.
# Postinstall makes the /usr/local/bin/kai symlink, for the Terminal.
PROG_DIR="Library/Application Support/Kai/bin"
rm -rf "$OUT" && mkdir -p "$STAGE/usr/local/share/kai" "$STAGE/usr/local/libexec" \
                          "$STAGE/$PROG_DIR" "$STAGE/Applications" "$OUT/scripts"
chmod 755 "$STAGE/Library" "$STAGE/Library/Application Support" "$STAGE/Library/Application Support/Kai" "$STAGE/$PROG_DIR"

# notarytool exits 0 for a rejected submission too: require "status: Accepted".
notarize() {
    xcrun notarytool submit "$1" --keychain-profile "$KAI_NOTARY_PROFILE" --wait > "$OUT/notary.log" 2>&1 || true
    cat "$OUT/notary.log"
    grep -q "status: Accepted" "$OUT/notary.log" || { echo "notarization of $(basename "$1") wasn't accepted"; exit 1; }
}

# Kai.app and its network extension (Step 7): built unsigned for the release
# team, then Developer ID signed, checked, notarized, stapled and checked again.
# The app's build compiles src/ (manage.c needs src/kai_commit.h): generate it
# first, so the app's bundled kai names this commit, not a stale header.
make src/kai_commit.h >/dev/null
# 2.0: the storage.yml overlay embeds the storage (Endpoint Security) extension.
( cd app/macos && KAI_APP_ID=io.github.sameehj.kai KAI_TEAM="${KAI_TEAM:-}" xcodegen generate --quiet --spec storage.yml )
# With signing off, Xcode leaves $(TeamIdentifierPrefix) empty, so the
# extension's NEMachServiceName would lose its team prefix: set it here.
# 0.4: the app's one Swift package (llama.cpp's pinned xcframework, checked by
# its checksum) is fetched into a cache outside $OUT, which this script wipes.
# KAI_SPM_CACHE overrides; prefill it with `make app` where a fresh fetch hangs.
SPM_CACHE="${KAI_SPM_CACHE:-$ROOT/build/dd/SourcePackages}"
xcodebuild -project app/macos/Kai.xcodeproj -scheme Kai -configuration Release -derivedDataPath "$OUT/dd" \
    -clonedSourcePackagesDirPath "$SPM_CACHE" \
    DEVELOPMENT_TEAM="${KAI_TEAM:-}" TeamIdentifierPrefix="${KAI_TEAM:+$KAI_TEAM.}" CODE_SIGNING_ALLOWED=NO -quiet build
APP="$STAGE/Applications/Kai.app"
cp -R "$OUT/dd/Build/Products/Release/Kai.app" "$APP"
[ -d "$APP/Contents/Library/SystemExtensions/io.github.sameehj.kai.network.systemextension" ] || {
    echo "Kai.app has no network extension"; exit 1; }
# fail before signing, not after (a --test rehearsal checks it too when KAI_TEAM is set)
if [ "$MODE" != "--test" ] || [ -n "${KAI_TEAM:-}" ]; then
    mach=$(/usr/libexec/PlistBuddy -c "Print :NetworkExtension:NEMachServiceName" \
        "$APP/Contents/Library/SystemExtensions/io.github.sameehj.kai.network.systemextension/Contents/Info.plist")
    case "$mach" in "$KAI_TEAM".*) ;; *) echo "NEMachServiceName '$mach' lacks the team prefix $KAI_TEAM."; exit 1 ;; esac
fi
STO="$APP/Contents/Library/SystemExtensions/io.github.sameehj.kai.storage.systemextension"
[ -d "$STO" ] || { echo "Kai.app has no storage extension"; exit 1; }
# L4: the LaunchAgent that reopens Kai after a crash (not after Quit).
LA="$APP/Contents/Library/LaunchAgents/io.github.sameehj.kai.agent.plist"
/usr/libexec/PlistBuddy -c "Print :KeepAlive:SuccessfulExit" "$LA" 2>/dev/null | grep -q false || {
    echo "Kai.app lacks its LaunchAgent (KeepAlive SuccessfulExit=false)"; exit 1; }
/usr/libexec/PlistBuddy -c "Print :NSEndpointSecurityEarlyBoot" "$STO/Contents/Info.plist" 2>/dev/null | grep -q true || {
    echo "the storage extension's Info.plist lacks NSEndpointSecurityEarlyBoot"; exit 1; }
appv=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")
[ "$appv" = "${VERSION%%-*}" ] || { echo "Kai.app is version $appv, not ${VERSION%%-*} (project.yml MARKETING_VERSION)"; exit 1; }
if [ "$MODE" = "--test" ]; then
    codesign --force --deep --sign - "$APP"   # unsigned test package: ad hoc, the extension won't activate
else
    sh scripts/release/sign-app.sh sign "$APP"
    sh scripts/release/sign-app.sh check "$APP"
    ditto -c -k --keepParent "$APP" "$OUT/Kai-notarize.zip"
    notarize "$OUT/Kai-notarize.zip"
    rm -f "$OUT/Kai-notarize.zip"
    xcrun stapler staple "$APP"
    sh scripts/release/sign-app.sh check "$APP" --notarized
fi

# Universal, macOS 13+ (remove only the objects: `make clean` would also wipe build/)
rm -f src/*.o third_party/cjson/*.o kai libkai.a
make CC="cc -arch arm64 -arch x86_64 -mmacosx-version-min=13.0" kai-release >/dev/null
K=build/kai-release   # a release build: ignores KAI_HOME / KAI_POLICY
lipo -info "$K" | grep -q "x86_64 arm64\|arm64 x86_64" || { echo "kai isn't universal"; exit 1; }
"$K" version | grep -q "(release build)" || { echo "kai isn't a release build"; exit 1; }
"$K" version | grep -q "commit $(git rev-parse --short=12 HEAD)$" || [ "$MODE" = "--test" ] || {
    echo "kai doesn't carry this commit: $("$K" version)"; exit 1; }
install -m 0755 "$K" "$STAGE/$PROG_DIR/kai"
# STEP 2c: the stable hook launcher agents' hooks call (never a build path)
install -m 0755 scripts/release/kai-hook "$STAGE/usr/local/libexec/kai-hook"
grep -q "^K=\"/$PROG_DIR/kai\"$" "$STAGE/usr/local/libexec/kai-hook" || { echo "the launcher doesn't run /$PROG_DIR/kai"; exit 1; }
# 2.0 ".env: use, not see": Claude Code's shell prefix (kai-shell) and the
# filter it runs (kai-mask, a release build: no test-only overrides)
make CC="cc" build/kai-mask-universal >/dev/null
lipo -info build/kai-mask-universal | grep -q "x86_64 arm64\|arm64 x86_64" || { echo "kai-mask isn't universal"; exit 1; }
# the shipped copy has no test override: always the installed kai-mask
sed 's|^M="\${KAI_MASK_BIN:-/usr/local/libexec/kai-mask}"$|M=/usr/local/libexec/kai-mask|' scripts/release/kai-shell \
    > "$STAGE/usr/local/libexec/kai-shell" && chmod 0755 "$STAGE/usr/local/libexec/kai-shell"
grep -q KAI_MASK_BIN "$STAGE/usr/local/libexec/kai-shell" && { echo "kai-shell still honours KAI_MASK_BIN"; exit 1; }
install -m 0755 build/kai-mask-universal "$STAGE/usr/local/libexec/kai-mask"
if [ "$MODE" != "--test" ]; then
    # one clean, tagged commit everywhere: the generated header, the CLI and the
    # kai bundled in Kai.app, with no -dirty suffix; the build left the tree clean
    want="commit $(git rev-parse --short=12 HEAD)"
    grep -q "^#define KAI_COMMIT \"$(git rev-parse --short=12 HEAD)\"$" src/kai_commit.h || {
        echo "src/kai_commit.h doesn't name $(git rev-parse --short=12 HEAD): $(cat src/kai_commit.h)"; exit 1; }
    "$APP/Contents/Resources/kai" version | grep -q "$want$" || {
        echo "the bundled kai in Kai.app doesn't carry this commit: $("$APP/Contents/Resources/kai" version)"; exit 1; }
    [ -z "$(git status --porcelain)" ] || { echo "the tree is dirty after the build:"; git status --porcelain; exit 1; }
fi
{   # traceable build: what this package was built from, and with what (BUILDINFO.txt)
    echo "kai: $("$K" version)"
    echo "app: $(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist") build $(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APP/Contents/Info.plist"), network extension build $(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APP/Contents/Library/SystemExtensions/io.github.sameehj.kai.network.systemextension/Contents/Info.plist"), storage extension build $(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$STO/Contents/Info.plist")"
    echo "commit: $(git rev-parse HEAD)"
    echo "compiler: $(cc --version | head -1)"
    echo "xcode: $(xcodebuild -version 2>/dev/null | tr '\n' ' ')"
    echo "sdk: macOS $(xcrun --show-sdk-version 2>/dev/null)"
    echo "host: macOS $(sw_vers -productVersion)"
    echo "cJSON: v1.7.19 (c859b25) + kai-patches.diff; see THIRD_PARTY.md"
} > "$OUT/BUILDINFO.txt"
[ "$MODE" = "--test" ] || ! grep -q -- "-dirty" "$OUT/BUILDINFO.txt" || { echo "BUILDINFO.txt names a dirty build"; exit 1; }
cp policy/default.policy "$STAGE/usr/local/share/kai/default.policy"

# preinstall: never install an older kai over a newer one (A4)
sed "s/@VERSION@/$VERSION/" scripts/release/preinstall > "$OUT/scripts/preinstall"
grep -q "^new=\"$VERSION\"$" "$OUT/scripts/preinstall" || { echo "preinstall doesn't name $VERSION"; exit 1; }
chmod +x "$OUT/scripts/preinstall"

# postinstall: for the signed-in user, remove an earlier Kai's Chrome helper (no
# dangling browser manifest after an upgrade) and refresh existing agent hooks.
# Console user only; nobody signed in: skipped with a note in the installer log
# (tests/release/run_postinstall_tests.sh).
cp scripts/release/postinstall "$OUT/scripts/postinstall"
chmod +x "$OUT/scripts/postinstall"

ID=io.github.sameehj.kai.preview
# Welcome and readme pages (the Preview 1 contract and the three steps), via a
# distribution file. Both the test and the release package carry them.
RES="$OUT/resources"
mkdir -p "$RES"
cp scripts/release/installer/welcome.html scripts/release/installer/readme.html "$RES/"
[ "$MODE" = "--test" ] || {
    codesign --force --options runtime --timestamp --sign "$KAI_DEVID_APP" "$STAGE/$PROG_DIR/kai"
    codesign --verify --strict "$STAGE/$PROG_DIR/kai"
    # kai-mask's identity is what the storage extension checks (Team ID +
    # exactly this signing id) before letting a command read .env
    codesign --force --options runtime --timestamp --identifier io.github.sameehj.kai.mask \
        --sign "$KAI_DEVID_APP" "$STAGE/usr/local/libexec/kai-mask"
    codesign --verify --strict "$STAGE/usr/local/libexec/kai-mask"
    codesign -dv "$STAGE/usr/local/libexec/kai-mask" 2>&1 | grep -q "^Identifier=io.github.sameehj.kai.mask$" \
        || { echo "kai-mask isn't signed as io.github.sameehj.kai.mask"; exit 1; }
}
COMP="$OUT/component.pkg"
# Kai.app installs to /Applications, always. By default the installer
# "relocates" a bundle to wherever another copy with the same bundle ID
# already is (a build folder, an old download), so /Applications/Kai.app
# never appears (seen Nov 15). Bundles are marked not relocatable.
CPLIST="$OUT/component.plist"
pkgbuild --analyze --root "$STAGE" "$CPLIST" >/dev/null
n=0
while /usr/libexec/PlistBuddy -c "Print :$n:BundleIsRelocatable" "$CPLIST" >/dev/null 2>&1; do
    /usr/libexec/PlistBuddy -c "Set :$n:BundleIsRelocatable false" "$CPLIST"
    n=$((n + 1))
done
[ "$n" -gt 0 ] || { echo "no bundles in the component list"; exit 1; }
! /usr/libexec/PlistBuddy -c Print "$CPLIST" | grep -q "BundleIsRelocatable = true" || { echo "a bundle is still relocatable"; exit 1; }
pkgbuild --root "$STAGE" --component-plist "$CPLIST" --identifier "$ID" --version "$VERSION" --scripts "$OUT/scripts" \
         --ownership recommended --install-location / "$COMP" >/dev/null
for f in "./$PROG_DIR/kai" ./usr/local/libexec/kai-hook; do
    pkgutil --payload-files "$COMP" | grep -qxF "$f" || { echo "the package has no $f"; exit 1; }
done
! pkgutil --payload-files "$COMP" | grep -q "^\./usr/local/bin" || { echo "the payload lists /usr/local/bin"; exit 1; }
DIST="$OUT/distribution.xml"
productbuild --synthesize --package "$COMP" "$DIST" >/dev/null
# add the pages and a title right after the opening tag
awk '{print} /<installer-gui-script/ && !done {print "    <title>Kai</title>"; \
     print "    <welcome file=\"welcome.html\" mime-type=\"text/html\"/>"; \
     print "    <readme file=\"readme.html\" mime-type=\"text/html\"/>"; done=1}' "$DIST" > "$DIST.tmp" && mv "$DIST.tmp" "$DIST"
grep -q 'welcome file="welcome.html"' "$DIST" || { echo "distribution file has no welcome page"; exit 1; }
if [ "$MODE" = "--test" ]; then
    PKG="$OUT/Kai-$VERSION-UNSIGNED-TEST.pkg"
    productbuild --distribution "$DIST" --resources "$RES" --package-path "$OUT" "$PKG" >/dev/null
    rm -f "$COMP"
    echo "UNSIGNED test package (not for release): $PKG"
else
    PKG="$OUT/Kai-$VERSION.pkg"
    productbuild --distribution "$DIST" --resources "$RES" --package-path "$OUT" \
                 --sign "$KAI_DEVID_INSTALLER" --timestamp "$PKG" >/dev/null
    rm -f "$COMP"
    pkgutil --payload-files "$PKG" | grep -q "kai.storage.systemextension" || { echo "the package has no storage extension"; exit 1; }
    pkgutil --check-signature "$PKG" | grep -q "Developer ID Installer" || { echo "package isn't Developer ID Installer signed"; exit 1; }
    notarize "$PKG"
    xcrun stapler staple "$PKG"
    xcrun stapler validate "$PKG"
    spctl --assess --type install -vv "$PKG" 2>&1 | tee "$OUT/spctl.log"
    grep -q "source=Notarized Developer ID" "$OUT/spctl.log" || { echo "spctl didn't accept the package as notarized"; exit 1; }
fi
( cd "$OUT" && shasum -a 256 "$(basename "$PKG")" > "$(basename "$PKG").sha256" && cp "$(basename "$PKG").sha256" SHA256SUMS )
cat "$OUT/$(basename "$PKG").sha256"
[ "$MODE" != "release" ] || \
    echo "next: gh release create v$VERSION $(case "$VERSION" in *-*) echo --prerelease;; *) echo --latest;; esac) \"$PKG\" \"$OUT/SHA256SUMS\""
