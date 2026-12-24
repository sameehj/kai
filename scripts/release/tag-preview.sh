#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# Tag a release only after rehearsing its package on this Mac, so packaging
# bugs show up in minutes, not after CI and a signed build (Dec 22: a stale
# build step dropped the LaunchAgent and was found only at release).
#
#   sh scripts/release/tag-preview.sh <version> [--move]
#
#  1. HEAD must be origin/master, with a clean tree.
#  2. build-preview-pkg.sh <version> --test with KAI_TEAM set (every package
#     check, including the extension's team prefix; unsigned, nothing leaves
#     this Mac).
#  3. With KAI_DEVID_APP and the KAI_*_PROFILE variables set: sign-app.sh sign
#     and check on a copy of the rehearsed app (needs the Keychain).
#  4. Tag v<version> and push the tag. --move moves a tag whose release isn't
#     published yet; a published release's tag is never moved.
# Then wait for release-gate on the tag and run build-preview-pkg.sh <version>
# from a clean checkout of it.
set -eu
VERSION="${1:?usage: tag-preview.sh <version> [--move]}"
MOVE="${2:-}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
tag="v$VERSION"

[ -z "$(git status --porcelain)" ] || { echo "tag-preview: the tree isn't clean"; exit 2; }
git fetch -q origin master --tags || { echo "tag-preview: can't fetch origin"; exit 2; }
head=$(git rev-parse HEAD)
[ "$head" = "$(git rev-parse origin/master)" ] || { echo "tag-preview: HEAD isn't origin/master"; exit 2; }
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    [ "$MOVE" = "--move" ] || { echo "tag-preview: $tag exists (--move to move an unpublished one)"; exit 2; }
    if gh release view "$tag" >/dev/null 2>&1; then
        echo "tag-preview: $tag is published; its tag isn't moved"; exit 2
    fi
fi

echo "== rehearsal: build-preview-pkg.sh $VERSION --test"
start=$(date +%s)
KAI_TEAM="${KAI_TEAM:-KD446VDTM2}" sh scripts/release/build-preview-pkg.sh "$VERSION" --test
APP="$ROOT/build/release/stage/Applications/Kai.app"

if [ -n "${KAI_DEVID_APP:-}" ] && [ -n "${KAI_APP_PROFILE:-}" ] && [ -n "${KAI_EXT_PROFILE:-}" ] && [ -n "${KAI_STORAGE_PROFILE:-}" ]; then
    echo "== rehearsal: sign-app.sh sign + check (a copy)"
    W="$(mktemp -d)"
    ditto "$APP" "$W/Kai.app"
    KAI_TEAM="${KAI_TEAM:-KD446VDTM2}" sh scripts/release/sign-app.sh sign "$W/Kai.app" >/dev/null
    KAI_TEAM="${KAI_TEAM:-KD446VDTM2}" sh scripts/release/sign-app.sh check "$W/Kai.app" || { rm -rf "$W"; exit 1; }
    rm -rf "$W"
else
    echo "== rehearsal: signing skipped (set KAI_DEVID_APP and KAI_APP/EXT/STORAGE_PROFILE to rehearse it)"
fi
[ "$(git rev-parse HEAD)" = "$head" ] && [ -z "$(git status --porcelain)" ] || {
    echo "tag-preview: the rehearsal changed the tree or HEAD"; exit 1; }
echo "== rehearsal passed in $(( $(date +%s) - start )) s"

if [ "$MOVE" = "--move" ]; then
    git tag -f "$tag" "$head"; git push -f origin "refs/tags/$tag"
else
    git tag "$tag" "$head"; git push origin "refs/tags/$tag"
fi
echo "tagged $tag at $head. Next: wait for release-gate on it, then build-preview-pkg.sh $VERSION from a clean checkout."
