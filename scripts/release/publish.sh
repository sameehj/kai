#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
#
# Publish the candidate that passed the smoke check: that exact file, not a new
# build. For the owner's own Terminal, when an agent can't run `gh`:
#
#   bash scripts/release/publish.sh pr        # push the branch and open the PR
#   bash scripts/release/publish.sh merge     # when release-gate is green: merge it
#   bash scripts/release/publish.sh release   # tag, publish, download again and check
#   bash scripts/release/publish.sh note-2.0.0   # "please update" on the 2.0.0 page
#
# It never pushes to master, never bypasses a branch rule and never replaces a
# published file.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^#define KAI_VERSION "\(.*\)"/\1/p' include/kai.h)"
C="$ROOT/build/candidate"
PKG="$C/Kai-$VERSION.pkg"
TITLE="Kai $VERSION: stricter tool identity, fewer wrong stops"
NOTES="docs/release/$VERSION.md"
branch="$(git rev-parse --abbrev-ref HEAD)"
die() { echo "$*"; exit 1; }
[ "$branch" != master ] && [ "$branch" != HEAD ] || die "Run it on the release branch."
tested() {
    [ -f "$PKG" ] && [ -f "$C/COMMIT" ] || die "No candidate in $C. Run scripts/release/candidate.sh first."
    ( cd "$C" && shasum -a 256 -c SHA256SUMS >/dev/null ) || die "The package isn't the one that was built."
    commit="$(cat "$C/COMMIT")"
    git merge-base --is-ancestor "$commit" HEAD || die "The candidate's commit isn't on this branch."
    # after the build only documents may change
    other="$(git diff --name-only "$commit" HEAD -- . ':!docs' ':!*.md' ':!site' | head -n 5)"
    [ -z "$other" ] || die "Code changed after the candidate was built: $other. Build and check a new one."
    grep -qx pass "$C/LIVE-CHECK" 2>/dev/null || die "The smoke check hasn't passed (scripts/test/smoke-2.0.1.sh)."
}

case "${1:-}" in
pr)
    tested
    [ -z "$(git status --porcelain)" ] || die "Commit or remove the changes first."
    [ -f "$NOTES" ] || die "No $NOTES."
    git push -u origin "$branch"
    b="$(mktemp)"; trap 'rm -f "$b"' EXIT
    { sed '/^<!--/d; /^# /d' "$NOTES"; printf '\n🤖 Generated with [Claude Code](https://claude.com/claude-code)\n'; } > "$b"
    gh pr create --base master --head "$branch" --title "$TITLE" --body-file "$b"
    ;;
merge)
    tested
    gh pr checks "$branch" --required || die "release-gate isn't green yet."
    gh pr merge "$branch" --merge
    ;;
release)
    tested
    git fetch -q origin master
    git merge-base --is-ancestor "$commit" origin/master || die "The candidate's commit isn't on master yet. Merge first."
    m="$(git rev-parse origin/master)"
    ok="$(gh api "repos/{owner}/{repo}/commits/$m/check-runs?per_page=100" \
        --jq '[.check_runs[] | select(.app.slug=="github-actions" and .name=="release-gate" and .conclusion=="success")] | length')"
    [ "${ok:-0}" -gt 0 ] || die "release-gate hasn't passed on master ($m) yet."
    pkgutil --check-signature "$PKG" | grep -q "Developer ID Installer" || die "The package isn't signed."
    xcrun stapler validate "$PKG" >/dev/null || die "The package isn't notarized."
    ! gh release view "v$VERSION" >/dev/null 2>&1 || die "v$VERSION is already published."
    if git rev-parse -q --verify "refs/tags/v$VERSION" >/dev/null; then
        [ "$(git rev-parse "v$VERSION^{commit}")" = "$commit" ] || die "v$VERSION is another commit."
    else git tag "v$VERSION" "$commit"; fi
    git push origin "refs/tags/v$VERSION"
    gh release create "v$VERSION" --verify-tag --latest --title "Kai $VERSION" --notes-file "$NOTES" "$PKG" "$C/SHA256SUMS"
    echo "== download it again and check"
    d="$(mktemp -d)"
    gh release download "v$VERSION" --dir "$d"
    ( cd "$d" && shasum -a 256 -c SHA256SUMS ) || die "The published file differs: $d"
    pkgutil --check-signature "$d/Kai-$VERSION.pkg" | sed -n 2,3p
    xcrun stapler validate "$d/Kai-$VERSION.pkg"
    spctl --assess --type install -vv "$d/Kai-$VERSION.pkg"
    rm -rf "$d"
    gh release view "v$VERSION" --json url,isPrerelease --jq '"published: \(.url) (pre-release: \(.isPrerelease))"'
    ;;
note-2.0.0)
    gh release view "v$VERSION" >/dev/null 2>&1 || die "Publish $VERSION first."
    b="$(mktemp)"; trap 'rm -f "$b"' EXIT
    line="**Please update to $VERSION. It includes security fixes.**"
    gh release view v2.0.0 --json body --jq .body > "$b.old"
    if grep -qF "$line" "$b.old"; then echo "The 2.0.0 page already says it."; else
        { printf '%s\n\n' "$line"; cat "$b.old"; } > "$b"; gh release edit v2.0.0 --notes-file "$b"; fi
    rm -f "$b.old"
    ;;
*) sed -n '4,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
