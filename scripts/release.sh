#!/usr/bin/env bash
# Cut a signed release: bump the version, commit, SSH-sign the tag and verify it the way servers will.
#   scripts/release.sh 0.2.0            # opens $EDITOR on the release notes
#   scripts/release.sh 0.2.0 --no-edit  # uses the commit subjects since the last release as notes
set -Eeuo pipefail

VERSION="${1:-}"
EDIT=1
[[ "${2:-}" == "--no-edit" ]] && EDIT=0
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: scripts/release.sh X.Y.Z [--no-edit]"; exit 2; }
TAG="v$VERSION"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail() { echo "release: $*" >&2; exit 1; }
[[ -z "$(git status --porcelain)" ]] || fail "the working tree has uncommitted changes"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && fail "$TAG already exists"
grep -qv '^[[:space:]]*\(#\|$\)' deploy/release/allowed_signers || \
  fail "add your release public key to deploy/release/allowed_signers (and commit it) first"
[[ "$(git config gpg.format)" == ssh && -n "$(git config user.signingkey)" ]] || \
  fail "set up SSH signing: git config gpg.format ssh && git config user.signingkey ~/.ssh/sallyport_release.pub"
CURRENT=$(sed -n 's/^__version__ = "\([^"]*\)"$/\1/p' sallyport/__init__.py)
python3 - "$CURRENT" "$VERSION" <<'PY' || fail "$VERSION is not newer than $CURRENT"
import sys
a, b = (tuple(int(x) for x in v.split(".")) for v in sys.argv[1:])
sys.exit(0 if b > a else 1)
PY

if python3 -c 'import pytest' 2>/dev/null; then python3 -m pytest -q tests || fail "tests failed"; fi

PREV=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)
NOTES=$(mktemp)
trap 'rm -f "$NOTES"' EXIT
{ echo "Sallyport $TAG"; echo; git log --no-merges --format='- %s' ${PREV:+"$PREV"..}HEAD; } > "$NOTES"
[[ $EDIT -eq 1 ]] && "${EDITOR:-vi}" "$NOTES"

sed -i "s/^__version__ = \".*\"$/__version__ = \"$VERSION\"/" sallyport/__init__.py
git commit -q -m "Release $TAG" sallyport/__init__.py
git tag -s "$TAG" -F "$NOTES"
python3 -m sallyport.update verify "$TAG" --git-dir "$(git rev-parse --git-dir)" \
  --signers deploy/release/allowed_signers >/dev/null || fail "$TAG does not verify against deploy/release/allowed_signers"

echo "Signed and verified $TAG. Publish it with:"
echo "  git push origin HEAD $TAG"
