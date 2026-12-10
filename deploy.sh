#!/bin/sh
# Publishes a release. It tags the current commit and pushes the tag; the
# release workflow (.github/workflows/release.yml) then builds the packages and
# creates the GitHub release that install.sh downloads.
#
#   ./deploy.sh                   # next patch version (v1.2.3 -> v1.2.4)
#   ./deploy.sh v2.0.0            # explicit version
#   ./deploy.sh [vX.Y.Z] --yes    # no confirmation prompt
#
# Without a version, the latest vX.Y.Z tag is found and its patch number is
# increased. If there are no release tags yet, v0.1.0 is used.
#
# Checks before tagging: the version format, branch main, a clean working tree,
# HEAD equal to origin/main, the tag not existing yet, and go test passing.
set -eu

fail() {
  echo "error: $*" >&2
  exit 1
}

usage() {
  echo "usage: $0 [vX.Y.Z] [--yes]" >&2
  exit 1
}

version=""
confirm=yes
for arg in "$@"; do
  case "$arg" in
    --yes) confirm=no ;;
    v*) [ -z "$version" ] || usage; version="$arg" ;;
    *) usage ;;
  esac
done

cd "$(dirname "$0")"
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail "not a git repository"

if [ -z "$version" ]; then
  latest=$(git tag -l 'v[0-9]*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1 || true)
  if [ -z "$latest" ]; then
    version=v0.1.0
  else
    major=${latest%%.*}
    rest=${latest#*.}
    minor=${rest%%.*}
    patch=${rest#*.}
    version="$major.$minor.$((patch + 1))"
  fi
  echo "No version given; latest is ${latest:-none}, using $version."
fi

echo "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' ||
  fail "version must look like v1.2.3 (a suffix such as -rc1 is allowed)"

branch=$(git rev-parse --abbrev-ref HEAD)
[ "$branch" = main ] || fail "release from main (current branch: $branch)"

# Untracked files are not part of the commit that gets tagged, so they are ignored.
[ -z "$(git status --porcelain --untracked-files=no)" ] || fail "working tree has uncommitted changes"

echo "Fetching origin..."
git fetch --quiet origin
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] ||
  fail "HEAD is not origin/main; push or pull first"

git rev-parse -q --verify "refs/tags/$version" >/dev/null && fail "tag $version already exists locally"
if git ls-remote --tags origin "refs/tags/$version" | grep -q .; then
  fail "tag $version already exists on origin"
fi

echo "Running tests..."
go test -race -count=1 ./...

commit=$(git rev-parse --short HEAD)
echo
echo "Release $version from main at $commit"
git log --oneline -1
echo

if [ "$confirm" = yes ]; then
  printf 'Create and push tag %s? [y/N] ' "$version"
  read -r reply
  case "$reply" in
    y | Y | yes | YES) ;;
    *) echo "Cancelled."; exit 1 ;;
  esac
fi

git tag -a "$version" -m "Release $version"
git push origin "$version"

echo
echo "Tag $version pushed. The release workflow will publish it:"
echo "  https://github.com/juliotorresmoreno/doppler/actions"
