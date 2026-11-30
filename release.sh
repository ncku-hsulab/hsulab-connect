#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
version=${1:-}
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || (( $# > 2 )) || [[ ${2:-} != "" && ${2:-} != "--dry-run" ]]; then
  echo "Usage: ./release.sh v1.2.3 [--dry-run]" >&2
  exit 2
fi
[[ -z $(git status --porcelain) ]] || { echo "Commit all changes before releasing." >&2; exit 1; }
[[ $(git remote get-url origin) =~ ncku-hsulab/hsulab-connect(\.git)?$ ]] || { echo "Unexpected origin." >&2; exit 1; }
git fetch origin main --tags
git merge-base --is-ancestor HEAD origin/main || { echo "Push this commit to origin/main first." >&2; exit 1; }
! git rev-parse --verify "refs/tags/$version" >/dev/null 2>&1 || { echo "Version already exists." >&2; exit 1; }
commit=$(git rev-parse HEAD)
# Reuse the latest main push CI for this exact commit; Actions builds release artifacts.
verified=$(gh run list --repo ncku-hsulab/hsulab-connect --workflow ci.yml --branch main --event push \
  --commit "$commit" --limit 1 --json headSha,status,conclusion \
  --jq '.[] | select(.status == "completed" and .conclusion == "success") | .headSha')
[[ "$verified" == "$commit" ]] || { echo "The latest main push CI for $commit must pass before releasing." >&2; exit 1; }
[[ -z $(git status --porcelain) && $(git rev-parse HEAD) == "$commit" ]] || { echo "The checkout changed while checking CI; retry the release." >&2; exit 1; }
if [[ ${2:-} == "--dry-run" ]]; then
  echo "Ready to publish $version at $commit (GitHub CI passed)"
  exit 0
fi
git tag -a "$version" "$commit" -m "Release $version"
git push origin "refs/tags/$version"
# If publication is interrupted, retry only: gh release create <version> --verify-tag --generate-notes
gh release create "$version" --repo ncku-hsulab/hsulab-connect --verify-tag --generate-notes
echo "Release published; follow Actions for image build and production deployment."
