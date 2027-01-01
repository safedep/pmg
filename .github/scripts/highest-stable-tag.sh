#!/usr/bin/env bash
# Prints the highest stable tag (vX.Y.Z) of GITHUB_REPOSITORY. It reads the
# tags from the API, so a re-run of an old release sees the newer releases.
# The release workflow moves the major tag of the Action and the latest image
# tag only to this tag. Needs GH_TOKEN.
set -euo pipefail
gh api --paginate "repos/${GITHUB_REPOSITORY}/git/matching-refs/tags/v" --jq '.[].ref | ltrimstr("refs/tags/")' \
  | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
