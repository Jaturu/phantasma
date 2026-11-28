#!/usr/bin/env bash
# Starts e2e for the newest release when the newest UniFi OS Server image is untested.
# Usage: scripts/check-unifi-image.sh [image repository, default jaturu/unifi-os-server]
set -euo pipefail
REPO=${1:-jaturu/unifi-os-server}
SEMVER='^[0-9]+\.[0-9]+\.[0-9]+$'
PULL=$(curl -fsSL "https://ghcr.io/token?scope=repository:$REPO:pull" | jq -r .token)
UOS=$(curl -fsSL -H "Authorization: Bearer $PULL" "https://ghcr.io/v2/$REPO/tags/list?n=1000" |
  jq -r '.tags[]' | grep -E "$SEMVER" | sort -V | tail -1)
REL=$(git ls-remote --tags --refs origin 'v*' | sed 's|.*refs/tags/v||' | grep -E "$SEMVER" | sort -V | tail -1)
[[ $UOS =~ $SEMVER && $REL =~ $SEMVER ]] || { echo "::error::no version found"; exit 1; }
echo "newest release $REL, newest UniFi OS Server image $UOS"
if grep -qE "^\| $REL \| (.*, )?$UOS( ,|, | \|)" "$(dirname "$0")/../docs/compatibility.md"; then
  echo "already recorded"; exit 0
fi
if [ -n "$(gh pr list --head "compat/$REL-uos-$UOS" --json number -q '.[].number')" ] ||
  [ -n "$(gh issue list --state open --search "\"UniFi OS Server $UOS\" in:title" --json number -q '.[].number')" ]; then
  echo "an open pull request or issue already covers $UOS"; exit 0
fi
gh workflow run e2e.yaml -f unifi_image="ghcr.io/$REPO:$UOS" -f newest_release=true
