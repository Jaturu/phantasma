#!/usr/bin/env bash
# Opens a pull request adding a passing UniFi OS Server version to docs/compatibility.md.
# Usage: scripts/open-compat-pr.sh <phantasma version> <UniFi OS Server version> <run URL>
set -euo pipefail
RELEASE=${1:?phantasma version} UOS=${2:?UniFi OS Server version} RUN_URL=${3:?run URL}
"$(dirname "$0")/record-compat.sh" "$RELEASE" "$UOS"
if git diff --quiet; then echo "already recorded"; exit 0; fi
BRANCH="compat/$RELEASE-uos-$UOS"
if git ls-remote --exit-code --heads origin "$BRANCH" >/dev/null; then
  echo "$BRANCH already exists"; exit 0
fi
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git switch -c "$BRANCH"
git commit -qam "Record UniFi OS Server $UOS for $RELEASE"
git push -q origin "$BRANCH"
gh pr create --head "$BRANCH" --title "Record UniFi OS Server $UOS for $RELEASE" \
  --body "The end-to-end suite of phantasma $RELEASE passed against UniFi OS Server $UOS: $RUN_URL"
