#!/usr/bin/env bash
# Opens an issue when the newest release fails e2e against a new UniFi OS Server image.
# Usage: scripts/report-e2e-failure.sh <phantasma version> <UniFi OS Server version> <run URL>
set -euo pipefail
RELEASE=${1:-} UOS=${2:-} RUN_URL=${3:?run URL}
TITLE="End-to-end suite fails on UniFi OS Server ${UOS:-image build}"
if [ -n "$(gh issue list --state open --search "\"$TITLE\" in:title" --json number -q '.[].number')" ]; then
  echo "an open issue already covers this"; exit 0
fi
gh issue create --title "$TITLE" \
  --body "phantasma ${RELEASE:-unknown release} failed the end-to-end suite against a new UniFi OS Server image: $RUN_URL"
