#!/usr/bin/env bash
# Fails unless every startup validation function is fully covered by tests.
# Usage: scripts/check-validation-coverage.sh coverage.out
set -euo pipefail
pattern='/internal/config/config\.go:[0-9]+:[[:space:]]+(Load|loadProvision|loadDirectory|parseAccounts)[[:space:]]|/internal/provision/rules\.go:[0-9]+:[[:space:]]+ParseRoleMap[[:space:]]'
out=$(go tool cover -func="${1:-coverage.out}" | grep -E "$pattern")
echo "$out"
if [ "$(echo "$out" | wc -l)" -ne 5 ]; then
	echo "a validation function was added or renamed: update this script" >&2
	exit 1
fi
if echo "$out" | grep -qv '100.0%'; then
	echo "every setting check needs a test case, including rejected combinations" >&2
	exit 1
fi
