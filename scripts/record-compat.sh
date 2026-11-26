#!/usr/bin/env bash
# Adds a passing UniFi OS Server version to a release's row in docs/compatibility.md.
# Usage: scripts/record-compat.sh <phantasma version> <UniFi OS Server version>
set -euo pipefail
REL=${1:?phantasma version} UOS=${2:?UniFi OS Server version}
SEMVER='^[0-9]+\.[0-9]+\.[0-9]+$'
[[ $REL =~ $SEMVER && $UOS =~ $SEMVER ]] || { echo "versions must be X.Y.Z" >&2; exit 1; }
F=$(dirname "$0")/../docs/compatibility.md

awk -v rel="$REL" -v uos="$UOS" '
function trim(s) { gsub(/^ +| +$/, "", s); return s }
/^<!-- compat-table/ { marker = 1 }
marker && /^\| --- / { print; sep = 1; next }
sep && /^\| / {
	split($0, c, "|")
	if (trim(c[2]) == rel) {
		found = 1
		n = split(trim(c[3]), v, ", *")
		for (i = 1; i <= n; i++) if (v[i] == uos) { print; next }
		print "| " rel " | " trim(c[3]) ", " uos " |"
		next
	}
	print; next
}
sep { if (!found) print "| " rel " | " uos " |"; sep = 0; marker = 0; found = 1 }
{ print }
END { if (sep && !found) print "| " rel " | " uos " |" }
' "$F" >"$F.tmp"
mv "$F.tmp" "$F"
