#!/usr/bin/env bash
# Scans the newest release and the comparison images with Grype from the scanners image.
# The release is scanned from the SBOM attached to each platform. Writes reports to OUT.
# Usage: SCANNERS_REF=<image> scripts/rescan.sh OUT
set -euo pipefail
out="${1:?usage: rescan.sh OUT}"
image="${IMAGE:-ghcr.io/jaturu/phantasma}"
scan="$(cd "$(dirname "$0")" && pwd)/scan.sh"
config="$(git rev-parse --show-toplevel)/.grype-ignore.yaml"
mkdir -p "$out"
cp "$config" "$out/grype.yaml"
cd "$out"

tag="$(oras repo tags "$image" | grep -E '^[0-9]+[.][0-9]+[.][0-9]+$' | sort -V | tail -n1)"
[ -n "$tag" ] || { echo "no release tag found" >&2; exit 1; }
echo "$tag" > tag.txt

for arch in amd64 arm64; do
  digest="$(oras resolve --platform "linux/$arch" "$image:$tag")"
  sbom="$(oras discover --format json "$image@$digest" \
    | jq -r '.referrers[] | select(.artifactType=="application/vnd.cyclonedx+json") | .digest')"
  [ "$(wc -w <<<"$sbom")" -eq 1 ] || { echo "expected one SBOM on $image@$digest" >&2; exit 1; }
  oras pull --no-tty -o . "$image@$sbom"
  "$scan" grype "sbom:sbom.cyclonedx.linux-$arch.json" --config grype.yaml \
    --output json --file "release.$arch.json"
done

# Base images a static Go program could ship on. The first is the one the Dockerfile uses.
n=0
for ref in gcr.io/distroless/static-debian12:nonroot alpine:latest debian:13-slim; do
  n=$((n + 1))
  "$scan" grype "registry:$ref" --platform linux/amd64 --output json --file "reference.$n.json"
  echo "$ref" > "reference.$n.label"
done
