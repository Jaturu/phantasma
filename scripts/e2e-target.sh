#!/usr/bin/env bash
# Picks the UniFi image and phantasma release under test for the e2e workflow.
# Env: REF, INPUT_IMAGE, NEWEST_RELEASE. Writes GITHUB_ENV and GITHUB_OUTPUT.
set -euo pipefail
IMAGE=${INPUT_IMAGE:-ghcr.io/jaturu/unifi-os-server:latest}
RELEASE=
[[ $REF =~ ^refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$ ]] && RELEASE=${REF#refs/tags/v}
if [ "${NEWEST_RELEASE:-false}" = true ]; then
  git fetch -q --depth=1 origin 'refs/tags/v*:refs/tags/v*'
  TAG=$(git tag -l 'v*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
  git checkout -q "$TAG"
  RELEASE=${TAG#v}
fi
docker pull -q "$IMAGE"
UOS=$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$IMAGE" |
  sed -n 's/^UOS_SERVER_VERSION=//p')
[[ $UOS =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || UOS=
echo "UNIFI_IMAGE=$IMAGE" >>"$GITHUB_ENV"
{ echo "release=$RELEASE"; echo "uos_version=$UOS"; } >>"$GITHUB_OUTPUT"
echo "trigger: ${EVENT:-unknown} on $REF"
echo "phantasma release: ${RELEASE:-none}"
echo "UniFi image: $IMAGE"
echo "UniFi OS Server version: ${UOS:-unknown}"
docker version --format 'docker {{.Server.Version}}'
