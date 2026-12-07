# Supply chain

Release images are built by the `image` job in `.github/workflows/ci.yaml` for every `v*` tag, for `linux/amd64` and `linux/arm64`, and published to `ghcr.io/jaturu/phantasma`. Each image carries:

- BuildKit provenance (`mode=max`) and a BuildKit SBOM, stored as attestations in the image index.
- A CycloneDX SBOM from Syft and a Grype report, attached with ORAS to each platform digest.
- A keyless Cosign signature on the index and on each platform image, bound to this repository's workflow identity.

## The pipeline

1. Build both platforms and push by digest only, with no tag.
2. Generate a Syft SBOM for each platform digest.
3. Scan each SBOM with Grype. Findings are reported and never block a release. Exceptions go in `.grype-ignore.yaml` with a reason.
4. Attach the SBOM and the Grype report to each platform digest.
5. Sign the index recursively and verify the signature.
6. Add the release tags (`<version>`, `<major>.<minor>`, `latest`, `sha-<commit>`).

Tags come last, so a failed step leaves an untagged digest and no release. Grype comes from `ghcr.io/jaturu/scanners:slim`, which has its vulnerability database built in and is rebuilt nightly. `scripts/scan.sh` runs a command in it.

Go dependencies are also checked by govulncheck in the `test` job, which reports only vulnerabilities in code the program calls.

## Rescan

`.github/workflows/rescan.yaml` runs every Monday, after every release and on demand. It scans the SBOM attached to each platform of the newest release with current vulnerability data. It also scans the stock base images the README compares against. It does not rebuild or pull the phantasma image.

The run updates the README table, the badge and the [security status](security-status.md) page. A High or Critical finding with a fix opens an issue that closes once a rescan no longer finds it. Findings never fail the run.

To run it locally with Docker and oras:

```bash
SCANNERS_REF=ghcr.io/jaturu/scanners:slim scripts/rescan.sh /tmp/rescan
python3 scripts/rescan_status.py /tmp/rescan
```

## Find the digest

Verify by digest, not by tag. A tag can move between checking it and pulling it.

```bash
crane digest ghcr.io/jaturu/phantasma:<version>
crane digest --platform linux/amd64 ghcr.io/jaturu/phantasma:<version>
```

## Verify the signature

```bash
COSIGN_EXPERIMENTAL=1 cosign verify \
  --certificate-identity-regexp 'https://github.com/Jaturu/phantasma/\.github/workflows/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/jaturu/phantasma@sha256:<digest>
```

`COSIGN_EXPERIMENTAL=1` is required. Cosign 3 stores the signature as an OCI referrer, and without this variable `cosign verify` looks only for the older `sha256-<digest>.sig` tag and reports `no signatures found`.

There is no public key. Verification checks the signing certificate against the workflow identity and the GitHub OIDC issuer. Success confirms the image was built and signed by this repository's workflow and is unchanged since. The same command works on the index digest and on a platform digest.

## Read the SBOM and scan report

These attach to the platform digest, so resolve the platform first.

```bash
oras discover ghcr.io/jaturu/phantasma@sha256:<platform digest>
oras pull ghcr.io/jaturu/phantasma@sha256:<platform digest> -o ./out
```

| File | Contents |
|---|---|
| `sbom.cyclonedx.<os>-<arch>.json` | CycloneDX SBOM |
| `grype-report.<os>-<arch>.json` | Grype findings at build time |

The attachments are not signed. The signature covers the image, and the attachments came from the same run. The Grype report is a snapshot from build time. The rescan answers what is known today.

## Read the BuildKit attestations

```bash
docker buildx imagetools inspect ghcr.io/jaturu/phantasma:<version> --format '{{ json .Provenance }}'
docker buildx imagetools inspect ghcr.io/jaturu/phantasma:<version> --format '{{ json .SBOM }}'
```
