#!/usr/bin/env bash
# Check that a musl build of sbom-tools is static and runs on plain Alpine.
#
# Usage: scripts/smoke-test-musl.sh <path to the sbom-tools binary>
#
# Used by CI (rust.yml) and by the release (publish-crates.yml), on a runner
# of the binary's own architecture. Needs readelf and docker.
set -euo pipefail

# alpine:3.25, every architecture
ALPINE="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"

if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "usage: $0 <path to the sbom-tools binary>" >&2
  exit 2
fi
BIN_DIR="$(cd "$(dirname "$1")" && pwd)"
BIN_NAME="$(basename "$1")"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"

# A static program asks for no loader and no shared library.
HEADERS="$(readelf --wide --program-headers --dynamic "${BIN_DIR}/${BIN_NAME}")"
if grep -E 'INTERP|\(NEEDED\)' <<< "${HEADERS}"; then
  echo "::error::${BIN_NAME} is not statically linked" >&2
  exit 1
fi

# No network: the image has nothing installed, and nothing may be fetched.
run() {
  docker run --rm --interactive --network none \
    --volume "${BIN_DIR}/${BIN_NAME}:/usr/local/bin/sbom-tools:ro" \
    --volume "${REPO_DIR}/tests/fixtures:/fixtures:ro" \
    "${ALPINE}" sbom-tools --no-color "$@"
}

run --version
run quality /fixtures/demo-new.cdx.json -o json | jq -e '.report.overall_score > 0' > /dev/null
run quality - -o json < "${REPO_DIR}/tests/fixtures/demo-new.cdx.json" |
  jq -e '.sbom == "-"' > /dev/null

# The exit codes arrive too: 1 says that the two SBOMs differ.
STATUS=0
run diff /fixtures/demo-old.cdx.json /fixtures/demo-new.cdx.json --fail-on-change -o json > /dev/null ||
  STATUS=$?
if [[ "${STATUS}" -ne 1 ]]; then
  echo "::error::diff --fail-on-change exited with ${STATUS}, not 1" >&2
  exit 1
fi
echo "${BIN_NAME} is static and runs on ${ALPINE}"
