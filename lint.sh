#!/bin/bash
set -euo pipefail

SHELLCHECK_IMAGE="koalaman/shellcheck:v0.11.0"
HADOLINT_IMAGE="hadolint/hadolint:v2.15.1"
RUFF_IMAGE="ghcr.io/astral-sh/ruff:0.17.6"

cd "$(dirname "$0")"

# dnsleaktest.sh is vendored from macvk/dnsleaktest. Its unquoted ${curl_interface} relies on word splitting,
# so it fails ShellCheck by design.
mapfile -t scripts < <(git ls-files --cached --others --exclude-standard '*.sh' '*.cgi' ':!files/dnsleaktest.sh')

status=0

echo "shellcheck: ${#scripts[@]} scripts"
docker run --rm -v "$PWD:/mnt:ro" -w /mnt "$SHELLCHECK_IMAGE" "${scripts[@]}" || status=1

echo "ruff: Python"
docker run --rm -v "$PWD:/mnt:ro" -w /mnt "$RUFF_IMAGE" check --no-cache . || status=1

echo "hadolint: Dockerfile"
docker run --rm -v "$PWD:/mnt:ro" -w /mnt "$HADOLINT_IMAGE" hadolint Dockerfile || status=1

exit "$status"
