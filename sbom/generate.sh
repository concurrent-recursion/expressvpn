#!/bin/bash
set -euo pipefail

SYFT_IMAGE="anchore/syft:v1.57.2"

image="${1:?usage: sbom/generate.sh <image> [output.spdx.json]}"
output="${2:-expressvpn.spdx.json}"
syft_output="$(mktemp)"
trap 'rm -f "${syft_output}"' EXIT

docker run --rm -v /var/run/docker.sock:/var/run/docker.sock "${SYFT_IMAGE}" "${image}" -o spdx-json -q >"${syft_output}"
python3 "$(dirname "$0")/add_components.py" "${image}" "${syft_output}" "${output}"
