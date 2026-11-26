#!/bin/bash
set -euo pipefail

# Same Debian release as the image, so the tests use the iptables the container ships.
IMAGE="debian:trixie-slim"

cd "$(dirname "$0")/.."

# NET_ADMIN for iptables and SYS_ADMIN plus an unconfined AppArmor profile for `ip netns`. All changes stay
# inside this throwaway container's network namespace.
docker run --rm \
    --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --security-opt apparmor=unconfined \
    -v "$PWD:/src:ro" -w /src \
    -e FIREWALL_TESTS=1 -e PYTHONDONTWRITEBYTECODE=1 -e DEBIAN_FRONTEND=noninteractive \
    "$IMAGE" bash -c '
        apt-get update -qq >/dev/null
        apt-get install -y -qq --no-install-recommends iptables iproute2 python3 >/dev/null
        iptables --version
        python3 -m unittest -v tests.test_firewall
    '
