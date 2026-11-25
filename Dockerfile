ARG DISTRIBUTION="trixie-slim"

FROM debian:${DISTRIBUTION} AS microsocks-builder

# master as of 2026-09-24; the last tag (v1.0.5, 2024) predates its pthread and timeout fixes
ARG MICROSOCKS_COMMIT="307950cb1296b521fe86384fd695062ade5304b5"

RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends build-essential git ca-certificates; \
    git init --quiet /tmp/microsocks; \
    git -C /tmp/microsocks fetch --quiet --depth 1 https://github.com/rofl0r/microsocks.git "${MICROSOCKS_COMMIT}"; \
    git -C /tmp/microsocks checkout --quiet FETCH_HEAD; \
    [ "$(git -C /tmp/microsocks rev-parse HEAD)" = "${MICROSOCKS_COMMIT}" ]; \
    make -C /tmp/microsocks; \
    strip /tmp/microsocks/microsocks; \
    mv /tmp/microsocks/microsocks /usr/local/bin/microsocks; \
    apt-get purge -y --auto-remove build-essential git; \
    rm -rf /tmp/microsocks; \
    rm -rf /var/lib/apt/lists/*

FROM debian:${DISTRIBUTION}

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ENV CODE="code" \
    SERVER="smart" \
    HEALTHCHECK="" \
    BEARER="" \
    NETWORK="on" \
    ALLOW_LAN="true" \
    LAN_CIDR="" \
    PROTOCOL="lightwayudp" \
    METRICS_PROMETHEUS="off" \
    METRICS_PORT="9797" \
    METRICS_PATH="/metrics.cgi" \
    CONTROL_SERVER="off" \
    CONTROL_IP="0.0.0.0" \
    CONTROL_PORT="8000" \
    AUTH_CONFIG="/expressvpn/config.toml" \
    SOCKS="off" \
    SOCKS_LOGS="true" \
    SOCKS_AUTH_ONCE="false" \
    SOCKS_USER="" \
    SOCKS_PASS="" \
    SOCKS_IP="0.0.0.0" \
    SOCKS_PORT="1080" \
    SOCKS_WHITELIST=""

ARG EXPRESSVPN_VERSION="14.3.1.15429"
ARG EXPRESSVPN_RUN_URL="https://www.expressvpn.works/clients/linux/expressvpn-linux-universal-${EXPRESSVPN_VERSION}_release.run"
# Published at https://www.expressvpn.com/support/vpn-setup/pgp-for-linux/
ARG EXPRESSVPN_KEY_FINGERPRINT="1D0B09AD6C93FEE93FDDBD9DAFF2A1415F6A3A38"
ARG CLOUDFLARE_SPEED_CLI_VERSION="1.0.12"
ARG CLOUDFLARE_SPEED_CLI_SHA256="53d6886b6f70e0de2741b2e0c01c8a5a65d7c7dceacf08cf4a234317a8894764"
COPY keys/expressvpn-release.asc /tmp/expressvpn-release.asc
COPY files/ /expressvpn/
COPY --from=microsocks-builder /usr/local/bin/microsocks /usr/local/bin/microsocks

RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        curl \
        ca-certificates \
        iproute2 \
        jq \
        iptables \
        iputils-ping \
        procps \
        psmisc \
        libatomic1 \
        libdbus-1-3 \
        libglib2.0-0 \
        busybox \
        socat \
        python3 \
        xz-utils; \
    curl -fsSL "${EXPRESSVPN_RUN_URL}" -o /tmp/expressvpn.run; \
    curl -fsSL "${EXPRESSVPN_RUN_URL}.asc" -o /tmp/expressvpn.run.asc; \
    signer="$(sqv --keyring /tmp/expressvpn-release.asc --signature-file /tmp/expressvpn.run.asc /tmp/expressvpn.run)" \
        && [ "${signer}" = "${EXPRESSVPN_KEY_FINGERPRINT}" ] \
        || { echo "ExpressVPN installer signature verification failed" >&2; exit 1; }; \
    rm -f /tmp/expressvpn.run.asc /tmp/expressvpn-release.asc; \
    sh /tmp/expressvpn.run --accept --quiet --noprogress -- --no-gui --sysvinit --force-dependencies; \
    rm -f /tmp/expressvpn.run; \
    curl -fsSL "https://github.com/kavehtehrani/cloudflare-speed-cli/releases/download/v${CLOUDFLARE_SPEED_CLI_VERSION}/cloudflare-speed-cli-x86_64-unknown-linux-musl.tar.xz" \
        -o /tmp/cloudflare-speed-cli.tar.xz; \
    echo "${CLOUDFLARE_SPEED_CLI_SHA256}  /tmp/cloudflare-speed-cli.tar.xz" | sha256sum --check --strict -; \
    tar -xJf /tmp/cloudflare-speed-cli.tar.xz -C /tmp; \
    install -m 0755 /tmp/cloudflare-speed-cli-x86_64-unknown-linux-musl/cloudflare-speed-cli /usr/local/bin/cloudflare-speed-cli; \
    rm -rf /tmp/cloudflare-speed-cli.tar.xz /tmp/cloudflare-speed-cli-x86_64-unknown-linux-musl; \
    rm -rf /var/lib/apt/lists/*; \
    rm -rf /var/log/*.log

HEALTHCHECK --start-period=30s --timeout=10s --interval=2m --retries=3 CMD ["bash", "/expressvpn/healthcheck.sh"]

ENTRYPOINT ["/bin/bash", "/expressvpn/start.sh"]
