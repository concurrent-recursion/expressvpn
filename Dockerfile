ARG DISTRIBUTION="trixie-slim"
# master as of 2026-09-24; the last tag (v1.0.5, 2024) predates its pthread and timeout fixes
ARG MICROSOCKS_COMMIT="307950cb1296b521fe86384fd695062ade5304b5"

FROM debian:${DISTRIBUTION} AS microsocks-builder

ARG MICROSOCKS_COMMIT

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

# Unprivileged accounts for the control API, SOCKS proxy and metrics exporter. The fixed IDs let users
# grant the API read access to a mounted AUTH_CONFIG.
RUN set -eux; \
    groupadd --system --gid 911 expressvpn-api; \
    useradd --system --uid 911 --gid 911 --home-dir /var/lib/expressvpn-api --create-home --shell /usr/sbin/nologin expressvpn-api; \
    groupadd --system --gid 912 expressvpn-socks; \
    useradd --system --uid 912 --gid 912 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin expressvpn-socks; \
    groupadd --system --gid 913 expressvpn-metrics; \
    useradd --system --uid 913 --gid 913 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin expressvpn-metrics

ENV CODE="" \
    CODE_FILE="" \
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
ARG MICROSOCKS_COMMIT
COPY keys/expressvpn-release.asc /tmp/expressvpn-release.asc
COPY build/strip-expressvpn.sh /tmp/strip-expressvpn.sh

RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends \
        curl \
        ca-certificates \
        iproute2 \
        jq \
        iptables \
        iputils-ping \
        procps \
        libatomic1 \
        libdbus-1-3 \
        libglib2.0-0 \
        busybox \
        socat \
        python3 \
        libssl3t64 \
        xz-utils; \
    curl -fsSL "${EXPRESSVPN_RUN_URL}" -o /tmp/expressvpn.run; \
    curl -fsSL "${EXPRESSVPN_RUN_URL}.asc" -o /tmp/expressvpn.run.asc; \
    signer="$(sqv --keyring /tmp/expressvpn-release.asc --signature-file /tmp/expressvpn.run.asc /tmp/expressvpn.run)" \
        && [ "${signer}" = "${EXPRESSVPN_KEY_FINGERPRINT}" ] \
        || { echo "ExpressVPN installer signature verification failed" >&2; exit 1; }; \
    rm -f /tmp/expressvpn.run.asc /tmp/expressvpn-release.asc; \
    mkdir -p /usr/share/doc/expressvpn-container; \
    jq -n \
        --arg expressvpn_version "${EXPRESSVPN_VERSION}" \
        --arg expressvpn_url "${EXPRESSVPN_RUN_URL}" \
        --arg expressvpn_sha256 "$(sha256sum /tmp/expressvpn.run | cut -d' ' -f1)" \
        --arg expressvpn_signer "${EXPRESSVPN_KEY_FINGERPRINT}" \
        --arg microsocks_commit "${MICROSOCKS_COMMIT}" \
        --arg speed_cli_version "${CLOUDFLARE_SPEED_CLI_VERSION}" \
        --arg speed_cli_sha256 "${CLOUDFLARE_SPEED_CLI_SHA256}" \
        '{ \
            expressvpn: {version: $expressvpn_version, url: $expressvpn_url, sha256: $expressvpn_sha256, signed_by: $expressvpn_signer}, \
            microsocks: {commit: $microsocks_commit, url: "https://github.com/rofl0r/microsocks"}, \
            cloudflare_speed_cli: { \
                version: $speed_cli_version, \
                url: "https://github.com/kavehtehrani/cloudflare-speed-cli/releases/download/v\($speed_cli_version)/cloudflare-speed-cli-x86_64-unknown-linux-musl.tar.xz", \
                sha256: $speed_cli_sha256 \
            } \
        }' > /usr/share/doc/expressvpn-container/components.json; \
    sh /tmp/expressvpn.run --accept --quiet --noprogress -- --no-gui --sysvinit --force-dependencies; \
    rm -f /tmp/expressvpn.run; \
    bash /tmp/strip-expressvpn.sh; \
    rm -f /tmp/strip-expressvpn.sh; \
    curl -fsSL "https://github.com/kavehtehrani/cloudflare-speed-cli/releases/download/v${CLOUDFLARE_SPEED_CLI_VERSION}/cloudflare-speed-cli-x86_64-unknown-linux-musl.tar.xz" \
        -o /tmp/cloudflare-speed-cli.tar.xz; \
    echo "${CLOUDFLARE_SPEED_CLI_SHA256}  /tmp/cloudflare-speed-cli.tar.xz" | sha256sum --check --strict -; \
    tar -xJf /tmp/cloudflare-speed-cli.tar.xz -C /tmp; \
    install -m 0755 /tmp/cloudflare-speed-cli-x86_64-unknown-linux-musl/cloudflare-speed-cli /usr/local/bin/cloudflare-speed-cli; \
    rm -rf /tmp/cloudflare-speed-cli.tar.xz /tmp/cloudflare-speed-cli-x86_64-unknown-linux-musl; \
    rm -rf /var/lib/apt/lists/*; \
    rm -rf /var/log/*.log

# Copied after the install step so editing a script doesn't invalidate the installer's cached layer.
COPY --from=microsocks-builder /usr/local/bin/microsocks /usr/local/bin/microsocks
COPY files/ /expressvpn/

HEALTHCHECK --start-period=30s --timeout=10s --interval=2m --retries=3 CMD ["python3", "/expressvpn/healthcheck.py"]

ENTRYPOINT ["/bin/bash", "/expressvpn/start.sh"]
