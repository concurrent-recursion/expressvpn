# Security and reliability fixes

Findings from a review of the image and its scripts, ordered by priority. Line numbers refer to the code as of this review.

## Phase 1: Control API exposure

These three shape how exposed the control API is, so they should land together.

### 1. Command execution through `Content-Length` (critical)

`files/control-server.sh:700-707` reads the client's `Content-Length` header and uses it in `(( content_length > 0 ))` before authentication runs. Bash arithmetic evaluates array subscripts in variable values, so a header like `Content-Length: PATH[$(cmd)]` runs `cmd` as root. This was confirmed in an isolated container with basic auth configured and no credentials sent.

Reachable from the LAN when port 8000 is published, and from every container sharing the network namespace (`network_mode: service:expressvpn`).

- [x] Replaced the Bash HTTP layer with `files/control-server.py` (standard-library Python), which removes this whole class of bug
- [x] `Content-Length` must be plain digits; anything else gets `400`, and bodies over 64 KiB get `413`
- [x] Regression tests in `tests/test_control_server.py` send the payload and assert no command ran

### 2. Control API is unauthenticated by default

`control-server.py` (`check_auth`, like the old `control-server.sh:239`) allows every request when no roles are configured. Both README examples set `CONTROL_SERVER=on` without auth.

- [x] Refuse to start the control server with no roles unless `CONTROL_AUTH_TYPE=none` is set explicitly
- [x] Refuse unusable env roles (unknown type, missing credentials); roles files with them fail closed
- [x] Update README examples to show auth configured, with an upgrade note

### 3. Opened ports also accept traffic from the VPN tunnel

`allow_inbound_port` (`files/start.sh:370`) inserts `iptables -I INPUT -p tcp --dport <port> -j ACCEPT` with no interface match, so metrics and control ports accept traffic arriving on `tun0`.

- [x] Add `! -i tun+` to the rule

## Phase 2: Supply chain and secrets

### 4. Unpinned build downloads

`Dockerfile:9` clones microsocks from the tip of its default branch. `Dockerfile:81` pipes cloudflare-speed-cli's `install.sh` from `main` into `sh`.

- [x] Pin microsocks to a commit SHA (`MICROSOCKS_COMMIT`, checked after checkout)
- [x] Download a fixed cloudflare-speed-cli release and verify its SHA-256 (`CLOUDFLARE_SPEED_CLI_VERSION` / `_SHA256`)

### 5. Activation code in the environment

`CODE` is visible in `docker inspect` and inherited by every child process (control server, microsocks, speed test).

- [x] Support `CODE_FILE` for Docker secrets (default `/run/secrets/expressvpn_code`, preferred over `CODE`)
- [x] Unset `CODE` after activation so child processes don't inherit it
- [x] Document `CODE_FILE` in the README

## Phase 3: Reliability

### 6. A frozen ExpressVPN daemon can go unnoticed

`check_connected` and `connect_region` (`start.sh:143,165`) call `expressvpnctl` with no timeout. If the daemon hangs, the supervisor blocks forever and never sets the failure flag, and the healthcheck stays healthy when `DDNS`/`IP` aren't set.

- [x] Wrap supervisor `expressvpnctl` calls in `timeout` (5s for state checks, `CONNECT_TIMEOUT=120` for connects)
- [x] Have the healthcheck check connection state directly instead of relying only on the failure flag

### 7. Metrics counters can freeze for good

The `mkdir` lock in `files/metrics.cgi:26` is removed by an EXIT trap. A scrape killed by SIGKILL leaves the lock behind, and counters stop updating until restart.

- [x] Clear locks older than about 60 seconds

### 8. Too many requests can exhaust the container, and requests aren't logged

`socat … fork` starts an unlimited number of bash processes. The old control server's stderr also went to `/dev/null`.

- [x] Control server: open connections capped at 32, 30-second socket timeout
- [x] Add `max-children=16` to the metrics fallback's socat listener (the primary `busybox httpd` has no equivalent option)
- [x] Control server logs go to the container log

## Phase 4: Build and housekeeping

- [x] Move `COPY files/` after the install `RUN` so script edits don't re-download the installer
- [x] Drop `python3-tomli` (Python 3.13 ships `tomllib`)
- [x] Drop `psmisc` from our package list (ExpressVPN's installer still installs it as its own dependency)
- [x] Add `permissions: contents: read` to `.github/workflows/lint.yml`
- [x] Treat an empty `DDNS=` as unset (done in the Python rewrite, `files/healthcheck.py`)
