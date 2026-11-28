# AGENTS.md

This file provides guidance to coding agents (Claude Code via the `CLAUDE.md` symlink, Codex, and others) when working with code in this repository.

## What this is

A Docker image (`concurrentrecursion/expressvpn` on Docker Hub) that runs the ExpressVPN 14.x Linux CLI (`expressvpnctl`) headless, so other containers can share its network namespace (`--net=container:expressvpn` / `network_mode: service:expressvpn`). Runtime is Bash scripts plus standard-library Python for the control API (`files/control-server.py`) and the Docker healthcheck (`files/healthcheck.py`). `README.md` is the user-facing spec for every env var, endpoint, and metric, so keep it in sync when behavior changes.

## Building

```bash
./expressbuild.sh <expressvpn-version> <repository> [tag=latest] [load|push]
```

- Wraps `docker buildx build --platform linux/amd64` with `EXPRESSVPN_VERSION` as a build arg. The Dockerfile's default `EXPRESSVPN_VERSION` is what a plain `docker build .` uses; bump it there when upgrading ExpressVPN. The build downloads the `.run` installer plus its `.asc` signature and verifies it with `sqv` (already in the Debian base) against `keys/expressvpn-release.asc`, requiring the signer to match the pinned `EXPRESSVPN_KEY_FINGERPRINT`; a mismatch fails the build. If ExpressVPN rotates its release key, replace the key file and fingerprint together after checking the fingerprint on their PGP page.
- In `load` mode the script finishes by removing dangling images (`docker image prune -f`), such as the untagged image left behind when a tag is rebuilt, and by removing dangling buildx cache (`docker buildx prune -f`). Tagged images, containers, and volumes are left alone.

Running needs `--cap-add=NET_ADMIN --cap-add=SYS_PTRACE --device=/dev/net/tun` and a real activation `CODE`, so end-to-end checks happen in a live container.

## Linting

```bash
./lint.sh
python3 -m unittest discover -s tests
python3 -m unittest tests.test_control_server.AuthTests.test_toml_roles
python3 -m unittest tests.test_healthcheck
python3 -m unittest tests.test_shell_scripts.SupervisorTests
tests/run-firewall-tests.sh
```

The healthcheck tests patch its flag paths and network calls; the control server tests start the server on a random local port with stub `expressvpnctl` and `cloudflare-speed-cli` executables on `PATH`, so they need no container or network.

The Bash scripts are tested from Python too. `tests/shell_harness.py` copies `files/` into a temp directory and puts stubs for `expressvpnctl`, `iptables` (which keeps rule state), `ip`, `service`, `setpriv`, `uname`, `microsocks`, `busybox` and `socat` on `PATH`; every stub logs its calls. `test_shell_scripts.py` sources `start.sh` (it only runs `main` when executed, not sourced), repoints its path variables (`APP_DIR`, `PAUSE_FLAG`, `FAILURE_FLAG`, `VPN_INTERFACE_DIR` and so on) into the harness, and runs single functions; `metrics.cgi` and `metrics-server.sh` take `METRICS_*`/`PAUSE_FLAG` environment overrides for the same reason. Keep new hardcoded paths in those top-level variables so tests can redirect them.

`tests/test_firewall.py` checks the iptables rules against the real kernel: network namespaces stand in for a LAN client, a `tun7` tunnel peer and two DNS servers, and the tests send real TCP and UDP traffic under a Network Lock-style drop policy. It needs root and namespaces, so it skips everywhere except inside the container `tests/run-firewall-tests.sh` starts (`NET_ADMIN`, `SYS_ADMIN`, unconfined AppArmor, same Debian release as the image). CI runs it as the `firewall` job.

Runs pinned ShellCheck, Ruff, and Hadolint containers over every `*.sh`/`*.cgi` file, the Python code, and the `Dockerfile`; CI (`.github/workflows/lint.yml`) runs the same script plus the unit tests, and both must pass clean. `files/dnsleaktest.sh` is vendored from macvk/dnsleaktest and deliberately excluded: its unquoted `${curl_interface}` relies on word splitting. Hadolint config is in `.hadolint.yaml` (DL3008 apt pinning is ignored). Silence a ShellCheck finding with an inline `# shellcheck disable=SCxxxx` only when the code is intentionally that way.

## Stripping ExpressVPN

`files/` and the microsocks binary are copied after the install `RUN` step, so editing a script only rebuilds the last layers. Keep the install step independent of `files/`, or every script edit will re-download and reinstall ExpressVPN. `psmisc` isn't in our package list, but ExpressVPN's installer adds it (with `libnl-3-200` and `libnl-route-3-200`) as its own dependency.

`build/strip-expressvpn.sh` runs inside the install `RUN` step right after the installer, so removed files never land in a layer. It deletes the GUI client, browser/support/MCP helpers, `expressvpn-decode-legacy-settings`, every bundled library except ExpressVPN's own, `libxvclient`, Qt6 Core/DBus/Network and ICU (so the bundled OpenSSL goes and the binaries load Debian's `libssl3t64`, installed explicitly), all Qt plugins except `tls/` (the daemon needs it for an HTTPS download), `qml/`, and desktop/browser integration. It also deletes `etc/account.json`, `etc/sdkcache.json` and `etc/csdk/tracking/`, which hold an installationId and tracking IDs every container would otherwise share; the daemon regenerates them per container. It ends with an `ldd` check, so a new ExpressVPN release that needs a removed library fails the build. It is a separate file, not inline in the Dockerfile, because the installer matches process command lines for a running GUI client: naming it in the `RUN` command line makes the installer fail. Keep the daemon, `expressvpnctl`, the Lightway, OpenVPN, Unbound, shadowsocks and WireGuard (`expressvpn-amneziawg-go`) helpers. A real logged-in connection with the stripped install hasn't been tested.

## SBOM

`sbom/generate.sh <image> [output]` runs pinned Syft (Debian packages, Go modules), then `sbom/add_components.py` adds what Syft can't see as SPDX packages with CPEs and purls, so scanners like Grype can match them. The added packages are ExpressVPN (from `/usr/share/doc/expressvpn-container/components.json`, which the Dockerfile writes from its build args plus the installer's SHA-256), microsocks, cloudflare-speed-cli, ExpressVPN's bundled Qt, ICU, OpenVPN, Unbound and shadowsocks-libev (versions probed from the libraries and binaries in `/opt/expressvpn`; bundled OpenSSL only if a copy is present again), and the Rust crates whose source paths are compiled into `expressvpn-lightway-rs` and `cloudflare-speed-cli` (as `pkg:cargo` purls, contained by their program). The script fails if any version can't be determined, so an ExpressVPN layout change breaks CI instead of silently dropping components; update the probe regexes in `PROBE` when that happens. A new pinned component in the Dockerfile needs a manifest entry and a package in `build_packages`. `.github/workflows/build.yml` runs it on every push and uploads the result.

On a `v*` tag push, `build.yml` also publishes to Docker Hub (`concurrentrecursion/expressvpn`, `DOCKERHUB_TOKEN` secret) once the scan passes. The tag must be `v<EXPRESSVPN_VERSION>` or `v<EXPRESSVPN_VERSION>-<n>`; a mismatch fails the job before the build. It pushes the tag without the `v`, the bare ExpressVPN version and `latest`.

`sbom/scan.py <sbom> [report.json]` runs pinned Grype over the SBOM (`--only-fixed`, config `.grype.yaml`) and fails on high or critical findings in what we ship. A package counts as ExpressVPN's, so it's reported but never fails the scan, when its SPDX `sourceInfo` mentions `/opt/expressvpn`; that's why `add_components.py` records the source path for every package it adds. A package missing from the SBOM counts as ours. Accept a finding only with a `.grype.yaml` ignore rule that names the vulnerability, the package and its exact version, plus a `reason`, so the rule stops applying when the package moves on. `build.yml` runs the scan after uploading the SBOM and uploads `grype.json` even when the scan fails.

## Dependency updates

GitHub Actions are pinned to commit SHAs with a `# vX.Y.Z` comment. `renovate.json` keeps them current, along with the `*_IMAGE="name:tag"` pins in `lint.sh` and `sbom/` (a regex manager, so keep that assignment shape), `CLOUDFLARE_SPEED_CLI_VERSION` (its PR fails the build until `CLOUDFLARE_SPEED_CLI_SHA256` is updated by hand) and `MICROSOCKS_COMMIT` (tracks `master`). It leaves alone the `python-version` in `lint.yml`, which matches Debian's Python, and `EXPRESSVPN_VERSION`, which has no feed.

## Architecture

The Dockerfile is two-stage: the first stage compiles `microsocks` from source at the pinned `MICROSOCKS_COMMIT`, and the final `debian:trixie-slim` stage installs the ExpressVPN `.run` universal installer (`--no-gui --sysvinit`), the `cloudflare-speed-cli` release binary (checked against `CLOUDFLARE_SPEED_CLI_SHA256`; bump version and hash together, taking the hash from the release's `.sha256` asset), and runtime tools (busybox, socat, jq, iptables, python3). All of `files/` is copied to `/expressvpn/` in the image, so scripts reference each other by absolute `/expressvpn/...` paths.

### Startup (`files/start.sh`, the ENTRYPOINT)

`main` runs in a fixed order, and the order matters:

1. `restore_resolver` unmounts Docker's bind-mounted `/etc/resolv.conf` so ExpressVPN can rewrite it.
2. `restart_service` starts the daemon through its sysvinit script (`expressvpn-service` or `expressvpn`).
3. `activate_account` waits for the daemon (`wait_for_condition`, bounded `timeout 5s` probes), reads the code via `resolve_activation_code` (the `CODE_FILE` secret, default `/run/secrets/expressvpn_code`, first; then `CODE`), writes it to a temp file for `expressvpnctl login`, and enables background mode. `main` then unsets `CODE` and `CODE_FILE` so later child processes never inherit the code; anything that needs it must run before that point.
4. `start_metrics_exporter` runs before connecting so metrics are available during connection.
5. `configure_preferences` sets protocol, network lock (via `uname.sh`, which disables it on kernels older than 4.9), allowlan, connects, then adds `LAN_CIDR` routes via the pre-VPN default gateway.
6. `apply_dns_whitelist`, `start_socks_proxy`, `start_control_server`.
7. `start_supervisor` forks `supervise_connection_loop`, which reconnects when `connectionstate != Connected` or `tun0` is missing. Every `expressvpnctl` call it makes is wrapped in `timeout` (5s for state, `CONNECT_TIMEOUT` for connects), so a frozen daemon counts as a failed reconnect instead of blocking the loop.

If a `command` is passed (e.g. `/bin/bash`), it runs *after* the supervisor starts, and the supervisor keeps running alongside it.

### Cross-script contracts

- **Failure flag:** the supervisor touches `/tmp/expressvpn/reconnect-failure.flag` after `RECONNECT_FAILURE_THRESHOLD` consecutive failed reconnects; `healthcheck.py` treats its presence as unhealthy. The healthcheck also reports unhealthy whenever `expressvpnctl get connectionstate` isn't `Connected` (5s timeout), and compares the VPN's public IP to `DDNS`/`IP` and forces a reconnect if they match (meaning traffic is leaking out the host IP).
- **Reconnect region:** `/tmp/expressvpn/region` holds the region last chosen through the control API. `control-server.py` writes it (atomically, as uid 911, so it owns the file in the sticky directory) after a successful connect or settings region change. `supervise_connection_loop` (`reconnect_region`) and `healthcheck.py` (`reconnect_region`) reconnect to it, falling back to `SERVER`. All three accept only `^[a-z0-9][a-z0-9-]*$`, so the file can never inject an option into `expressvpnctl`. `start.sh` `main` deletes it on startup.
- **Pause flag:** `/tmp/expressvpn/paused` marks a deliberate disconnect. `control-server.py` writes it before a disconnect (removing it if the disconnect fails) and removes it before any connect. While it exists, `supervise_connection_loop` skips reconnecting and `healthcheck.py` exits 0 early. `start.sh` `main` clears it on startup because `/tmp` survives `docker restart`. `metrics.cgi` exports it as `expressvpn_paused`, and the Home Assistant blueprint does nothing while the paused sensor is on.
- **DNS whitelist chain:** `xvpn_dns_ip_exceptions` is ExpressVPN's own iptables chain. Network lock can rebuild the firewall on connect, so `ensure_dns_whitelist_position` re-inserts the jump at `OUTPUT 1` after every `wait_for_connection`.
- **Region resolution:** `region_candidates` (in `start.sh` and, as a Python port, in `control-server.py`) normalizes a region name and also tries a `-1` suffix. Change both together.
- **Inbound ports:** with network lock on, metrics and control ports are opened with `allow_inbound_port` (an `iptables -I INPUT ! -i tun+` rule, so they stay closed to traffic arriving through the tunnel).
- **Unprivileged services:** only `start.sh`, the daemon and the supervisor run as root. The control API runs as `expressvpn-api` (911), microsocks as `expressvpn-socks` (912), and busybox httpd, the socat fallback and the `metrics.cgi` they run as `expressvpn-metrics` (913). All three users are created in the Dockerfile and launched through `as_user` (`setpriv --no-new-privs`, no capabilities), so their ports must be at or above `ip_unprivileged_port_start`. `start_metrics_exporter` chowns a leftover root-owned counters file and clears a stale lock, because `/tmp` survives `docker restart`. Scripts in `files/` aren't executable in git, so invoke them through `bash`.

### HTTP servers (no web framework)

- **Control API (`control-server.py`)** is a standard-library `ThreadingHTTPServer` (Python 3.11+ for `tomllib`; no pip dependencies). `start.sh` launches it in the background as the unprivileged `expressvpn-api` user (uid/gid 911, created in the Dockerfile), via `setpriv --no-new-privs`, and its logs go to the container log. The daemon socket is world-accessible and the daemon does not check who is calling, so `expressvpnctl` works the same as for root. `start.sh` makes the pause flag's directory group-writable with the sticky bit, so the API can manage `paused` but not root's failure flag. Anything new the API needs to write or read must be accessible to uid 911. `ROUTES` maps `"METHOD /path"` to a handler returning `(status, payload)`; add an endpoint there. Auth runs before any route lookup or body read. Roles come from the TOML at `AUTH_CONFIG`, reloaded when the file changes, or, if the file is absent, a single role from `CONTROL_AUTH_*` env vars. With neither, or an env role missing its credentials, `main` refuses to start; unauthenticated access needs an explicit `CONTROL_AUTH_TYPE=none` (logged as a warning). A roles file that fails to parse, defines no roles, or has a role missing its credentials fails closed (500) and is picked up again when fixed. Roles authorize by an exact `"METHOD /path"` string or `*`. `Content-Length` must be plain digits up to 64 KiB, and open connections are capped at 32. External commands always run as argument lists, never through a shell. `GET`/`PUT /v1/vpn/status` and `GET /v1/publicip/ip` deliberately mirror Gluetun's request and response shapes for the gluetun_cc Home Assistant integration, so keep those field names stable.
- **Home Assistant (`homeassistant/`)**: a YAML package (REST sensors, `rest_command`s, template buttons/select/switch, and on-demand speed and DNS leak tests through trigger-based template sensors) and an automation blueprint that reconnects after a sustained disconnect. Both depend on endpoint paths and JSON field names, so update them when the API changes. Validate with `python -m homeassistant --script check_config` in the `homeassistant/home-assistant` image.
- **Metrics (`metrics.cgi`)** is still hand-rolled in Bash: a CGI script served by `busybox httpd` from `/expressvpn/www`. If httpd can't bind, `start.sh` falls back to socat + `metrics-server.sh`, which runs the same CGI and strips its two header lines. Counters persist across scrapes in `/tmp/expressvpn-metrics.state`, guarded by a `mkdir`-based lock. The Grafana dashboard in `example/` depends on the metric names.

`dnsleaktest.sh` is vendored from macvk/dnsleaktest and backs `GET /v1/dnsleak`.

## Conventions

- Scripts use `#!/bin/bash` with `set -euo pipefail`, a `log()` helper with a `[component]` prefix, and `expressvpnctl` calls guarded with `|| true` or explicit error logging.
- New env vars need a default in the Dockerfile `ENV` block, a `${VAR:-default}` fallback in the script, and a row in the README configuration table.
- `CLAUDE.md` is a gitignored local symlink to this file.
