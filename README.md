# ExpressVPN

> WARNING: If you are upgrading from an earlier version of this container, read this README carefully, especially the sections "Network Lock and LAN Access" and "Control Server API" (the control server now requires authentication).

This is a fork of [Misioslav/expressvpn](https://github.com/Misioslav/expressvpn), which is itself a fork of [polkaned/expressvpn](https://github.com/polkaned/dockerfiles/tree/master/expressvpn). It builds on both with additional features and automation.

## Table of Contents

- [Features](#features)
- [Quickstart (docker run)](#quickstart-docker-run)
- [Docker Compose](#docker-compose)
- [Configuration](#configuration)
- [Protocols](#protocols)
- [Network Lock and LAN Access](#network-lock-and-lan-access)
- [SOCKS5 Proxy](#socks5-proxy)
- [Control Server API](#control-server-api)
- [Home Assistant](#home-assistant)
- [Prometheus Metrics](#prometheus-metrics)
- [Healthcheck](#healthcheck)
- [DNS Leak Check](#dns-leak-check)
- [Servers Available](#servers-available)
- [Troubleshooting](#troubleshooting)
- [Building](#building)
- [Download](#download)

## Features

- ExpressVPN 14.x CLI (`expressvpnctl`) with headless activation.
- Automatic activation via `CODE` and background mode enable.
- Protocol selection with validation.
- Network Lock support with optional LAN access and routed subnets.
- SOCKS5 proxy (microsocks) with auth and whitelist support.
- Prometheus metrics exporter with `/metrics` or custom `.cgi` path.
- Optional control server API to query status and control connections.
- Home Assistant package and blueprint, plus compatibility with Gluetun integrations.
- Healthcheck with optional DDNS/IP validation and healthchecks.io support.
- DNS whitelist for custom resolvers.
- Built on `debian:trixie-slim` (amd64) with updated system packages.

## Quickstart (docker run)

```bash
docker run \
  --env=CODE=code \
  --env=SERVER=smart \
  --cap-add=NET_ADMIN \
  --cap-add=SYS_PTRACE \
  --device=/dev/net/tun \
  --detach=true \
  --tty=true \
  --name=expressvpn \
  --publish 1080:1080 \
  --publish 8000:8000 \
  --publish 9797:9797 \
  --env=PROTOCOL=lightwayudp \
  --env=ALLOW_LAN=true \
  --env=LAN_CIDR=192.168.55.0/24 \
  --env=METRICS_PROMETHEUS=on \
  --env=CONTROL_SERVER=on \
  --env=CONTROL_AUTH_TYPE=basic \
  --env=CONTROL_AUTH_USER=admin \
  --env=CONTROL_AUTH_PASSWORD=changeme \
  --env=SOCKS=off \
  misioslav/expressvpn \
  /bin/bash
```

Another container using the VPN network:

```bash
docker run \
  --name=example \
  --net=container:expressvpn \
  maintainer/example:version
```

## Docker Compose

```yaml
services:
  example:
    image: maintainer/example:version
    container_name: example
    network_mode: service:expressvpn
    depends_on:
      expressvpn:
        condition: service_healthy

  expressvpn:
    image: misioslav/expressvpn:latest
    container_name: expressvpn
    restart: unless-stopped
    ports:
      - 1080:1080 # socks5 (optional)
      - 8000:8000 # control server (optional)
      - 9797:9797 # metrics (optional)
    environment:
      - CODE=code
      - SERVER=smart
      - PROTOCOL=lightwayudp
      - ALLOW_LAN=true
      - LAN_CIDR=192.168.55.0/24
      - METRICS_PROMETHEUS=on
      - CONTROL_SERVER=on
      - CONTROL_AUTH_TYPE=basic
      - CONTROL_AUTH_USER=admin
      - CONTROL_AUTH_PASSWORD=changeme
      - SOCKS=off
      # Optional healthcheck/IP validation
      # - DDNS=yourDdnsDomain
      # - IP=yourStaticIp
      # - BEARER=ipInfoAccessToken
      # - HEALTHCHECK=healthchecks.ioId
      # Optional DNS whitelist
      # - WHITELIST_DNS=192.168.1.1,1.1.1.1
    cap_add:
      - NET_ADMIN
      - SYS_PTRACE
    devices:
      - /dev/net/tun
    stdin_open: true
    tty: true
    command: /bin/bash
```

> **Note:** `start.sh` now begins the supervision loop before honoring an overridden `command`, so any custom wrappers (DNS sync, routing scripts, etc.) can still run while the loop keeps reconnecting the VPN and exposing health failures when the tunnel stays down.

## Configuration

Environment variables (defaults shown):

| ENV | Description | Default |
| :--- | :--- | :---: |
| CODE | ExpressVPN activation code | code |
| SERVER | Region ID or `smart` | smart |
| PROTOCOL | VPN protocol | lightwayudp |
| CONNECTION_CHECK_INTERVAL | Seconds between supervision loop checks | 30 |
| RECONNECT_FAILURE_THRESHOLD | Consecutive reconnect failures before marking unhealthy | 3 |
| NETWORK | Network Lock (`on`/`off`) | on |
| ALLOW_LAN | Allow LAN access while Network Lock is on | true |
| LAN_CIDR | Comma-separated LAN CIDRs for return routes | (empty) |
| WHITELIST_DNS | Comma-separated DNS servers to allow via iptables | (empty) |
| DDNS | Domain to compare with ExpressVPN public IP for healthcheck | (empty) |
| IP | Static IP to compare with ExpressVPN public IP for healthcheck | (empty) |
| BEARER | ipinfo.io bearer token (healthcheck and `/v1/ip`) | (empty) |
| HEALTHCHECK | healthchecks.io UUID | (empty) |
| METRICS_PROMETHEUS | Enable metrics exporter (`on`/`off`) | off |
| METRICS_PORT | Metrics port | 9797 |
| METRICS_PATH | Metrics path (absolute, ends with `.cgi`) | /metrics.cgi |
| CONTROL_SERVER | Enable control server (`on`/`off`) | off |
| CONTROL_IP | Control server bind IP | 0.0.0.0 |
| CONTROL_PORT | Control server port | 8000 |
| AUTH_CONFIG | Auth config file path | /expressvpn/config.toml |
| CLOUDFLARE_SPEED_TIMEOUT | Speed test timeout in seconds (control server) | 120 |
| SOCKS | Enable SOCKS5 proxy (`on`/`off`) | off |
| SOCKS_IP | SOCKS bind IP | 0.0.0.0 |
| SOCKS_PORT | SOCKS port | 1080 |
| SOCKS_USER | SOCKS username (leave empty or omit for no auth; legacy `NONE` is treated as empty) | (empty) |
| SOCKS_PASS | SOCKS password (leave empty or omit for no auth; legacy `NONE` is treated as empty) | (empty) |
| SOCKS_WHITELIST | Comma-separated IPs bypassing auth | (empty) |
| SOCKS_AUTH_ONCE | Cache auth by IP (`true`/`false`) | false |
| SOCKS_LOGS | Enable microsocks logs (`true`/`false`) | true |

### Supervision failure flag

The supervision loop writes `/tmp/expressvpn/reconnect-failure.flag` when
`RECONNECT_FAILURE_THRESHOLD` consecutive reconnect attempts fail. The
built-in healthcheck reads that flag and reports `/fail`, which makes Docker
mark the container as unhealthy until the VPN reconnects and clears the flag.

### Pausing

Disconnecting through the control server (`POST /v1/disconnect`, or `PUT /v1/vpn/status` with `stopped`) pauses the VPN. It writes `/tmp/expressvpn/paused`, and while that file exists the supervision loop doesn't reconnect and the healthcheck reports healthy. The next connect through the control server (`POST /v1/connect`, or `PUT /v1/vpn/status` with `running`) clears the pause. Restarting the container also clears it and connects as usual.

With `NETWORK=on` (the default), Network Lock keeps blocking traffic while paused. With it off, traffic goes out unprotected until you reconnect.

## Protocols

Supported values for `PROTOCOL`:

- auto
- lightwayudp (default)
- lightwaytcp
- openvpnudp
- openvpntcp
- wireguard

## Network Lock and LAN Access

- Network Lock is enabled by default (`NETWORK=on`).
- If your kernel does not support Network Lock (minimum 4.9), it will be disabled at runtime.
- `ALLOW_LAN=true` lets LAN traffic through while Network Lock is on.
- Set `LAN_CIDR` (comma-separated) to add return routes for your LAN subnets.
- The metrics and control server ports are opened in the firewall for every interface except the VPN tunnel, so they can't be reached through the VPN.

## SOCKS5 Proxy

Enable the SOCKS5 proxy with:

- `SOCKS=on`
- Optional auth: set both `SOCKS_USER` and `SOCKS_PASS`
- Optional whitelist: `SOCKS_WHITELIST=ip1,ip2`
- Optional cache: `SOCKS_AUTH_ONCE=true`

## Control Server API

Enable the control API with:

- `CONTROL_SERVER=on`
- `CONTROL_IP=0.0.0.0`
- `CONTROL_PORT=8000`
- Authentication, either a roles file or the `CONTROL_AUTH_*` variables (see [Authentication](#authentication))

> **Upgrading:** the control server used to accept requests without credentials when no authentication was configured. It now refuses to start in that case and logs why. Configure authentication, or set `CONTROL_AUTH_TYPE=none` to keep the old open behavior. Anything that can reach the port, including every container sharing this one's network, can then disconnect the VPN or change its settings.

### Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| GET | /v1/status | Connection status, whether it's paused, server, IP |
| GET | /v1/vpn/status | VPN status (`running`/`stopped`) |
| PUT | /v1/vpn/status | Connect, or disconnect and pause (JSON: `{"status": "running"}` or `{"status": "stopped"}`); connecting continues in the background |
| GET | /v1/vpn/settings | VPN settings (protocol, region, allow_lan) |
| POST | /v1/vpn/settings | Update VPN settings (protocol, region, allow_lan) |
| GET | /v1/servers | List available regions |
| GET | /v1/ip | Public IP, country, city and organization from ipinfo.io (uses `BEARER` if set) |
| GET | /v1/publicip/ip | Public IP and location in Gluetun's format (`public_ip`, `region`, `country`, `city`, `location`, `organization`, `postal_code`, `timezone`) |
| GET | /v1/dns | Resolver info and `/etc/resolv.conf` |
| GET | /v1/dns/status | DNS status (`running`/`stopped`) |
| GET | /v1/dnsleak | DNS leak test result |
| GET | /v1/speedtest | Cloudflare speed test (`cloudflare-speed-cli --json`) |
| GET | /v1/health | API health check |
| POST | /v1/connect | Connect to server (JSON: `{ "server": "smart" }`) |
| POST | /v1/disconnect | Disconnect and pause automatic reconnection until the next connect (see [Pausing](#pausing)) |

The speed test endpoint uses `cloudflare-speed-cli` by kavehtehrani:
https://github.com/kavehtehrani/cloudflare-speed-cli

The DNS leak test script is using:
https://github.com/macvk/dnsleaktest

### Authentication

Mount a TOML file at `/expressvpn/config.toml` (or change `AUTH_CONFIG`). Example file: [`example/config.toml.example`](example/config.toml.example).

```toml
[[roles]]
name = "admin"
routes = ["GET /v1/status", "GET /v1/servers", "GET /v1/dns", "GET /v1/ip", "GET /v1/dnsleak", "GET /v1/speedtest", "POST /v1/connect", "POST /v1/disconnect", "GET /v1/health"]
auth = "basic"
username = "admin"
password = "changeme"

[[roles]]
name = "api_user"
routes = ["GET /v1/status", "POST /v1/connect", "POST /v1/disconnect"]
auth = "apikey"
apikey = "your-secret-api-key"
```

Each role's `auth` is `basic` (needs `username` and `password`), `apikey` (needs `apikey`), or `none`. If the file can't be parsed or a role is missing what its `auth` type needs, every request gets a `500` and the reason is logged. Fix the file and the server picks it up without a restart.

If the config file is missing, a single role can be defined via environment variables:

- `CONTROL_AUTH_TYPE` (`basic`, `api_key`, or `none`)
- `CONTROL_AUTH_NAME`
- `CONTROL_AUTH_USER` and `CONTROL_AUTH_PASSWORD` (required for `basic`)
- `CONTROL_API_KEY` (required for `api_key`)
- `CONTROL_AUTH_ROUTES` (comma-separated `METHOD /path`, default `*`)

With no config file and no `CONTROL_AUTH_TYPE`, or with a type that's missing its credentials, the control server doesn't start.

Example request:

```bash
curl -u admin:changeme http://localhost:8000/v1/status
```

For API key auth, send the key with:

```bash
curl -H "X-API-Key: your-secret-api-key" http://localhost:8000/v1/status
```

### Example usage

Update VPN settings:

```bash
curl -X POST http://localhost:8000/v1/vpn/settings \
  -H "Content-Type: application/json" \
  -u admin:changeme \
  -d '{"protocol":"lightwayudp","region":"smart","allow_lan":true}'
```

Connect to a region:

```bash
curl -X POST http://localhost:8000/v1/connect \
  -H "Content-Type: application/json" \
  -u admin:changeme \
  -d '{"server":"germany-frankfurt-1"}'
```

Disconnect:

```bash
curl -X POST http://localhost:8000/v1/disconnect \
  -u admin:changeme
```

## Prometheus Metrics

Enable metrics with:

- `METRICS_PROMETHEUS=on`
- `METRICS_PORT=9797`
- `METRICS_PATH=/metrics.cgi` (absolute and must end with `.cgi`)

Metrics are served on `/metrics.cgi` (or `/metrics`) at the configured port.
If the embedded `httpd` cannot bind the port, a socat fallback server is started.

### Exported metrics

- `expressvpn_connection_status` (0/1)
- `expressvpn_paused` (0/1)
- `expressvpn_connection_state{state}`
- `expressvpn_connection_uptime_seconds`
- `expressvpn_last_state_change_timestamp_seconds`
- `expressvpn_state_changes_total`
- `expressvpn_connect_attempts_total`
- `expressvpn_connect_failures_total`
- `expressvpn_connection_info{server,connected_server,protocol,network_lock}`
- `expressvpn_vpn_ip_info{ip}`
- `expressvpn_public_ip_info{ip}`
- `expressvpn_vpn_interface_info{interface}`
- `expressvpn_vpn_interface_up{interface}`
- `expressvpn_vpn_interface_mtu_bytes{interface}`
- `expressvpn_network_rx_bytes_total{interface}`
- `expressvpn_network_tx_bytes_total{interface}`
- `expressvpn_network_rx_packets_total{interface}`
- `expressvpn_network_tx_packets_total{interface}`
- `expressvpn_network_rx_errors_total{interface}`
- `expressvpn_network_tx_errors_total{interface}`
- `expressvpn_network_rx_dropped_total{interface}`
- `expressvpn_network_tx_dropped_total{interface}`

### Prometheus scrape config example

```yaml
scrape_configs:
  - job_name: expressvpn
    metrics_path: /metrics.cgi
    static_configs:
      - targets: ["expressvpn:9797"]
```

### Grafana dashboard

An example Grafana dashboard is provided at [`example/expressvpn-grafana-dashboard.json`](example/expressvpn-grafana-dashboard.json).
Import it in Grafana and select your Prometheus datasource to view all exported metrics.

## Home Assistant

There are two ways to bring the container into Home Assistant, and they work side by side. Both use the control server, so enable it with an API key role:

```yaml
    environment:
      - CONTROL_SERVER=on
      - CONTROL_AUTH_TYPE=api_key
      - CONTROL_API_KEY=a-long-random-key
```

A disconnect from Home Assistant pauses the VPN until the next connect (see [Pausing](#pausing)).

### Package and blueprint

[`homeassistant/packages/expressvpn.yaml`](homeassistant/packages/expressvpn.yaml) covers the whole API. It adds:

- sensors for connection state, pause state, server, VPN IP, region, and public IP with location
- buttons to reconnect, disconnect, and run the speed and DNS leak tests
- a protocol select and a LAN access switch
- an `ExpressVPN connect` script that takes a region
- download, upload, latency and DNS leak sensors that update when their test buttons are pressed

The speed test takes up to two minutes, so it never runs on a schedule or at startup.

1. Copy the file into your Home Assistant config as `packages/expressvpn.yaml`, and load packages in `configuration.yaml`:

   ```yaml
   homeassistant:
     packages: !include_dir_named packages
   ```

2. Add the API key to `secrets.yaml`:

   ```yaml
   expressvpn_api_key: a-long-random-key
   ```

3. Replace every `http://expressvpn:8000` in the package with an address Home Assistant can reach, then restart Home Assistant.

[`homeassistant/blueprints/automation/expressvpn/vpn_disconnected.yaml`](homeassistant/blueprints/automation/expressvpn/vpn_disconnected.yaml) is an automation blueprint for when the VPN stays disconnected. After a delay you choose, it asks the container to reconnect and runs any actions you add, such as a notification. Import it from **Settings → Automations & Scenes → Blueprints → Import Blueprint** with the file's GitHub URL, or copy it to `blueprints/automation/expressvpn/` in your config. Reconnecting needs the package installed.

### Gluetun integrations

`GET /v1/vpn/status`, `PUT /v1/vpn/status` and `GET /v1/publicip/ip` match Gluetun's control server, so the [gluetun_cc](https://github.com/madcowGit/gluetun_cc) integration from HACS works with it too. It gives a VPN on/off switch, a VPN status sensor, public IP and location sensors, and a map tracker for the exit location. Add it in HACS as a custom repository. Then set its base URL to the control server (for example `http://192.168.1.10:8000`) and its API key to `CONTROL_API_KEY`.

## Healthcheck

The container healthcheck runs every 2 minutes.

- Set `DDNS` or `IP` to compare against the ExpressVPN public IP.
- Optional `BEARER` (ipinfo.io token) improves reliability.
- Optional `HEALTHCHECK` posts status to healthchecks.io.

The healthcheck fails when the VPN isn't connected, or when the supervision loop has flagged repeated reconnect failures. When the VPN is [paused](#pausing), it passes without checking anything and sends nothing to healthchecks.io.

## DNS Leak Check

To avoid DNS leaks, update dependent containers to use the `resolv.conf` from this container after connect.

Run the DNS leak test inside the container:

```bash
curl -s https://raw.githubusercontent.com/macvk/dnsleaktest/refs/heads/master/dnsleaktest.sh | docker exec -i expressvpn bash -s
```

## Servers Available

Set `SERVER=smart` or an ExpressVPN region ID.
On startup with `SERVER=smart`, the container waits briefly for the smart location
to refresh before connecting, so the first connection aligns with the latest smart region.
Unnumbered IDs are retried with `-1`, so values like `usa-new-york` can resolve to
`usa-new-york-1`.
List regions from inside the container:

```bash
expressvpnctl get regions
```

## Troubleshooting

### VPN stuck reconnecting on Fedora (missing `tun0`)

On Fedora hosts the container may loop with `VPN down (missing tun0 or not connected)` even though the `/dev/net/tun` device is mapped correctly.
This happens because the host kernel does not automatically create the `tun0` interface.

**Solution:** create a persistent `tun0` on the host before starting the container:

```bash
sudo tunctl -t tun0
```

Install `tunctl` if it is not present (`dnf install tunctl` or the `usermode-tools` / `tun` package for your Fedora version), then re-run the command and start the container.

> See [issue #59](https://github.com/Misioslav/expressvpn/issues/59) for the original report.

## Building

```bash
./expressbuild.sh 14.3.1.15429 test-repo
```

### Linting

Shell scripts are checked with ShellCheck and the Dockerfile with Hadolint, both run through Docker so nothing needs installing locally. The same check runs in GitHub Actions on every push and pull request.

```bash
./lint.sh
```

## Download

```bash
docker pull misioslav/expressvpn
```
