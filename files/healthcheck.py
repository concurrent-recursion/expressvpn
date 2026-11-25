#!/usr/bin/env python3
"""Docker healthcheck for the ExpressVPN container. Exits 0 when healthy, 1 when not."""

import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request

PAUSE_FLAG = "/tmp/expressvpn/paused"
FAILURE_FLAG = "/tmp/expressvpn/reconnect-failure.flag"
REGION_FILE = "/tmp/expressvpn/region"

# Docker kills the check at the Dockerfile's HEALTHCHECK --timeout (10s) and counts
# that as a failure, so every step shares a budget that finishes before then.
BUDGET_SECONDS = 8.5
STATE_TIMEOUT = 5
DNS_TIMEOUT = 3
PING_TIMEOUT = 3


class Deadline:
    def __init__(self, seconds):
        self.end = time.monotonic() + seconds

    def remaining(self, cap=float("inf")):
        return max(0.0, min(cap, self.end - time.monotonic()))


def connection_state(timeout):
    """The daemon's connection state, or None when expressvpnctl doesn't answer in time."""
    try:
        result = subprocess.run(
            ["expressvpnctl", "get", "connectionstate"],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip()


def resolve_host(host, timeout):
    """First IPv4 address for host (any family if it has none), or None. Bounded by timeout."""
    found = []

    def lookup():
        for family in (socket.AF_INET, socket.AF_UNSPEC):
            try:
                infos = socket.getaddrinfo(host, None, family)
            except (OSError, UnicodeError):
                continue
            if infos:
                found.append(infos[0][4][0])
                return

    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(timeout)
    return found[0] if found else None


def fetch(url, timeout, headers=None):
    """Response body, or None on any failure."""
    if timeout <= 0:
        return None
    request = urllib.request.Request(url, headers={"User-Agent": "expressvpn-healthcheck", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return None


def public_ip(bearer, timeout):
    headers = {"Accept": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    body = fetch("https://ipinfo.io/json", timeout, headers)
    try:
        ip = json.loads(body).get("ip") if body else None
    except (ValueError, AttributeError):
        return None
    return ip if isinstance(ip, str) and ip else None


def reconnect_region(environ):
    """The region last chosen through the control API, else SERVER."""
    try:
        with open(REGION_FILE, encoding="utf-8") as handle:
            region = handle.readline().strip()
    except OSError:
        region = ""
    if re.fullmatch(r"[a-z0-9][a-z0-9-]*", region):
        return region
    return environ.get("SERVER", "") or "smart"


def start_reconnect(server):
    """Reconnect in the background; it can take longer than Docker allows the healthcheck to run."""
    subprocess.Popen(
        [
            "sh",
            "-c",
            'timeout 20 expressvpnctl disconnect; timeout 120 expressvpnctl connect "$1"',
            "reconnect",
            server,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def check(environ, deadline):
    """Return (healthy, message)."""
    if os.path.exists(FAILURE_FLAG):
        return False, "The supervision loop flagged repeated reconnect failures"

    state = connection_state(deadline.remaining(STATE_TIMEOUT))
    if state != "Connected":
        return False, f"VPN not connected (state: {state or 'no response from expressvpnctl'})"

    ddns = environ.get("DDNS", "").strip()
    static_ip = environ.get("IP", "").strip()
    if ddns:
        expected = resolve_host(ddns, deadline.remaining(DNS_TIMEOUT))
        if not expected:
            return False, f"Could not resolve DDNS host {ddns}"
        source = f"DDNS host {ddns}"
    elif static_ip:
        expected, source = static_ip, "IP"
    else:
        return True, "VPN connected"

    current = public_ip(environ.get("BEARER", ""), deadline.remaining() - 1.0)
    if not current:
        return False, "Could not get the public IP from ipinfo.io"
    if current == expected:
        start_reconnect(reconnect_region(environ))
        return False, f"Public IP {current} matches {source}, so traffic is not going through the VPN; reconnecting"
    return True, f"VPN connected; public IP {current} differs from {source}"


def notify(environ, deadline, healthy):
    check_id = environ.get("HEALTHCHECK", "").strip()
    if check_id:
        fetch(f"https://hc-ping.com/{check_id}{'' if healthy else '/fail'}", deadline.remaining(PING_TIMEOUT))


def main(environ=None, budget=BUDGET_SECONDS):
    environ = os.environ if environ is None else environ
    if os.path.exists(PAUSE_FLAG):
        print("VPN paused through the control API")
        return 0

    deadline = Deadline(budget)
    healthy, message = check(environ, deadline)
    print(message)
    notify(environ, deadline, healthy)
    return 0 if healthy else 1


if __name__ == "__main__":
    sys.exit(main())
