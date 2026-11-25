#!/usr/bin/env python3
"""HTTP control API for the ExpressVPN container."""

import base64
import binascii
import contextlib
import hmac
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import tomllib
import traceback
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 64 * 1024
MAX_CONNECTIONS = 32
SOCKET_TIMEOUT_SECONDS = 30

CTL_GET_TIMEOUT = 3
CTL_STATUS_TIMEOUT = 10
CTL_SET_TIMEOUT = 15
CTL_CONNECT_TIMEOUT = 120
HTTP_FETCH_TIMEOUT = 10

PROTOCOLS = ("auto", "lightwayudp", "lightwaytcp", "openvpnudp", "openvpntcp", "wireguard")

RESOLV_CONF = "/etc/resolv.conf"
DNSLEAK_SCRIPT = "/expressvpn/dnsleaktest.sh"
SPEEDTEST_BIN = "cloudflare-speed-cli"
PAUSE_FLAG = "/tmp/expressvpn/paused"
REGION_FILE = "/tmp/expressvpn/region"


def log(message):
    print(f"[control-server] {message}", file=sys.stderr, flush=True)


def timestamp():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(args, timeout, merge_stderr=False, env=None):
    try:
        return subprocess.run(
            args,
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def ctl_get(setting):
    result = run(["expressvpnctl", "get", setting], CTL_GET_TIMEOUT)
    return result.stdout.strip() if result else ""


def ctl(args, timeout):
    result = run(["expressvpnctl", *args], timeout, merge_stderr=True)
    if result is None:
        return False, "expressvpnctl did not respond"
    return result.returncode == 0, result.stdout.rstrip("\n")


def region_candidates(region):
    normalized = region.strip().lower().replace(" ", "-").replace("_", "-")
    normalized = re.sub(r"-+", "-", normalized).strip("-") or "smart"
    candidates = [normalized]
    if normalized != "smart" and not re.search(r"-[0-9]+$", normalized):
        candidates.append(f"{normalized}-1")
    return candidates


def json_field(document, key):
    """Return document[key] as text, treating null and false as absent."""
    value = document.get(key)
    if value is None or value is False:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value)


def parse_json_object(body):
    try:
        document = json.loads(body)
    except ValueError:
        return None
    return document if isinstance(document, dict) else None


def fetch(url, headers=None):
    request = urllib.request.Request(url, headers={"User-Agent": "expressvpn-control-server", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_FETCH_TIMEOUT) as response:
            return response.read().decode("utf-8", errors="replace")
    except (OSError, ValueError, http.client.HTTPException):
        return ""


def env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


class Role:
    def __init__(self, name, auth, username, password, api_key, routes):
        auth = auth.strip().lower()
        self.name = name
        self.auth = "api_key" if auth == "apikey" else auth or "basic"
        self.username = username
        self.password = password
        self.api_key = api_key
        self.routes = [route.strip() for route in routes if route.strip()]

    def allows(self, route):
        return not self.routes or "*" in self.routes or route in self.routes

    def problem(self):
        if self.auth not in ("basic", "api_key", "none"):
            return f"unknown auth type '{self.auth}' (use basic, api_key or none)"
        if self.auth == "basic" and not (self.username and self.password):
            return "basic auth needs a username and password"
        if self.auth == "api_key" and not self.api_key:
            return "api_key auth needs a key"
        return None


class AuthConfigError(Exception):
    pass


def roles_from_toml(path):
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise AuthConfigError(str(exc)) from exc

    entries = data.get("roles", [])
    if not isinstance(entries, list) or not entries:
        raise AuthConfigError("no [[roles]] defined")

    def text(entry, *keys):
        for key in keys:
            value = entry.get(key)
            if value:
                if not isinstance(value, str):
                    raise AuthConfigError(f"role field '{key}' must be a string")
                return value
        return ""

    roles = []
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise AuthConfigError("each role must be a table")
        routes = entry.get("routes") or []
        if not isinstance(routes, list) or not all(isinstance(route, str) for route in routes):
            raise AuthConfigError("role 'routes' must be a list of strings")
        role = Role(
            text(entry, "name"),
            text(entry, "auth"),
            text(entry, "username"),
            text(entry, "password"),
            text(entry, "api_key", "apikey"),
            routes,
        )
        problem = role.problem()
        if problem:
            raise AuthConfigError(f"role '{role.name or index}': {problem}")
        roles.append(role)
    return roles


def roles_from_env(environ):
    auth = environ.get("CONTROL_AUTH_TYPE", "")
    if not auth:
        return []
    routes = environ.get("CONTROL_AUTH_ROUTES", "*").split(",")
    if not any(route.strip() for route in routes):
        routes = ["*"]
    return [
        Role(
            environ.get("CONTROL_AUTH_NAME", "env-role"),
            auth,
            environ.get("CONTROL_AUTH_USER", ""),
            environ.get("CONTROL_AUTH_PASSWORD", ""),
            environ.get("CONTROL_API_KEY", ""),
            routes,
        )
    ]


class AuthConfig:
    """Roles from the TOML file at `path`, reloaded when it changes, else from CONTROL_AUTH_* variables."""

    def __init__(self, path, environ):
        self.path = path
        self.env_roles = roles_from_env(environ)
        self._lock = threading.Lock()
        self._stamp = None
        self._roles = []
        self._error = None

    def roles(self):
        try:
            stat = os.stat(self.path)
        except FileNotFoundError:
            return self.env_roles
        except OSError as exc:
            raise AuthConfigError(str(exc)) from exc

        stamp = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
        with self._lock:
            if stamp != self._stamp:
                self._stamp = stamp
                try:
                    self._roles, self._error = roles_from_toml(self.path), None
                except AuthConfigError as exc:
                    self._roles, self._error = [], exc
                    log(f"Failed to parse auth configuration at {self.path}: {exc}")
            if self._error:
                raise self._error
            return self._roles

    def startup_problem(self):
        """Reason the server must not start, or None. A broken or unreadable roles file is not one: it can be fixed live."""
        try:
            os.stat(self.path)
            return None
        except FileNotFoundError:
            pass
        except OSError:
            return None
        if not self.env_roles:
            return (
                f"no authentication configured. Mount a roles file at {self.path}, or set CONTROL_AUTH_TYPE "
                "to basic (with CONTROL_AUTH_USER and CONTROL_AUTH_PASSWORD) or api_key (with CONTROL_API_KEY). "
                "To allow requests without credentials, set CONTROL_AUTH_TYPE=none."
            )
        problem = self.env_roles[0].problem()
        return f"CONTROL_AUTH_TYPE={self.env_roles[0].auth}: {problem}" if problem else None


def secure_equals(supplied, expected):
    return bool(supplied) and bool(expected) and hmac.compare_digest(supplied.encode(), expected.encode())


def decode_basic(token):
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return "", ""
    username, _, password = decoded.partition(":")
    return username, password


def check_auth(auth_config, route, authorization, api_key):
    """Return None when the request may proceed, else (status, message, extra headers)."""
    try:
        roles = auth_config.roles()
    except AuthConfigError:
        return 500, "Authentication configuration invalid", {}

    if not roles:
        return 500, "Authentication not configured", {}

    basic = re.match(r"[Bb]asic\s+(.+)$", authorization)
    bearer = re.match(r"[Bb]earer\s+(.+)$", authorization)
    route_allowed = False
    challenge = False

    for role in roles:
        if not role.allows(route):
            continue
        route_allowed = True

        if role.auth == "basic":
            challenge = True
            if basic:
                username, password = decode_basic(basic.group(1))
                if secure_equals(username, role.username) and secure_equals(password, role.password):
                    return None
        elif role.auth == "api_key":
            if api_key:
                if secure_equals(api_key, role.api_key):
                    return None
            elif bearer and secure_equals(bearer.group(1), role.api_key):
                return None
        elif role.auth == "none":
            return None

    if not route_allowed:
        return 403, "Route not permitted for configured credentials", {}
    headers = {"WWW-Authenticate": 'Basic realm="ExpressVPN"'} if challenge else {}
    return 401, "Authentication required", headers


def is_paused():
    return os.path.exists(PAUSE_FLAG)


def set_paused(paused):
    """The pause flag tells start.sh's supervisor and the healthcheck that a disconnect was deliberate."""
    if paused:
        os.makedirs(os.path.dirname(PAUSE_FLAG), exist_ok=True)
        with open(PAUSE_FLAG, "a"):
            pass
    else:
        with contextlib.suppress(FileNotFoundError):
            os.remove(PAUSE_FLAG)


def pause_and_disconnect():
    set_paused(True)
    success, message = ctl(["disconnect"], CTL_SET_TIMEOUT)
    if not success:
        set_paused(False)
    return success, message


def get_status(_body):
    result = run(["expressvpnctl", "status"], CTL_STATUS_TIMEOUT)
    if result is None or result.returncode != 0:
        return 200, {"connected": False, "paused": is_paused(), "server": "", "ip": "", "status": "ExpressVPN not running"}
    return 200, {
        "connected": ctl_get("connectionstate") == "Connected",
        "paused": is_paused(),
        "server": ctl_get("region"),
        "ip": ctl_get("vpnip"),
        "status": result.stdout.rstrip("\n"),
    }


def get_vpn_status(_body):
    return 200, {"status": "running" if ctl_get("connectionstate") == "Connected" else "stopped"}


def get_vpn_settings(_body):
    return 200, {
        "protocol": ctl_get("protocol"),
        "region": ctl_get("region"),
        "allow_lan": ctl_get("allowlan"),
    }


def set_region(region):
    for candidate in region_candidates(region):
        ok, _ = ctl(["set", "region", candidate], CTL_SET_TIMEOUT)
        if ok:
            return candidate
    return None


def update_vpn_settings(body):
    if not body:
        return 400, {"success": False, "error": "Missing JSON body"}

    document = parse_json_object(body) or {}
    protocol = json_field(document, "protocol").lower()
    region = json_field(document, "region")
    allow_lan = document.get("allow_lan")
    allow_lan = "" if allow_lan is None else (json.dumps(allow_lan) if isinstance(allow_lan, bool) else str(allow_lan)).lower()

    if not (protocol or region or allow_lan):
        return 400, {"success": False, "error": "No supported settings provided"}
    if protocol and protocol not in PROTOCOLS:
        return 400, {"success": False, "error": f"Unsupported protocol: {protocol}"}
    if allow_lan and allow_lan not in ("true", "false"):
        return 400, {"success": False, "error": "allow_lan must be true or false"}

    applied, errors = [], []
    if protocol:
        (applied if ctl(["set", "protocol", protocol], CTL_SET_TIMEOUT)[0] else errors).append("protocol")
    if region:
        resolved = set_region(region)
        if resolved:
            applied.append("region")
            region = resolved
            remember_region(resolved)
        else:
            errors.append("region")
    if allow_lan:
        (applied if ctl(["set", "allowlan", allow_lan], CTL_SET_TIMEOUT)[0] else errors).append("allow_lan")

    if errors:
        return 500, {"success": False, "errors": errors, "applied": applied}
    return 200, {"success": True, "applied": applied, "region": region}


def get_servers(_body):
    result = run(["expressvpnctl", "get", "regions"], CTL_STATUS_TIMEOUT)
    if result is None or result.returncode != 0:
        return 200, []
    return 200, [line for line in result.stdout.split("\n") if line]


def ipinfo():
    headers = {"Accept": "application/json"}
    bearer = os.environ.get("BEARER", "")
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    info = parse_json_object(fetch("https://ipinfo.io/json", headers)) or {}
    if not json_field(info, "ip"):
        info = {"ip": fetch("https://ipinfo.io/ip").strip()}
    return info


def get_public_ip(_body):
    info = ipinfo()
    return 200, {
        "ip": json_field(info, "ip"),
        "country": json_field(info, "country"),
        "city": json_field(info, "city"),
        "organization": json_field(info, "org"),
        "timestamp": timestamp(),
    }


def get_public_ip_short(_body):
    """Field names follow Gluetun's `/v1/publicip/ip` so Gluetun clients can read it."""
    info = ipinfo()
    return 200, {
        "public_ip": json_field(info, "ip"),
        "region": json_field(info, "region"),
        "country": json_field(info, "country"),
        "city": json_field(info, "city"),
        "location": json_field(info, "loc"),
        "organization": json_field(info, "org"),
        "postal_code": json_field(info, "postal"),
        "timezone": json_field(info, "timezone"),
    }


def dns_info():
    try:
        with open(RESOLV_CONF, encoding="utf-8", errors="replace") as handle:
            content = handle.read()
    except OSError:
        content = ""
    servers = []
    for line in content.splitlines():
        match = re.match(r"nameserver\s+(\S+)", line.strip())
        if match:
            servers.append(match.group(1))
    return {"dns_servers": servers, "resolv_conf": content.rstrip("\n")}


def get_dns(_body):
    return 200, dns_info()


def get_dns_status(_body):
    return 200, {"status": "running" if dns_info()["dns_servers"] else "stopped"}


def run_dns_leak_test(_body):
    timeout_secs = env_int("DNS_LEAK_TIMEOUT", 30)
    result = run(
        ["timeout", "-k", "5", str(timeout_secs), "bash", DNSLEAK_SCRIPT],
        timeout_secs + 10,
        merge_stderr=True,
        env={**os.environ, "DNSLEAK_OUTPUT": "json"},
    )
    raw = result.stdout.rstrip("\n") if result else ""
    entries = None
    if result is not None and result.returncode == 0:
        try:
            entries = json.loads(raw)
        except ValueError:
            entries = None
    if not isinstance(entries, list):
        return 200, {"error": "DNS leak test failed", "raw_output": raw, "timestamp": timestamp()}

    entries = [entry for entry in entries if isinstance(entry, dict)]
    ip_info = next((entry for entry in entries if entry.get("type") == "ip"), {})
    conclusion = next((entry.get("ip") or "" for entry in entries if entry.get("type") == "conclusion"), "")
    return 200, {
        "dns_servers_found": [entry.get("ip") for entry in entries if entry.get("type") == "dns"],
        "ip_info": ip_info,
        "conclusion": conclusion,
        "raw_output": raw,
        "timestamp": timestamp(),
    }


def run_speed_test(_body):
    if not shutil.which(SPEEDTEST_BIN):
        return 200, {"error": "cloudflare-speed-cli not installed"}
    timeout_secs = env_int("CLOUDFLARE_SPEED_TIMEOUT", 120)
    result = run(
        ["timeout", "-k", "5", str(timeout_secs), SPEEDTEST_BIN, "--json"],
        timeout_secs + 10,
        merge_stderr=True,
    )
    raw = result.stdout.rstrip("\n") if result else ""
    if result is None or result.returncode != 0:
        return 200, {"error": "cloudflare-speed-cli failed", "raw_output": raw, "timestamp": timestamp()}

    lines = []
    for line in raw.split("\n"):
        if re.match(r"Saved:\s", line):
            break
        lines.append(line)
    return 200, "\n".join(lines)


def get_health(_body):
    return 200, {"status": "ok", "timestamp": timestamp()}


def remember_region(region):
    """start.sh's supervisor and the healthcheck reconnect to this region instead of SERVER."""
    directory = os.path.dirname(REGION_FILE)
    temp_path = None
    try:
        os.makedirs(directory, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", dir=directory, prefix=".region-", delete=False) as handle:
            temp_path = handle.name
            handle.write(f"{region}\n")
        os.chmod(temp_path, 0o644)
        os.replace(temp_path, REGION_FILE)
    except OSError as exc:
        log(f"Unable to record {region} as the region to reconnect to: {exc}")
        if temp_path:
            with contextlib.suppress(OSError):
                os.remove(temp_path)


def remembered_region():
    try:
        with open(REGION_FILE, encoding="utf-8") as handle:
            region = handle.readline().strip()
    except OSError:
        return ""
    return region if re.fullmatch(r"[a-z0-9][a-z0-9-]*", region) else ""


def connect_region(server):
    success, message = False, ""
    for candidate in region_candidates(server or "smart"):
        success, message = ctl(["connect", candidate], CTL_CONNECT_TIMEOUT)
        if success:
            remember_region(candidate)
            return True, message, candidate
    return False, message, ""


def connect(body):
    server = json_field(parse_json_object(body) or {}, "server") if body else ""
    set_paused(False)
    success, message, resolved = connect_region(server)
    return 200, {"success": success, "message": message, "server": resolved}


def disconnect(_body):
    success, message = pause_and_disconnect()
    return 200, {"success": success, "message": message, "paused": success}


def connect_in_background(region):
    success, message, resolved = connect_region(region)
    log(f"Connect to {resolved or region} {'succeeded' if success else 'failed'}: {message}")


def set_vpn_status(body):
    """Gluetun-compatible `PUT /v1/vpn/status`, so Gluetun clients can start and stop the VPN."""
    status = json_field(parse_json_object(body) or {}, "status").lower() if body else ""
    if status == "stopped":
        success, message = pause_and_disconnect()
        return (200, {"outcome": "stopped"}) if success else (500, {"error": message or "Disconnect failed"})
    if status == "running":
        region = remembered_region() or ctl_get("region") or os.environ.get("SERVER", "smart")
        set_paused(False)
        threading.Thread(target=connect_in_background, args=(region,), daemon=True).start()
        return 200, {"outcome": "connecting"}
    return 400, {"error": 'status must be "running" or "stopped"'}


ROUTES = {
    "GET /v1/status": get_status,
    "GET /v1/vpn/status": get_vpn_status,
    "PUT /v1/vpn/status": set_vpn_status,
    "GET /v1/vpn/settings": get_vpn_settings,
    "POST /v1/vpn/settings": update_vpn_settings,
    "GET /v1/ip": get_public_ip,
    "GET /v1/publicip/ip": get_public_ip_short,
    "GET /v1/dns": get_dns,
    "GET /v1/dns/status": get_dns_status,
    "GET /v1/dnsleak": run_dns_leak_test,
    "GET /v1/speedtest": run_speed_test,
    "GET /v1/servers": get_servers,
    "GET /v1/health": get_health,
    "POST /v1/connect": connect,
    "POST /v1/disconnect": disconnect,
}


class ControlHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "expressvpn-control"
    sys_version = ""
    timeout = SOCKET_TIMEOUT_SECONDS

    def log_message(self, format, *args):
        log(f"{self.address_string()} {format % args}")

    def send_error(self, code, message=None, explain=None):
        self.log_error("code %d, message %s", code, message)
        self.respond(code, {"error": message or self.responses.get(code, ("Error",))[0]})

    def respond(self, code, payload, headers=None):
        body = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
        data = body.encode("utf-8")
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def body_length(self):
        if self.headers.get("Transfer-Encoding"):
            return None, (400, "Transfer-Encoding is not supported; send Content-Length")
        raw = self.headers.get("Content-Length", "0").strip() or "0"
        if not raw.isascii() or not raw.isdigit():
            return None, (400, "Invalid Content-Length")
        length = int(raw)
        if length > MAX_BODY_BYTES:
            return None, (413, f"Request body exceeds {MAX_BODY_BYTES} bytes")
        return length, None

    def dispatch(self):
        try:
            self.handle_request()
        except Exception:  # noqa: BLE001
            log(f"Unhandled error for {self.command} {self.path}:\n{traceback.format_exc()}")
            self.respond(500, {"error": "Internal server error"})

    def handle_request(self):
        length, error = self.body_length()
        if error:
            self.respond(error[0], {"error": error[1]})
            return

        path = self.path.split("?", 1)[0] or "/"
        route = f"{self.command.upper()} {path}"
        denied = check_auth(
            self.server.auth_config,
            route,
            self.headers.get("Authorization", "").strip(),
            self.headers.get("X-API-Key", "").strip(),
        )
        if denied:
            status, message, headers = denied
            self.respond(status, {"error": message}, headers)
            return

        handler = ROUTES.get(route)
        if handler is None:
            self.respond(404, {"error": "Endpoint not found"})
            return

        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        status, payload = handler(body)
        self.respond(status, payload)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = dispatch


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, auth_config):
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, ControlHandler)
        self.auth_config = auth_config
        self.connections = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            log(f"Too many open connections; dropping {client_address[0]}")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()

    def handle_error(self, request, client_address):
        log(f"Connection error from {client_address[0]}: {sys.exc_info()[1]}")


def main():
    host = os.environ.get("CONTROL_IP", "0.0.0.0")
    port = env_int("CONTROL_PORT", 8000)
    auth_config = AuthConfig(os.environ.get("AUTH_CONFIG", "/expressvpn/config.toml"), os.environ)

    problem = auth_config.startup_problem()
    if problem:
        log(f"Not starting: {problem}")
        return 1
    try:
        roles = auth_config.roles()
    except AuthConfigError:
        roles = []
    for role in roles:
        if role.auth == "none":
            log(f"WARNING: role '{role.name}' accepts requests without credentials for: {', '.join(role.routes) or '*'}")

    try:
        server = ControlServer((host, port), auth_config)
    except OSError as exc:
        log(f"Unable to listen on {host}:{port}: {exc}")
        return 1

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    log(f"Starting ExpressVPN control server on {host}:{port}")
    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        log("Shutting down control server")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
