import base64
import contextlib
import http.client
import importlib.util
import json
import os
import socket
import stat
import tempfile
import textwrap
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("control_server", REPO / "files" / "control-server.py")
control_server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control_server)

STUB_EXPRESSVPNCTL = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys

    state_path = os.environ["STUB_STATE"]
    with open(state_path) as handle:
        state = json.load(handle)
    with open(os.environ["STUB_LOG"], "a") as handle:
        handle.write(" ".join(sys.argv[1:]) + "\\n")

    regions = ["smart", "usa-new-york-1", "uk-london"]
    args = sys.argv[1:]
    if state.get("daemon_down"):
        print("Timed out after 5 sec")
        sys.exit(2)
    if args == ["status"]:
        print("Connected to Smart (usa-new-york)\\n\\nProtocol in use: LightwayUdp")
    elif args[:1] == ["get"]:
        values = {
            "connectionstate": "Connected",
            "region": state["region"],
            "vpnip": "10.0.0.2",
            "protocol": state["protocol"],
            "allowlan": state["allowlan"],
            "regions": "\\n".join(regions),
        }
        print(values[args[1]])
    elif args[:2] == ["set", "region"] or args[:1] == ["connect"]:
        if args[-1] not in regions:
            print(f"Unknown region: {args[-1]}")
            sys.exit(1)
        state["region"] = args[-1]
        print(f"Connected to {args[-1]}" if args[0] == "connect" else "")
    elif args[:1] == ["set"]:
        state[args[1]] = args[2]
    elif args == ["disconnect"]:
        if state.get("disconnect_fails"):
            print("Not connected")
            sys.exit(1)
        print("Disconnected")
    with open(state_path, "w") as handle:
        json.dump(state, handle)
    """
)

STUB_SPEEDTEST = textwrap.dedent(
    """\
    #!/bin/sh
    printf '{"download_mbps": 100}\\nSaved: /root/results.json\\n'
    """
)


IPINFO = {
    "ip": "1.2.3.4",
    "city": "Amsterdam",
    "region": "North Holland",
    "country": "NL",
    "loc": "52.3740,4.8897",
    "org": "AS1 Example",
    "postal": "1012",
    "timezone": "Europe/Amsterdam",
}


def write_executable(path, content):
    path.write_text(content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class ControlServerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        write_executable(bin_dir / "expressvpnctl", STUB_EXPRESSVPNCTL)
        write_executable(bin_dir / "cloudflare-speed-cli", STUB_SPEEDTEST)

        self.state = self.tmp / "state.json"
        self.calls = self.tmp / "calls.log"
        self.state.write_text(json.dumps({"region": "smart", "protocol": "lightwayudp", "allowlan": "true"}))
        self.calls.write_text("")
        self.resolv = self.tmp / "resolv.conf"
        self.resolv.write_text("# generated\nnameserver 10.0.0.1\n  nameserver 10.0.0.53\n")

        patcher = unittest.mock.patch.dict(
            os.environ,
            {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "STUB_STATE": str(self.state),
                "STUB_LOG": str(self.calls),
            },
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        for name, value in {
            "RESOLV_CONF": str(self.resolv),
            "PAUSE_FLAG": str(self.tmp / "expressvpn" / "paused"),
            "REGION_FILE": str(self.tmp / "expressvpn" / "region"),
            "log": lambda message: None,
        }.items():
            patch = unittest.mock.patch.object(control_server, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    @contextlib.contextmanager
    def serve(self, config_path=None, environ=None):
        auth = control_server.AuthConfig(
            str(config_path or self.tmp / "missing.toml"),
            {"CONTROL_AUTH_TYPE": "none"} if environ is None else environ,
        )
        server = control_server.ControlServer(("127.0.0.1", 0), auth)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            server.server_close()

    def request(self, port, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        payload = json.dumps(body) if isinstance(body, (dict, list)) else body
        conn.request(method, path, body=payload, headers=headers or {})
        response = conn.getresponse()
        data = response.read().decode()
        conn.close()
        try:
            parsed = json.loads(data) if data else None
        except ValueError:
            parsed = data
        return response.status, parsed, response

    def raw_request(self, port, raw):
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            sock.sendall(raw)
            chunks = []
            while chunk := sock.recv(65536):
                chunks.append(chunk)
        head, _, body = b"".join(chunks).decode().partition("\r\n\r\n")
        return int(head.split()[1]), json.loads(body) if body else None

    def ctl_calls(self):
        return self.calls.read_text().splitlines()


def basic(user, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


class RequestParsingTests(ControlServerTestCase):
    def test_content_length_expression_is_rejected_without_running_it(self):
        marker = self.tmp / "pwned"
        with self.serve() as port:
            status, body = self.raw_request(
                port,
                f"GET /v1/health HTTP/1.1\r\nContent-Length: PATH[$(touch {marker})]\r\n\r\n".encode(),
            )
        self.assertEqual(status, 400)
        self.assertEqual(body, {"error": "Invalid Content-Length"})
        self.assertFalse(marker.exists())

    def test_injection_is_rejected_before_auth(self):
        with self.serve(environ={"CONTROL_AUTH_TYPE": "basic", "CONTROL_AUTH_USER": "a", "CONTROL_AUTH_PASSWORD": "b"}) as port:
            status, _ = self.raw_request(port, b"GET /v1/status HTTP/1.1\r\nContent-Length: -1\r\n\r\n")
        self.assertEqual(status, 400)

    def test_oversized_body_is_rejected(self):
        with self.serve() as port:
            status, _ = self.raw_request(
                port, b"POST /v1/connect HTTP/1.1\r\nContent-Length: 10000000\r\n\r\n"
            )
        self.assertEqual(status, 413)
        self.assertNotIn("connect", " ".join(self.ctl_calls()))

    def test_chunked_body_is_rejected(self):
        with self.serve() as port:
            status, _ = self.raw_request(
                port, b"POST /v1/connect HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
        self.assertEqual(status, 400)

    def test_unknown_route_is_404(self):
        with self.serve() as port:
            self.assertEqual(self.request(port, "GET", "/nope")[:2], (404, {"error": "Endpoint not found"}))
            self.assertEqual(self.request(port, "DELETE", "/v1/status")[0], 404)
            self.assertEqual(self.request(port, "PUT", "/v1/status")[0], 404)

    def test_query_string_is_ignored_for_routing(self):
        with self.serve() as port:
            self.assertEqual(self.request(port, "GET", "/v1/health?x=1")[0], 200)

    def test_responses_close_the_connection(self):
        with self.serve() as port:
            _, _, response = self.request(port, "GET", "/v1/health")
        self.assertEqual(response.getheader("Connection"), "close")
        self.assertEqual(response.getheader("Content-Type"), "application/json")


class AuthTests(ControlServerTestCase):
    def write_config(self, content):
        path = self.tmp / "config.toml"
        path.write_text(textwrap.dedent(content))
        return path

    def test_denies_when_no_auth_configured(self):
        with self.serve(environ={}) as port:
            self.assertEqual(
                self.request(port, "GET", "/v1/status")[:2], (500, {"error": "Authentication not configured"})
            )

    def test_auth_type_is_case_insensitive(self):
        env = {"CONTROL_AUTH_TYPE": "Basic", "CONTROL_AUTH_USER": "admin", "CONTROL_AUTH_PASSWORD": "pw"}
        with self.serve(environ=env) as port:
            self.assertEqual(self.request(port, "GET", "/v1/status", headers=basic("admin", "pw"))[0], 200)

    def test_basic_auth_from_env(self):
        env = {"CONTROL_AUTH_TYPE": "basic", "CONTROL_AUTH_USER": "admin", "CONTROL_AUTH_PASSWORD": "p:w"}
        with self.serve(environ=env) as port:
            status, body, response = self.request(port, "GET", "/v1/status")
            self.assertEqual((status, body), (401, {"error": "Authentication required"}))
            self.assertEqual(response.getheader("WWW-Authenticate"), 'Basic realm="ExpressVPN"')
            self.assertEqual(self.request(port, "GET", "/v1/status", headers=basic("admin", "wrong"))[0], 401)
            self.assertEqual(self.request(port, "GET", "/v1/status", headers=basic("admin", "p:w"))[0], 200)
            self.assertEqual(
                self.request(port, "GET", "/v1/status", headers={"Authorization": "Basic !!notbase64"})[0], 401
            )

    def test_empty_credentials_never_match(self):
        env = {"CONTROL_AUTH_TYPE": "basic"}
        with self.serve(environ=env) as port:
            self.assertEqual(self.request(port, "GET", "/v1/status", headers=basic("", ""))[0], 401)

    def test_env_routes_limit_access(self):
        env = {
            "CONTROL_AUTH_TYPE": "api_key",
            "CONTROL_API_KEY": "secret",
            "CONTROL_AUTH_ROUTES": "GET /v1/status, GET /v1/health",
        }
        with self.serve(environ=env) as port:
            key = {"X-API-Key": "secret"}
            self.assertEqual(self.request(port, "GET", "/v1/health", headers=key)[0], 200)
            status, body, _ = self.request(port, "POST", "/v1/disconnect", headers=key)
            self.assertEqual(
                (status, body), (403, {"error": "Route not permitted for configured credentials"})
            )
            self.assertNotIn("disconnect", self.ctl_calls())

    def test_toml_roles(self):
        config = self.write_config(
            """
            [[roles]]
            name = "admin"
            routes = ["*"]
            auth = "basic"
            username = "admin"
            password = "changeme"

            [[roles]]
            name = "api_user"
            routes = ["GET /v1/status"]
            auth = "apikey"
            apikey = "your-secret-api-key"
            """
        )
        with self.serve(config) as port:
            self.assertEqual(self.request(port, "POST", "/v1/disconnect", headers=basic("admin", "changeme"))[0], 200)
            self.assertEqual(
                self.request(port, "GET", "/v1/status", headers={"X-API-Key": "your-secret-api-key"})[0], 200
            )
            self.assertEqual(
                self.request(port, "GET", "/v1/status", headers={"Authorization": "Bearer your-secret-api-key"})[0],
                200,
            )
            self.assertEqual(
                self.request(port, "GET", "/v1/status", headers={"X-API-Key": "wrong"})[0], 401
            )

    def test_wrong_api_key_header_does_not_fall_back_to_bearer(self):
        env = {"CONTROL_AUTH_TYPE": "apikey", "CONTROL_API_KEY": "secret"}
        with self.serve(environ=env) as port:
            headers = {"X-API-Key": "wrong", "Authorization": "Bearer secret"}
            self.assertEqual(self.request(port, "GET", "/v1/status", headers=headers)[0], 401)

    def test_none_auth_role(self):
        with self.serve(environ={"CONTROL_AUTH_TYPE": "none", "CONTROL_AUTH_ROUTES": "GET /v1/health"}) as port:
            self.assertEqual(self.request(port, "GET", "/v1/health")[0], 200)
            self.assertEqual(self.request(port, "GET", "/v1/status")[0], 403)

    def test_invalid_config_fails_closed(self):
        config = self.write_config("[[roles]\nbroken")
        with self.serve(config) as port:
            status, body, _ = self.request(port, "GET", "/v1/health")
        self.assertEqual((status, body), (500, {"error": "Authentication configuration invalid"}))

    def test_config_without_roles_fails_closed(self):
        config = self.write_config("# nothing here\n")
        with self.serve(config) as port:
            self.assertEqual(self.request(port, "GET", "/v1/health")[0], 500)

    def test_config_with_unusable_role_fails_closed(self):
        for content in (
            '[[roles]]\nauth = "token"\napikey = "x"\n',
            '[[roles]]\nauth = "basic"\nusername = "admin"\n',
            '[[roles]]\nauth = "apikey"\n',
        ):
            with self.subTest(content=content), self.serve(self.write_config(content)) as port:
                self.assertEqual(self.request(port, "GET", "/v1/health")[0], 500)

    def test_config_reloads_when_changed(self):
        config = self.write_config('[[roles]]\nauth = "apikey"\napikey = "one"\n')
        with self.serve(config) as port:
            self.assertEqual(self.request(port, "GET", "/v1/health", headers={"X-API-Key": "one"})[0], 200)
            config.write_text('[[roles]]\nauth = "apikey"\napikey = "two-longer"\n')
            self.assertEqual(self.request(port, "GET", "/v1/health", headers={"X-API-Key": "one"})[0], 401)
            self.assertEqual(self.request(port, "GET", "/v1/health", headers={"X-API-Key": "two-longer"})[0], 200)


class PauseTests(ControlServerTestCase):
    def paused(self):
        return (self.tmp / "expressvpn" / "paused").exists()

    def test_disconnect_pauses_until_connect(self):
        with self.serve() as port:
            self.request(port, "POST", "/v1/disconnect")
            self.assertTrue(self.paused())
            self.assertTrue(self.request(port, "GET", "/v1/status")[1]["paused"])
            self.request(port, "POST", "/v1/connect", {"server": "uk-london"})
            self.assertFalse(self.paused())
            self.assertFalse(self.request(port, "GET", "/v1/status")[1]["paused"])

    def test_gluetun_stop_and_start_toggle_pause(self):
        with self.serve() as port:
            self.request(port, "PUT", "/v1/vpn/status", {"status": "stopped"})
            self.assertTrue(self.paused())
            self.request(port, "PUT", "/v1/vpn/status", {"status": "running"})
            self.assertFalse(self.paused())

    def test_failed_disconnect_does_not_pause(self):
        self.state.write_text(json.dumps({"region": "smart", "protocol": "auto", "allowlan": "true", "disconnect_fails": True}))
        with self.serve() as port:
            body = self.request(port, "POST", "/v1/disconnect")[1]
            self.assertEqual((body["success"], body["paused"]), (False, False))
            self.assertEqual(self.request(port, "PUT", "/v1/vpn/status", {"status": "stopped"})[0], 500)
        self.assertFalse(self.paused())


class ReconnectRegionTests(ControlServerTestCase):
    def remembered(self):
        path = self.tmp / "expressvpn" / "region"
        return path.read_text() if path.exists() else None

    def test_connect_remembers_resolved_region(self):
        with self.serve() as port:
            self.request(port, "POST", "/v1/connect", {"server": "usa-new-york"})
        self.assertEqual(self.remembered(), "usa-new-york-1\n")

    def test_failed_connect_keeps_previous_region(self):
        with self.serve() as port:
            self.request(port, "POST", "/v1/connect", {"server": "uk-london"})
            self.request(port, "POST", "/v1/connect", {"server": "atlantis"})
        self.assertEqual(self.remembered(), "uk-london\n")

    def test_settings_region_change_is_remembered(self):
        with self.serve() as port:
            self.request(port, "POST", "/v1/vpn/settings", {"region": "uk london"})
        self.assertEqual(self.remembered(), "uk-london\n")

    def test_gluetun_start_uses_remembered_region(self):
        (self.tmp / "expressvpn").mkdir()
        (self.tmp / "expressvpn" / "region").write_text("uk-london\n")
        with self.serve() as port:
            self.request(port, "PUT", "/v1/vpn/status", {"status": "running"})
            for _ in range(50):
                if "connect uk-london" in self.ctl_calls():
                    break
                time.sleep(0.1)
        self.assertIn("connect uk-london", self.ctl_calls())

    def test_unwritable_region_file_does_not_break_connect(self):
        with unittest.mock.patch.object(control_server, "REGION_FILE", "/proc/not-writable/region"), self.serve() as port:
            self.assertTrue(self.request(port, "POST", "/v1/connect", {"server": "uk-london"})[1]["success"])


class StartupTests(ControlServerTestCase):
    def startup_problem(self, environ, config=None):
        return control_server.AuthConfig(str(config or self.tmp / "missing.toml"), environ).startup_problem()

    def test_refuses_to_start_without_auth(self):
        missing = str(self.tmp / "missing.toml")
        with unittest.mock.patch.dict(os.environ, {"AUTH_CONFIG": missing, "CONTROL_PORT": "0"}, clear=True):
            self.assertEqual(control_server.main(), 1)
        self.assertIn("CONTROL_AUTH_TYPE=none", self.startup_problem({}))

    def test_refuses_unusable_env_role(self):
        self.assertIn("username and password", self.startup_problem({"CONTROL_AUTH_TYPE": "basic"}))
        self.assertIn("needs a key", self.startup_problem({"CONTROL_AUTH_TYPE": "api_key"}))
        self.assertIn("unknown auth type", self.startup_problem({"CONTROL_AUTH_TYPE": "token"}))

    def test_unreadable_config_starts_and_fails_closed(self):
        locked = self.tmp / "locked"
        locked.mkdir()
        config = locked / "config.toml"
        config.write_text('[[roles]]\nauth = "apikey"\napikey = "k"\n')
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o700)
        if os.access(config, os.R_OK):
            self.skipTest("running as root, so permissions are not enforced")
        self.assertIsNone(self.startup_problem({}, config))
        with self.serve(config) as port:
            self.assertEqual(
                self.request(port, "GET", "/v1/health", headers={"X-API-Key": "k"})[:2],
                (500, {"error": "Authentication configuration invalid"}),
            )

    def test_starts_with_usable_auth(self):
        self.assertIsNone(self.startup_problem({"CONTROL_AUTH_TYPE": "none"}))
        self.assertIsNone(self.startup_problem({"CONTROL_AUTH_TYPE": "apikey", "CONTROL_API_KEY": "k"}))
        config = self.tmp / "config.toml"
        config.write_text("broken")
        self.assertIsNone(self.startup_problem({}, config))


class EndpointTests(ControlServerTestCase):
    def test_status(self):
        with self.serve() as port:
            status, body, _ = self.request(port, "GET", "/v1/status")
        self.assertEqual(status, 200)
        self.assertEqual(
            body,
            {
                "connected": True,
                "paused": False,
                "server": "smart",
                "ip": "10.0.0.2",
                "status": "Connected to Smart (usa-new-york)\n\nProtocol in use: LightwayUdp",
            },
        )

    def test_status_when_daemon_down(self):
        self.state.write_text(json.dumps({"daemon_down": True}))
        with self.serve() as port:
            body = self.request(port, "GET", "/v1/status")[1]
        self.assertEqual(body, {"connected": False, "paused": False, "server": "", "ip": "", "status": "ExpressVPN not running"})

    def test_vpn_status_and_settings(self):
        with self.serve() as port:
            self.assertEqual(self.request(port, "GET", "/v1/vpn/status")[1], {"status": "running"})
            self.assertEqual(
                self.request(port, "GET", "/v1/vpn/settings")[1],
                {"protocol": "lightwayudp", "region": "smart", "allow_lan": "true"},
            )

    def test_servers(self):
        with self.serve() as port:
            self.assertEqual(self.request(port, "GET", "/v1/servers")[1], ["smart", "usa-new-york-1", "uk-london"])

    def test_update_settings(self):
        with self.serve() as port:
            status, body, _ = self.request(
                port,
                "POST",
                "/v1/vpn/settings",
                {"protocol": "WireGuard", "region": "USA New_York", "allow_lan": False},
            )
        self.assertEqual((status, body), (200, {"success": True, "applied": ["protocol", "region", "allow_lan"], "region": "usa-new-york-1"}))
        self.assertIn("set protocol wireguard", self.ctl_calls())
        self.assertIn("set allowlan false", self.ctl_calls())

    def test_update_settings_validates_before_applying(self):
        with self.serve() as port:
            status, body, _ = self.request(
                port, "POST", "/v1/vpn/settings", {"protocol": "wireguard", "allow_lan": "maybe"}
            )
        self.assertEqual((status, body), (400, {"success": False, "error": "allow_lan must be true or false"}))
        self.assertEqual(self.ctl_calls(), [])

    def test_update_settings_errors(self):
        with self.serve() as port:
            self.assertEqual(
                self.request(port, "POST", "/v1/vpn/settings")[:2],
                (400, {"success": False, "error": "Missing JSON body"}),
            )
            self.assertEqual(
                self.request(port, "POST", "/v1/vpn/settings", {"other": 1})[:2],
                (400, {"success": False, "error": "No supported settings provided"}),
            )
            self.assertEqual(
                self.request(port, "POST", "/v1/vpn/settings", {"protocol": "pptp"})[:2],
                (400, {"success": False, "error": "Unsupported protocol: pptp"}),
            )
            self.assertEqual(
                self.request(port, "POST", "/v1/vpn/settings", {"region": "atlantis"})[:2],
                (500, {"success": False, "errors": ["region"], "applied": []}),
            )

    def test_connect_resolves_region(self):
        with self.serve() as port:
            body = self.request(port, "POST", "/v1/connect", {"server": "usa-new-york"})[1]
        self.assertEqual(body, {"success": True, "message": "Connected to usa-new-york-1", "server": "usa-new-york-1"})
        self.assertEqual(self.ctl_calls(), ["connect usa-new-york", "connect usa-new-york-1"])

    def test_connect_defaults_to_smart(self):
        with self.serve() as port:
            self.assertEqual(self.request(port, "POST", "/v1/connect")[1]["server"], "smart")
            self.assertEqual(self.request(port, "POST", "/v1/connect", "not json")[1]["server"], "smart")

    def test_connect_cannot_pass_options(self):
        with self.serve() as port:
            body = self.request(port, "POST", "/v1/connect", {"server": "--help"})[1]
        self.assertFalse(body["success"])
        self.assertEqual(self.ctl_calls(), ["connect help", "connect help-1"])

    def test_disconnect(self):
        with self.serve() as port:
            self.assertEqual(
                self.request(port, "POST", "/v1/disconnect")[1],
                {"success": True, "message": "Disconnected", "paused": True},
            )

    def test_dns(self):
        with self.serve() as port:
            self.assertEqual(
                self.request(port, "GET", "/v1/dns")[1],
                {
                    "dns_servers": ["10.0.0.1", "10.0.0.53"],
                    "resolv_conf": "# generated\nnameserver 10.0.0.1\n  nameserver 10.0.0.53",
                },
            )
            self.assertEqual(self.request(port, "GET", "/v1/dns/status")[1], {"status": "running"})


    def fake_ipinfo(self, json_body):
        calls = []

        def fetch(url, headers=None):
            calls.append((url, headers or {}))
            return {"https://ipinfo.io/json": json_body, "https://ipinfo.io/ip": "5.6.7.8\n"}[url]

        return unittest.mock.patch.object(control_server, "fetch", fetch), calls

    def test_public_ip_uses_gluetun_field_names(self):
        fake_fetch, _ = self.fake_ipinfo(json.dumps(IPINFO))
        with fake_fetch, self.serve() as port:
            body = self.request(port, "GET", "/v1/publicip/ip")[1]
        self.assertEqual(
            body,
            {
                "public_ip": "1.2.3.4",
                "region": "North Holland",
                "country": "NL",
                "city": "Amsterdam",
                "location": "52.3740,4.8897",
                "organization": "AS1 Example",
                "postal_code": "1012",
                "timezone": "Europe/Amsterdam",
            },
        )

    def test_public_ip_details_and_bearer(self):
        fake_fetch, calls = self.fake_ipinfo(json.dumps(IPINFO))
        with fake_fetch, self.serve() as port, unittest.mock.patch.dict(os.environ, {"BEARER": "token"}):
            body = self.request(port, "GET", "/v1/ip")[1]
        self.assertEqual(
            {k: body[k] for k in ("ip", "country", "city", "organization")},
            {"ip": "1.2.3.4", "country": "NL", "city": "Amsterdam", "organization": "AS1 Example"},
        )
        self.assertEqual(calls[0][1].get("Authorization"), "Bearer token")

    def test_public_ip_falls_back_to_plain_ip(self):
        fake_fetch, _ = self.fake_ipinfo("")
        with fake_fetch, self.serve() as port:
            body = self.request(port, "GET", "/v1/publicip/ip")[1]
        self.assertEqual((body["public_ip"], body["country"]), ("5.6.7.8", ""))

    def test_put_vpn_status_stopped_disconnects(self):
        with self.serve() as port:
            self.assertEqual(
                self.request(port, "PUT", "/v1/vpn/status", {"status": "stopped"})[:2], (200, {"outcome": "stopped"})
            )
        self.assertIn("disconnect", self.ctl_calls())

    def test_put_vpn_status_running_connects_in_background(self):
        self.state.write_text(json.dumps({"region": "uk-london", "protocol": "auto", "allowlan": "true"}))
        with self.serve() as port:
            self.assertEqual(
                self.request(port, "PUT", "/v1/vpn/status", {"status": "running"})[:2],
                (200, {"outcome": "connecting"}),
            )
            for _ in range(50):
                if "connect uk-london" in self.ctl_calls():
                    break
                time.sleep(0.1)
        self.assertIn("connect uk-london", self.ctl_calls())

    def test_put_vpn_status_rejects_other_values(self):
        with self.serve() as port:
            self.assertEqual(self.request(port, "PUT", "/v1/vpn/status", {"status": "paused"})[0], 400)
            self.assertEqual(self.request(port, "PUT", "/v1/vpn/status")[0], 400)
        self.assertEqual([call for call in self.ctl_calls() if "connect" in call], [])

    def test_dns_leak(self):
        script = self.tmp / "dnsleak.sh"
        script.write_text(
            "echo '[{\"ip\":\"1.1.1.1\",\"type\":\"ip\"},{\"ip\":\"9.9.9.9\",\"type\":\"dns\"},"
            "{\"ip\":\"DNS is not leaking.\",\"type\":\"conclusion\"}]'\n"
        )
        with unittest.mock.patch.object(control_server, "DNSLEAK_SCRIPT", str(script)), self.serve() as port:
            body = self.request(port, "GET", "/v1/dnsleak")[1]
        self.assertEqual(body["dns_servers_found"], ["9.9.9.9"])
        self.assertEqual(body["ip_info"], {"ip": "1.1.1.1", "type": "ip"})
        self.assertEqual(body["conclusion"], "DNS is not leaking.")

    def test_dns_leak_failure(self):
        script = self.tmp / "dnsleak.sh"
        script.write_text("echo 'no network'; exit 1\n")
        with unittest.mock.patch.object(control_server, "DNSLEAK_SCRIPT", str(script)), self.serve() as port:
            body = self.request(port, "GET", "/v1/dnsleak")[1]
        self.assertEqual((body["error"], body["raw_output"]), ("DNS leak test failed", "no network"))

    def test_speedtest_strips_saved_line(self):
        with self.serve() as port:
            self.assertEqual(self.request(port, "GET", "/v1/speedtest")[1], {"download_mbps": 100})

    def test_health(self):
        with self.serve() as port:
            self.assertEqual(self.request(port, "GET", "/v1/health")[1]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
