import contextlib
import importlib.util
import io
import json
import os
import stat
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("healthcheck", REPO / "files" / "healthcheck.py")
healthcheck = importlib.util.module_from_spec(spec)
spec.loader.exec_module(healthcheck)


class HealthcheckTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.pings = []
        self.reconnects = []
        self.state = "Connected"
        self.public = "203.0.113.9"
        self.ipinfo_headers = None

        def fake_fetch(url, timeout, headers=None):
            if url.startswith("https://hc-ping.com/"):
                self.pings.append(url.removeprefix("https://hc-ping.com/"))
                return "OK"
            self.ipinfo_headers = headers
            return json.dumps({"ip": self.public}) if self.public else None

        patches = {
            "PAUSE_FLAG": str(self.tmp / "paused"),
            "FAILURE_FLAG": str(self.tmp / "failure.flag"),
            "REGION_FILE": str(self.tmp / "region"),
            "fetch": fake_fetch,
            "connection_state": lambda timeout: self.state,
            "resolve_host": lambda host, timeout: {"home.example.com": "198.51.100.7"}.get(host),
            "start_reconnect": self.reconnects.append,
        }
        for name, value in patches.items():
            patcher = unittest.mock.patch.object(healthcheck, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_check(self, **environ):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = healthcheck.main({"HEALTHCHECK": "uuid", **environ})
        return code, output.getvalue().strip()


class HealthcheckTests(HealthcheckTestCase):
    def test_paused_is_healthy_without_checking_or_pinging(self):
        (self.tmp / "paused").touch()
        self.state = "Disconnected"
        self.assertEqual(self.run_check(), (0, "VPN paused through the control API"))
        self.assertEqual(self.pings, [])

    def test_failure_flag_is_unhealthy(self):
        (self.tmp / "failure.flag").touch()
        code, message = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("repeated reconnect failures", message)
        self.assertEqual(self.pings, ["uuid/fail"])

    def test_disconnected_is_unhealthy(self):
        self.state = "Disconnected"
        self.assertEqual(self.run_check(), (1, "VPN not connected (state: Disconnected)"))
        self.assertEqual(self.pings, ["uuid/fail"])

    def test_no_answer_from_daemon_is_unhealthy(self):
        self.state = None
        self.assertEqual(self.run_check(), (1, "VPN not connected (state: no response from expressvpnctl)"))

    def test_connected_without_ip_check_is_healthy_and_pings(self):
        self.assertEqual(self.run_check(), (0, "VPN connected"))
        self.assertEqual(self.pings, ["uuid"])

    def test_empty_ddns_is_treated_as_unset(self):
        self.assertEqual(self.run_check(DDNS="", IP="")[0], 0)

    def test_no_healthchecks_id_sends_nothing(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(healthcheck.main({}), 0)
        self.assertEqual(self.pings, [])

    def test_unresolvable_ddns_is_unhealthy(self):
        code, message = self.run_check(DDNS="missing.example.com")
        self.assertEqual((code, message), (1, "Could not resolve DDNS host missing.example.com"))

    def test_public_ip_matching_ddns_reconnects(self):
        self.public = "198.51.100.7"
        code, message = self.run_check(DDNS="home.example.com", SERVER="uk-london")
        self.assertEqual(code, 1)
        self.assertIn("not going through the VPN", message)
        self.assertEqual(self.reconnects, ["uk-london"])
        self.assertEqual(self.pings, ["uuid/fail"])

    def test_public_ip_matching_static_ip_reconnects_to_smart_by_default(self):
        self.public = "192.0.2.1"
        self.assertEqual(self.run_check(IP="192.0.2.1")[0], 1)
        self.assertEqual(self.reconnects, ["smart"])

    def test_leak_reconnect_prefers_region_chosen_through_api(self):
        (self.tmp / "region").write_text("uk-london\n")
        self.public = "192.0.2.1"
        self.run_check(IP="192.0.2.1", SERVER="smart")
        self.assertEqual(self.reconnects, ["uk-london"])

    def test_invalid_region_file_falls_back_to_server(self):
        (self.tmp / "region").write_text("--help\n")
        self.public = "192.0.2.1"
        self.run_check(IP="192.0.2.1", SERVER="usa-new-york")
        self.assertEqual(self.reconnects, ["usa-new-york"])

    def test_ddns_takes_precedence_over_ip(self):
        self.public = "192.0.2.1"
        self.assertEqual(self.run_check(DDNS="home.example.com", IP="192.0.2.1")[0], 0)

    def test_different_public_ip_is_healthy(self):
        code, message = self.run_check(IP="192.0.2.1")
        self.assertEqual(code, 0)
        self.assertIn("203.0.113.9 differs from IP", message)
        self.assertEqual(self.pings, ["uuid"])

    def test_ipinfo_failure_is_unhealthy(self):
        self.public = None
        self.assertEqual(self.run_check(IP="192.0.2.1"), (1, "Could not get the public IP from ipinfo.io"))

    def test_bearer_token_is_sent_only_when_set(self):
        self.run_check(IP="192.0.2.1", BEARER="token")
        self.assertEqual(self.ipinfo_headers.get("Authorization"), "Bearer token")
        self.run_check(IP="192.0.2.1")
        self.assertNotIn("Authorization", self.ipinfo_headers)


class BudgetTests(unittest.TestCase):
    def test_hanging_expressvpnctl_is_cut_off_within_budget(self):
        tmp = Path(tempfile.mkdtemp())
        stub = tmp / "expressvpnctl"
        stub.write_text("#!/bin/sh\nsleep 30\n")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        flags = {"PAUSE_FLAG": str(tmp / "paused"), "FAILURE_FLAG": str(tmp / "failure.flag")}
        with unittest.mock.patch.dict(os.environ, {"PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}"}), \
                unittest.mock.patch.multiple(healthcheck, **flags), contextlib.redirect_stdout(io.StringIO()):
            started = time.monotonic()
            code = healthcheck.main({}, budget=2)
            elapsed = time.monotonic() - started
        self.assertEqual(code, 1)
        self.assertLess(elapsed, 3)

    def test_slow_dns_is_cut_off_within_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            patches = {
                "PAUSE_FLAG": f"{tmp}/paused",
                "FAILURE_FLAG": f"{tmp}/failure.flag",
                "connection_state": lambda timeout: "Connected",
                "fetch": lambda url, timeout, headers=None: None,
            }
            with unittest.mock.patch.multiple(healthcheck, **patches), \
                    unittest.mock.patch.object(healthcheck.socket, "getaddrinfo", lambda *a: time.sleep(30)), \
                    contextlib.redirect_stdout(io.StringIO()):
                started = time.monotonic()
                code = healthcheck.main({"DDNS": "slow.example.com"}, budget=2)
                elapsed = time.monotonic() - started
        self.assertEqual(code, 1)
        self.assertLess(elapsed, 3)


if __name__ == "__main__":
    unittest.main()
