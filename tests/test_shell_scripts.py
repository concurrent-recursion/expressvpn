import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from shell_harness import FILES, Harness


class ShellTestCase(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.addCleanup(self.h.cleanup)

    def start_sh(self, snippet, env=None, timeout=30):
        return self.h.start_sh(snippet, env=env, timeout=timeout)


class ActivationTests(ShellTestCase):
    def activate(self, env=None):
        return self.start_sh("activate_account", env=env)

    def test_secret_file_wins_over_code_and_is_trimmed(self):
        (self.h.state / "expressvpn_code").write_text("  SECRET-CODE \n\n")
        status, output = self.activate({"CODE": "ENV-CODE"})
        self.assertEqual(status, 0, output)
        self.assertEqual((self.h.stub / "login-code").read_text(), "SECRET-CODE")
        self.assertIn("Using the activation code from", output)
        self.assertIn("expressvpnctl background enable", self.h.calls())

    def test_falls_back_to_code(self):
        status, output = self.activate({"CODE": "ENV-CODE"})
        self.assertEqual(status, 0, output)
        self.assertEqual((self.h.stub / "login-code").read_text(), "ENV-CODE")

    def test_empty_or_unreadable_secret_falls_back_with_reason(self):
        (self.h.state / "expressvpn_code").write_text("\n")
        status, output = self.activate({"CODE": "ENV-CODE"})
        self.assertEqual((status, (self.h.stub / "login-code").read_text()), (0, "ENV-CODE"))
        self.assertIn("is empty; falling back to CODE", output)

        status, output = self.activate({"CODE": "ENV-CODE", "CODE_FILE": str(self.h.state / "missing")})
        self.assertEqual(status, 0, output)
        self.assertIn("can't be read; falling back to CODE", output)

    def test_custom_code_file(self):
        custom = self.h.state / "custom"
        custom.write_text("CUSTOM\n")
        self.activate({"CODE": "ENV-CODE", "CODE_FILE": str(custom)})
        self.assertEqual((self.h.stub / "login-code").read_text(), "CUSTOM")

    def test_log_lines_never_reach_the_code(self):
        (self.h.state / "expressvpn_code").write_text("SECRET")
        _, output = self.start_sh('printf "[%s]" "$(resolve_activation_code 2>/dev/null)"')
        self.assertEqual(output, "[SECRET]")

    def test_missing_code_exits(self):
        status, output = self.activate()
        self.assertEqual(status, 1)
        self.assertIn("Activation code is required", output)
        self.assertEqual(self.h.calls("expressvpnctl login"), [])

    def test_already_logged_in_continues(self):
        self.h.set_ctl(connectionstate="Disconnected", region="smart", login="already")
        status, output = self.activate({"CODE": "X"})
        self.assertEqual(status, 0, output)
        self.assertIn("Already logged in; skipping activation.", output)

    def test_failed_login_exits(self):
        self.h.set_ctl(connectionstate="Disconnected", region="smart", login="fail")
        status, output = self.activate({"CODE": "X"})
        self.assertEqual(status, 1)
        self.assertIn("Activation command failed!", output)


class MainTests(ShellTestCase):
    def test_main_clears_leftovers_and_hides_code_from_later_services(self):
        (self.h.state / "paused").write_text("")
        (self.h.state / "region").write_text("uk-london\n")
        snippet = """
            for step in restore_resolver restart_service start_socks_proxy start_control_server; do
                eval "$step() { echo \\"$step saw CODE=[\\${CODE-unset}]\\"; }"
            done
            activate_account() { echo "activate_account saw CODE=[${CODE-unset}]"; }
            start_metrics_exporter() { echo "start_metrics_exporter saw CODE=[${CODE-unset}]"; }
            configure_preferences() { :; }
            apply_dns_whitelist() { :; }
            start_supervisor() { supervisor_pid=""; }
            main bash -c 'echo "child saw CODE=[${CODE-unset}] CODE_FILE=[${CODE_FILE-unset}]"'
        """
        status, output = self.start_sh(snippet, env={"CODE": "SECRET", "CODE_FILE": "/run/secrets/x"})
        self.assertEqual(status, 0, output)
        self.assertIn("activate_account saw CODE=[SECRET]", output)
        for later in ("start_metrics_exporter", "start_socks_proxy", "start_control_server"):
            self.assertIn(f"{later} saw CODE=[unset]", output)
        self.assertIn("child saw CODE=[unset] CODE_FILE=[unset]", output)
        self.assertFalse((self.h.state / "paused").exists())
        self.assertFalse((self.h.state / "region").exists())
        self.assertIn("Cleared a pause left over", output)


class RegionTests(ShellTestCase):
    def test_region_candidates(self):
        cases = {
            "smart": "smart",
            "": "smart",
            "  USA New_York ": "usa-new-york usa-new-york-1",
            "uk--london-": "uk-london uk-london-1",
            "germany-frankfurt-1": "germany-frankfurt-1",
            "--help": "help help-1",
        }
        for region, expected in cases.items():
            with self.subTest(region=region):
                _, output = self.start_sh(f"region_candidates {region!r} | paste -sd' '")
                self.assertEqual(output.strip(), expected)

    def test_connect_tries_numbered_fallback(self):
        self.h.set_ctl(connectionstate="Disconnected", region="smart", connect_fail=["usa-new-york"])
        status, output = self.start_sh("connect_region 'USA New York'")
        self.assertEqual(status, 0, output)
        self.assertEqual(
            self.h.calls("expressvpnctl connect"),
            ["expressvpnctl connect usa-new-york", "expressvpnctl connect usa-new-york-1"],
        )
        self.assertIn("Resolved SERVER USA New York to usa-new-york-1", output)

    def test_connect_failure_returns_last_error(self):
        self.h.set_ctl(connectionstate="Disconnected", region="smart", connect_fail=["atlantis", "atlantis-1"])
        _, output = self.start_sh("connect_region atlantis || echo failed")
        self.assertIn("Unknown region: atlantis-1", output)
        self.assertIn("failed", output)

    def test_connect_timeout_stops_without_trying_more_candidates(self):
        self.h.set_ctl(connectionstate="Disconnected", region="smart", connect_hang=True)
        started = time.monotonic()
        _, output = self.start_sh("CONNECT_TIMEOUT=1; connect_region uk-london || echo failed")
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn("did not finish within 1s", output)
        self.assertEqual(self.h.calls("expressvpnctl connect"), ["expressvpnctl connect uk-london"])

    def test_reconnect_region(self):
        cases = [("uk-london\n", "uk-london"), ("--help\n", "smart"), ("UK London\n", "smart"), (None, "smart")]
        for content, expected in cases:
            with self.subTest(content=content):
                region = self.h.state / "region"
                region.unlink(missing_ok=True)
                if content is not None:
                    region.write_text(content)
                _, output = self.start_sh("reconnect_region", env={"SERVER": "smart"})
                self.assertEqual(output, expected)

    def test_set_protocol(self):
        status, _ = self.start_sh("set_protocol WireGuard")
        self.assertEqual((status, self.h.ctl()["protocol"]), (0, "wireguard"))
        status, output = self.start_sh("set_protocol pptp")
        self.assertEqual(status, 1)
        self.assertIn("Unsupported PROTOCOL value: pptp", output)


class SupervisorTests(ShellTestCase):
    def supervise(self, seconds=1.5, env=None):
        snippet = f"""
            supervise_connection_loop &
            loop=$!
            sleep {seconds}
            kill "$loop"
            wait "$loop" 2>/dev/null || true
        """
        return self.start_sh(snippet, env={"CONNECTION_CHECK_INTERVAL": "0.2", **(env or {})})

    def tun_up(self):
        (self.h.state / "tun0").mkdir(exist_ok=True)

    def test_healthy_connection_is_left_alone(self):
        self.tun_up()
        self.supervise()
        self.assertEqual(self.h.calls("expressvpnctl connect"), [])

    def test_reconnects_to_saved_region_after_a_drop(self):
        self.tun_up()
        self.h.set_ctl(connectionstate="Disconnected", region="uk-london")
        (self.h.state / "region").write_text("uk-london\n")
        _, output = self.supervise(env={"SERVER": "smart"})
        self.assertEqual(self.h.calls("expressvpnctl connect"), ["expressvpnctl connect uk-london"])
        self.assertIn("Attempting reconnect to uk-london", output)

    def test_missing_tunnel_counts_as_down(self):
        self.supervise(env={"SERVER": "smart"})
        self.assertIn("expressvpnctl connect smart", self.h.calls())

    def test_pause_stops_reconnects_and_clears_failures_until_resumed(self):
        self.tun_up()
        self.h.set_ctl(connectionstate="Disconnected", region="smart")
        (self.h.state / "paused").write_text("")
        (self.h.state / "reconnect-failure.flag").write_text("")
        _, output = self.supervise()
        self.assertEqual(self.h.calls("expressvpnctl connect"), [])
        self.assertFalse((self.h.state / "reconnect-failure.flag").exists())
        self.assertEqual(output.count("VPN paused through the control API"), 1)

        snippet = """
            supervise_connection_loop &
            loop=$!
            sleep 0.6
            rm -f "$PAUSE_FLAG"
            sleep 0.8
            kill "$loop"
            wait "$loop" 2>/dev/null || true
        """
        _, output = self.start_sh(snippet, env={"CONNECTION_CHECK_INTERVAL": "0.2"})
        self.assertIn("VPN resumed", output)
        self.assertIn("expressvpnctl connect smart", self.h.calls())

    def test_repeated_failures_set_the_flag_and_success_clears_it(self):
        self.tun_up()
        self.h.set_ctl(connectionstate="Disconnected", region="smart", connect_fail=["smart"])
        _, output = self.supervise(seconds=1.6, env={"RECONNECT_FAILURE_THRESHOLD": "2", "SERVER": "smart"})
        self.assertTrue((self.h.state / "reconnect-failure.flag").exists())
        self.assertIn("Exceeded 2 consecutive reconnect failures", output)

        self.h.set_ctl(connectionstate="Disconnected", region="smart")
        self.supervise(env={"SERVER": "smart"})
        self.assertFalse((self.h.state / "reconnect-failure.flag").exists())


class FirewallCommandTests(ShellTestCase):
    """The exact iptables commands; tests/test_firewall.py checks how the kernel enforces them."""

    DNS_RULES = (
        "-d 192.168.1.1/32 -p udp -m udp --dport 53 -j ACCEPT",
        "-d 192.168.1.1/32 -p tcp -m tcp --dport 53 -j ACCEPT",
        "-d 1.1.1.1/32 -p udp -m udp --dport 53 -j ACCEPT",
        "-d 1.1.1.1/32 -p tcp -m tcp --dport 53 -j ACCEPT",
    )

    def test_dns_whitelist_allows_udp_and_tcp_once(self):
        self.h.set_iptables({"INPUT": [], "OUTPUT": ["-j DROP"], "xvpn_dns_ip_exceptions": []})
        env = {"WHITELIST_DNS": "192.168.1.1,1.1.1.1"}
        self.start_sh("apply_dns_whitelist; apply_dns_whitelist", env=env)
        chains = self.h.iptables()
        self.assertEqual(chains["xvpn_dns_ip_exceptions"], list(self.DNS_RULES))
        self.assertEqual(chains["OUTPUT"], ["-j xvpn_dns_ip_exceptions", "-j DROP"])

    def test_dns_whitelist_creates_missing_chain(self):
        self.h.set_iptables({"INPUT": [], "OUTPUT": []})
        snippet = "sleep() { :; }; apply_dns_whitelist"
        _, output = self.start_sh(snippet, env={"WHITELIST_DNS": "192.168.1.1"})
        self.assertIn("Created DNS whitelist chain", output)
        self.assertEqual(len(self.h.iptables()["xvpn_dns_ip_exceptions"]), 2)

    def test_dns_whitelist_moves_back_to_the_top(self):
        self.h.set_iptables(
            {"INPUT": [], "OUTPUT": ["-j DROP", "-j xvpn_dns_ip_exceptions"], "xvpn_dns_ip_exceptions": []}
        )
        self.start_sh("ensure_dns_whitelist_position", env={"WHITELIST_DNS": "1.1.1.1"})
        self.assertEqual(self.h.iptables()["OUTPUT"], ["-j xvpn_dns_ip_exceptions", "-j DROP"])

    def test_no_whitelist_touches_nothing(self):
        self.start_sh("apply_dns_whitelist; ensure_dns_whitelist_position")
        self.assertEqual(self.h.calls("iptables"), [])

    def test_inbound_port_excludes_the_tunnel_and_is_added_once(self):
        self.start_sh("allow_inbound_port 8000; allow_inbound_port 8000")
        self.assertEqual(self.h.iptables()["INPUT"], ["! -i tun+ -p tcp --dport 8000 -j ACCEPT"])


class LanRouteTests(ShellTestCase):
    def test_routes_each_cidr_via_the_default_gateway(self):
        (self.h.stub / "default_route").write_text("default via 172.17.0.1 dev eth0\n")
        self.start_sh("apply_lan_routes", env={"LAN_CIDR": "192.168.55.0/24,10.0.0.0/8"})
        self.assertEqual(
            self.h.calls("ip route replace"),
            [
                "ip route replace 192.168.55.0/24 via 172.17.0.1 dev eth0",
                "ip route replace 10.0.0.0/8 via 172.17.0.1 dev eth0",
            ],
        )

    def test_skipped_without_lan_access_or_gateway(self):
        self.start_sh("apply_lan_routes", env={"LAN_CIDR": "192.168.55.0/24", "ALLOW_LAN": "false"})
        self.assertEqual(self.h.calls("ip"), [])
        _, output = self.start_sh("apply_lan_routes", env={"LAN_CIDR": "192.168.55.0/24"})
        self.assertIn("Unable to determine default gateway", output)
        self.assertEqual(self.h.calls("ip route replace"), [])


class SocksTests(ShellTestCase):
    def start_socks(self, env):
        return self.start_sh("start_socks_proxy; sleep 0.3", env={"SOCKS": "on", **env})

    def test_runs_microsocks_as_its_user_with_options(self):
        status, output = self.start_socks(
            {"SOCKS_USER": "u", "SOCKS_PASS": "p", "SOCKS_WHITELIST": "10.0.0.2", "SOCKS_AUTH_ONCE": "true",
             "SOCKS_LOGS": "false", "SOCKS_PORT": "1081"}
        )
        self.assertEqual(status, 0, output)
        self.assertIn(
            f"setpriv {self.h.user} microsocks -q -1 -w 10.0.0.2 -u u -P p -i 0.0.0.0 -p 1081", self.h.calls()
        )

    def test_legacy_none_means_no_auth(self):
        self.start_socks({"SOCKS_USER": "NONE", "SOCKS_PASS": "none"})
        self.assertIn("microsocks -i 0.0.0.0 -p 1080", self.h.calls("microsocks"))

    def test_user_without_password_exits(self):
        status, output = self.start_socks({"SOCKS_USER": "u"})
        self.assertEqual(status, 1)
        self.assertIn("Both SOCKS_USER and SOCKS_PASS must be set", output)

    def test_warns_about_ports_below_the_unprivileged_limit(self):
        (self.h.root / "unprivileged_port_start").write_text("1024\n")
        _, output = self.start_socks({"SOCKS_PORT": "80"})
        self.assertIn("SOCKS port 80 is below 1024", output)


class MetricsExporterTests(ShellTestCase):
    def test_rejects_bad_paths(self):
        for path, message in (("metrics.cgi", "must be absolute"), ("/metrics", "must end with .cgi")):
            with self.subTest(path=path):
                status, output = self.start_sh(
                    "start_metrics_exporter", env={"METRICS_PROMETHEUS": "on", "METRICS_PATH": path}
                )
                self.assertEqual(status, 1)
                self.assertIn(message, output)

    def test_serves_cgi_as_metrics_user_and_opens_port(self):
        (self.h.state / "metrics.lock").mkdir()
        (self.h.state / "metrics.state").write_text("connect_attempts=7\n")
        status, output = self.start_sh(
            "start_metrics_exporter", env={"METRICS_PROMETHEUS": "on", "METRICS_PATH": "/custom/m.cgi"}
        )
        self.assertEqual(status, 0, output)
        self.assertTrue((self.h.app / "www/custom/m.cgi").is_file())
        self.assertEqual((self.h.app / "www/httpd.conf").read_text(), "*.cgi:/bin/bash\n")
        self.assertFalse((self.h.state / "metrics.lock").exists())
        self.assertIn(
            f"setpriv {self.h.user} busybox httpd -f -p 0.0.0.0:9797 -h {self.h.app}/www -c {self.h.app}/www/httpd.conf",
            self.h.calls(),
        )
        self.assertEqual(self.h.calls("socat"), [])
        self.assertEqual(self.h.iptables()["INPUT"], ["! -i tun+ -p tcp --dport 9797 -j ACCEPT"])

    def test_falls_back_to_socat_when_httpd_fails(self):
        (self.h.stub / "busybox-fails").write_text("")
        _, output = self.start_sh("start_metrics_exporter", env={"METRICS_PROMETHEUS": "on"})
        self.assertIn("Metrics exporter failed to start", output)
        socat = self.h.calls("socat")
        self.assertEqual(len(socat), 1)
        self.assertIn("TCP-LISTEN:9797,reuseaddr,fork,max-children=16", socat[0])
        self.assertIn(f"bash {self.h.app}/metrics-server.sh", socat[0])
        self.assertIn(f"setpriv {self.h.user} socat", " ".join(self.h.calls("setpriv")))


class UnameTests(ShellTestCase):
    def network_lock(self, kernel, network=None):
        (self.h.stub / "kernel").write_text(kernel)
        env = {"NETWORK": network} if network else {}
        status, output = self.h.run_script(["bash", str(FILES / "uname.sh")], env=env)
        self.assertEqual(status, 0, output)
        return self.h.ctl().get("networklock"), output

    def test_network_lock_follows_kernel_support(self):
        self.assertEqual(self.network_lock("6.1.0-13-amd64")[0], "true")
        self.assertEqual(self.network_lock("4.9.0")[0], "true")
        value, output = self.network_lock("4.8.17")
        self.assertEqual(value, "false")
        self.assertIn("lower than the minimum required (4.9)", output)

    def test_network_off_disables_it(self):
        self.assertEqual(self.network_lock("6.1.0", network="off")[0], "false")


class MetricsCgiTests(ShellTestCase):
    def setUp(self):
        super().setUp()
        self.net = self.h.root / "net"
        self.add_interface("tun0", operstate="unknown", flags="0x1091", rx=1000, tx=500)
        self.h.set_ctl(connectionstate="Connected", region="uk-london", protocol="lightwayudp",
                       networklock="true", vpnip="10.8.0.2", pubip="1.2.3.4")

    def add_interface(self, name, operstate, flags, rx=0, tx=0):
        stats = self.net / name / "statistics"
        stats.mkdir(parents=True, exist_ok=True)
        for counter in ("rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"):
            (stats / counter).write_text("0\n")
        (stats / "rx_bytes").write_text(f"{rx}\n")
        (stats / "tx_bytes").write_text(f"{tx}\n")
        (self.net / name / "operstate").write_text(f"{operstate}\n")
        (self.net / name / "flags").write_text(f"{flags}\n")
        (self.net / name / "mtu").write_text("1420\n")

    def scrape(self):
        env = {
            "METRICS_STATE_FILE": str(self.h.state / "metrics.state"),
            "METRICS_STATE_LOCK": str(self.h.state / "metrics.lock"),
            "PAUSE_FLAG": str(self.h.state / "paused"),
            "METRICS_SYSFS_NET": str(self.net),
        }
        status, output = self.h.run_script(["bash", str(FILES / "metrics.cgi")], env=env)
        self.assertEqual(status, 0, output)
        self.assertTrue(output.startswith("Content-Type: text/plain; version=0.0.4\n\n"), output[:80])
        metrics = {}
        for line in output.splitlines()[2:]:
            name, _, value = line.rpartition(" ")
            metrics[name] = value
        return metrics

    def test_connected_tunnel(self):
        metrics = self.scrape()
        self.assertEqual(metrics["expressvpn_connection_status"], "1")
        self.assertEqual(metrics["expressvpn_paused"], "0")
        self.assertEqual(metrics['expressvpn_vpn_interface_up{interface="tun0"}'], "1")
        self.assertEqual(metrics['expressvpn_network_rx_bytes_total{interface="tun0"}'], "1000")
        self.assertEqual(metrics['expressvpn_vpn_interface_mtu_bytes{interface="tun0"}'], "1420")
        info = next(name for name in metrics if name.startswith("expressvpn_connection_info"))
        self.assertIn('server="uk-london"', info)
        self.assertIn('protocol="lightwayudp"', info)

    def test_interface_up_rules(self):
        cases = [("unknown", "0x1091", "1"), ("unknown", "0x1090", "0"), ("up", "0x1003", "1"), ("down", "0x1002", "0")]
        for operstate, flags, expected in cases:
            with self.subTest(operstate=operstate, flags=flags):
                self.add_interface("tun0", operstate=operstate, flags=flags)
                self.assertEqual(self.scrape()['expressvpn_vpn_interface_up{interface="tun0"}'], expected)

    def test_no_tunnel(self):
        (self.net / "tun0" / "operstate").unlink()
        for path in sorted((self.net / "tun0").rglob("*"), reverse=True):
            path.rmdir() if path.is_dir() else path.unlink()
        (self.net / "tun0").rmdir()
        self.h.set_ctl(connectionstate="Disconnected", region="smart")
        metrics = self.scrape()
        self.assertEqual(metrics["expressvpn_connection_status"], "0")
        self.assertEqual(metrics['expressvpn_vpn_interface_up{interface=""}'], "0")

    def test_paused(self):
        (self.h.state / "paused").write_text("")
        self.assertEqual(self.scrape()["expressvpn_paused"], "1")

    def test_counters_persist_between_scrapes(self):
        self.h.set_ctl(connectionstate="Connecting", region="smart")
        self.scrape()
        self.h.set_ctl(connectionstate="Connected", region="smart")
        metrics = self.scrape()
        self.assertEqual(metrics["expressvpn_connect_attempts_total"], "1")
        self.assertEqual(metrics["expressvpn_state_changes_total"], "2")
        self.assertNotEqual(metrics["expressvpn_last_state_change_timestamp_seconds"], "0")

    def test_stale_lock_is_cleared_but_fresh_lock_is_respected(self):
        lock = self.h.state / "metrics.lock"
        lock.mkdir()
        self.scrape()
        self.assertFalse((self.h.state / "metrics.state").exists(), "a fresh lock must block state updates")

        os.utime(lock, (time.time() - 300, time.time() - 300))
        self.scrape()
        self.assertTrue((self.h.state / "metrics.state").exists())
        self.assertFalse(lock.exists())

    def test_label_values_escape_quotes(self):
        self.h.set_ctl(connectionstate="Connected", region='odd"region', protocol="auto")
        info = next(name for name in self.scrape() if name.startswith("expressvpn_connection_info"))
        self.assertIn('server="odd\\"region"', info)


class MetricsServerTests(ShellTestCase):
    def setUp(self):
        super().setUp()
        self.cgi = self.h.root / "fake.cgi"
        self.cgi.write_text('echo "Content-Type: text/plain"\necho\necho "expressvpn_up 1"\n')

    def request(self, raw, expected_path="/metrics.cgi"):
        env = {"METRICS_CGI": str(self.cgi), "METRICS_EXPECTED_PATH": expected_path}
        _, output = self.h.run_script(["bash", str(FILES / "metrics-server.sh")], env=env, stdin=raw)
        head, _, body = output.partition("\r\n\r\n")
        status = int(head.split()[1]) if head else None
        return status, head, body

    def test_serves_metrics_without_cgi_headers(self):
        for path in ("/metrics", "/metrics.cgi"):
            with self.subTest(path=path):
                status, head, body = self.request(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n")
                self.assertEqual((status, body), (200, "expressvpn_up 1"))
                self.assertIn("Content-Length: 15", head)
                self.assertIn("Content-Type: text/plain; version=0.0.4", head)

    def test_custom_path(self):
        self.assertEqual(self.request("GET /custom.cgi HTTP/1.1\r\n\r\n", "/custom.cgi")[0], 200)

    def test_rejects_other_paths_and_methods(self):
        self.assertEqual(self.request("GET /other HTTP/1.1\r\n\r\n")[0], 404)
        self.assertEqual(self.request("POST /metrics HTTP/1.1\r\n\r\n")[0], 405)

    def test_cgi_failure_is_a_500(self):
        self.cgi.write_text("exit 1\n")
        self.assertEqual(self.request("GET /metrics HTTP/1.1\r\n\r\n")[0], 500)

    def test_empty_connection_sends_nothing(self):
        self.assertEqual(self.request(""), (None, "", ""))


class ShellTestHygiene(unittest.TestCase):
    def test_start_sh_does_not_run_main_when_sourced(self):
        harness = Harness()
        self.addCleanup(harness.cleanup)
        status, output = harness.start_sh("echo sourced-ok")
        self.assertEqual((status, output.strip()), (0, "sourced-ok"))
        self.assertEqual(harness.calls(), [])

    def test_production_paths_are_unchanged(self):
        source = (FILES / "start.sh").read_text()
        for line in (
            'APP_DIR="/expressvpn"',
            'PAUSE_FLAG="/tmp/expressvpn/paused"',
            'FAILURE_FLAG="/tmp/expressvpn/reconnect-failure.flag"',
            'VPN_INTERFACE_DIR="/sys/class/net/tun0"',
            'DEFAULT_CODE_FILE="/run/secrets/expressvpn_code"',
        ):
            self.assertRegex(source, re.escape(line))


if __name__ == "__main__":
    unittest.main()
