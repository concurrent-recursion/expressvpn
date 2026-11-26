"""Checks start.sh's firewall rules against the real kernel by sending traffic through network namespaces.

These need root and permission to create network namespaces, so they only run inside the container that
tests/run-firewall-tests.sh starts (locally or in CI); elsewhere they're skipped.
"""

import os
import subprocess
import textwrap
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
START_SH = REPO / "files" / "start.sh"
ENABLED = os.environ.get("FIREWALL_TESTS") == "1" and hasattr(os, "geteuid") and os.geteuid() == 0

LISTENER = textwrap.dedent(
    """\
    import socket, sys, threading
    def tcp(port):
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen()
        while True:
            connection, _ = server.accept()
            connection.sendall(b"ok")
            connection.close()
    def udp(port):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("0.0.0.0", port))
        while True:
            data, peer = server.recvfrom(512)
            server.sendto(b"ok:" + data, peer)
    for spec in sys.argv[1:]:
        kind, port = spec.split(":")
        threading.Thread(target=tcp if kind == "tcp" else udp, args=(int(port),), daemon=True).start()
    threading.Event().wait()
    """
)

PROBE = textwrap.dedent(
    """\
    import socket, sys
    kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    try:
        if kind == "tcp":
            with socket.create_connection((host, port), timeout=1.5) as connection:
                ok = connection.recv(2) == b"ok"
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
                connection.settimeout(1.5)
                connection.sendto(b"ping", (host, port))
                ok = connection.recv(64) == b"ok:ping"
    except OSError:
        ok = False
    sys.exit(0 if ok else 1)
    """
)


def sh(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True)


@unittest.skipUnless(ENABLED, "needs root and network namespaces; run tests/run-firewall-tests.sh")
class FirewallTests(unittest.TestCase):
    """The container's own namespace plays the ExpressVPN container. Peers: lan (10.10.0.2 over eth-lan),
    tunpeer (10.20.0.2 over tun7, standing in for the VPN tunnel) and dns (10.30.0.2 and 10.30.0.3)."""

    @classmethod
    def setUpClass(cls):
        cls.listeners = []
        cls.addClassCleanup(cls.tear_down_network)
        for namespace in ("lan", "tunpeer", "dns"):
            sh("ip", "netns", "add", namespace)
            sh("ip", "-n", namespace, "link", "set", "lo", "up")
        for local, peer, namespace, subnet, peer_ips in (
            ("eth-lan", "lan0", "lan", "10.10.0", ["2"]),
            ("tun7", "tp0", "tunpeer", "10.20.0", ["2"]),
            ("eth-dns", "dns0", "dns", "10.30.0", ["2", "3"]),
        ):
            sh("ip", "link", "add", local, "type", "veth", "peer", "name", peer, "netns", namespace)
            sh("ip", "addr", "add", f"{subnet}.1/24", "dev", local)
            sh("ip", "link", "set", local, "up")
            for host in peer_ips:
                sh("ip", "-n", namespace, "addr", "add", f"{subnet}.{host}/24", "dev", peer)
            sh("ip", "-n", namespace, "link", "set", peer, "up")
        cls.listeners = [
            subprocess.Popen(["python3", "-c", LISTENER, "tcp:8000", "tcp:8001"]),
            subprocess.Popen(["ip", "netns", "exec", "dns", "python3", "-c", LISTENER, "tcp:53", "udp:53"]),
        ]
        time.sleep(0.5)

    @classmethod
    def tear_down_network(cls):
        for listener in cls.listeners:
            listener.kill()
        cls.reset_firewall(policy="ACCEPT")
        for link in ("eth-lan", "tun7", "eth-dns"):
            sh("ip", "link", "del", link, check=False)
        for namespace in ("lan", "tunpeer", "dns"):
            sh("ip", "netns", "del", namespace, check=False)

    @staticmethod
    def reset_firewall(policy):
        for args in (["-F"], ["-X"]):
            sh("iptables", *args, check=False)
        for chain in ("INPUT", "OUTPUT", "FORWARD"):
            sh("iptables", "-P", chain, policy)

    def setUp(self):
        # Network Lock's shape: drop by default, allow loopback and replies to established connections.
        self.reset_firewall(policy="DROP")
        for chain, interface in (("INPUT", "-i"), ("OUTPUT", "-o")):
            sh("iptables", "-A", chain, interface, "lo", "-j", "ACCEPT")
            sh("iptables", "-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")

    def start_sh(self, snippet, env=None):
        script = f"source {START_SH}\n{snippet}"
        result = subprocess.run(
            ["bash", "-c", script],
            capture_output=True,
            text=True,
            env={**os.environ, **(env or {})},
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def reachable(self, kind, host, port, namespace=None):
        prefix = ["ip", "netns", "exec", namespace] if namespace else []
        return subprocess.run([*prefix, "python3", "-c", PROBE, kind, host, str(port)], check=False).returncode == 0

    def rules(self, chain):
        return [line for line in sh("iptables", "-S", chain).stdout.splitlines() if line.startswith("-A")]

    def test_baseline_blocks_everything(self):
        self.assertFalse(self.reachable("tcp", "10.10.0.1", 8000, namespace="lan"))
        self.assertFalse(self.reachable("udp", "10.30.0.2", 53))

    def test_opened_port_reachable_from_lan_but_not_through_the_tunnel(self):
        self.start_sh("allow_inbound_port 8000; allow_inbound_port 8000")
        self.assertTrue(self.reachable("tcp", "10.10.0.1", 8000, namespace="lan"))
        self.assertFalse(self.reachable("tcp", "10.10.0.1", 8001, namespace="lan"), "only the opened port")
        self.assertFalse(self.reachable("tcp", "10.20.0.1", 8000, namespace="tunpeer"), "tunnel must stay closed")
        self.assertEqual(len([rule for rule in self.rules("INPUT") if "--dport 8000" in rule]), 1)

    def test_dns_whitelist_allows_only_listed_servers_over_udp_and_tcp(self):
        sh("iptables", "-N", "xvpn_dns_ip_exceptions")
        env = {"WHITELIST_DNS": "10.30.0.2"}
        self.start_sh("apply_dns_whitelist; apply_dns_whitelist", env=env)
        self.assertTrue(self.reachable("udp", "10.30.0.2", 53))
        self.assertTrue(self.reachable("tcp", "10.30.0.2", 53))
        self.assertFalse(self.reachable("udp", "10.30.0.3", 53))
        self.assertFalse(self.reachable("tcp", "10.30.0.3", 53))
        self.assertEqual(len(self.rules("xvpn_dns_ip_exceptions")), 2)
        self.assertEqual(self.rules("OUTPUT")[0], "-A OUTPUT -j xvpn_dns_ip_exceptions")

    def test_dns_whitelist_creates_its_chain_when_network_lock_has_not(self):
        output = self.start_sh("apply_dns_whitelist", env={"WHITELIST_DNS": "10.30.0.2"})
        self.assertIn("Created DNS whitelist chain", output)
        self.assertTrue(self.reachable("udp", "10.30.0.2", 53))

    def test_dns_whitelist_recovers_after_rules_are_rebuilt(self):
        sh("iptables", "-N", "xvpn_dns_ip_exceptions")
        env = {"WHITELIST_DNS": "10.30.0.2"}
        self.start_sh("apply_dns_whitelist", env=env)
        sh("iptables", "-I", "OUTPUT", "1", "-j", "DROP")
        self.assertFalse(self.reachable("udp", "10.30.0.2", 53))
        self.start_sh("ensure_dns_whitelist_position", env=env)
        self.assertTrue(self.reachable("udp", "10.30.0.2", 53))
        self.assertTrue(self.reachable("tcp", "10.30.0.2", 53))

    def test_lan_routes_use_the_default_gateway(self):
        default = sh("ip", "route", "show", "default").stdout.split()
        gateway, interface = default[default.index("via") + 1], default[default.index("dev") + 1]
        self.start_sh("apply_lan_routes", env={"LAN_CIDR": "192.168.77.0/24,10.99.0.0/16", "ALLOW_LAN": "true"})
        for cidr in ("192.168.77.0/24", "10.99.0.0/16"):
            route = sh("ip", "route", "show", cidr).stdout
            self.assertIn(f"via {gateway} dev {interface}", route)
            sh("ip", "route", "del", cidr)


if __name__ == "__main__":
    unittest.main()
