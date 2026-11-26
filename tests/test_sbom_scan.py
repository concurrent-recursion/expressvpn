import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sbom"))

import scan

SPDX = {
    "packages": [
        {"SPDXID": "SPDXRef-Package-deb-libc6", "sourceInfo": "acquired package info from DPKG DB: /var/lib/dpkg/status"},
        {"SPDXID": "SPDXRef-Package-added-unbound", "sourceInfo": "bundled by ExpressVPN; version read from /opt/expressvpn/bin/expressvpn-unbound"},
        {"SPDXID": "SPDXRef-Package-go-stdlib", "sourceInfo": "acquired package info from go module information: /opt/expressvpn/bin/expressvpn-amneziawg-go"},
        {"SPDXID": "SPDXRef-Package-added-cloudflare-speed-cli-crate-rustls", "sourceInfo": "Rust crate compiled into /usr/local/bin/cloudflare-speed-cli"},
    ]
}


def match(artifact, name, vulnerability, severity, fixed="9.9", rules=None):
    return {
        "artifact": {"id": artifact, "name": name, "version": "1.0"},
        "vulnerability": {"id": vulnerability, "severity": severity, "fix": {"versions": [fixed]}},
        "appliedIgnoreRules": rules or [],
    }


class ClassifyTests(unittest.TestCase):
    def test_expressvpn_findings_do_not_fail_the_scan(self):
        report = {
            "matches": [
                match("Package-added-unbound", "unbound", "CVE-1", "Critical"),
                match("Package-go-stdlib", "stdlib", "GO-1", "High"),
                match("Package-deb-libc6", "libc6", "CVE-2", "Medium"),
            ]
        }
        ours, theirs, _ = scan.classify(report, SPDX)
        self.assertEqual([item["package"] for item in ours], ["libc6"])
        self.assertEqual({item["package"] for item in theirs}, {"unbound", "stdlib"})
        self.assertEqual(scan.failing(ours), [])

    def test_high_finding_in_what_we_ship_fails(self):
        report = {"matches": [match("Package-added-cloudflare-speed-cli-crate-rustls", "rustls", "GHSA-1", "High")]}
        ours, _, _ = scan.classify(report, SPDX)
        self.assertEqual([item["id"] for item in scan.failing(ours)], ["GHSA-1"])
        self.assertIn("Failing: 1", scan.render(ours, [], []))

    def test_package_missing_from_the_sbom_counts_as_ours(self):
        ours, _, _ = scan.classify({"matches": [match("Package-unknown", "mystery", "CVE-3", "Critical")]}, SPDX)
        self.assertEqual(len(scan.failing(ours)), 1)

    def test_duplicate_matches_are_reported_once_and_sorted_by_severity(self):
        report = {
            "matches": [
                match("Package-deb-libc6", "libc6", "CVE-low", "Low"),
                match("Package-deb-libc6", "libc6", "CVE-high", "High"),
                match("Package-deb-libc6", "libc6", "CVE-high", "High"),
            ]
        }
        ours, _, _ = scan.classify(report, SPDX)
        self.assertEqual([item["id"] for item in ours], ["CVE-high", "CVE-low"])

    def test_only_config_rules_are_listed_as_accepted(self):
        report = {
            "matches": [],
            "ignoredMatches": [
                match("Package-deb-libc6", "libc6", "CVE-wontfix", "High", rules=[{"fix-state": "wont-fix"}]),
                match(
                    "Package-added-cloudflare-speed-cli-crate-rustls",
                    "rustls",
                    "GHSA-2",
                    "High",
                    rules=[{"vulnerability": "GHSA-2", "reason": "not reachable"}],
                ),
            ],
        }
        _, _, accepted = scan.classify(report, SPDX)
        self.assertEqual([item["id"] for item in accepted], ["GHSA-2"])
        self.assertIn("GHSA-2 in rustls 1.0: not reachable", scan.render([], [], accepted))

    def test_vendor_summary_counts_by_severity(self):
        report = {
            "matches": [
                match("Package-added-unbound", "unbound", "CVE-1", "Critical"),
                match("Package-added-unbound", "unbound", "CVE-2", "High"),
                match("Package-added-unbound", "unbound", "CVE-3", "High"),
            ]
        }
        _, theirs, _ = scan.classify(report, SPDX)
        self.assertIn("| unbound | 1.0 | 1 | 2 | 0 | 0 | 0 | 0 |", scan.render([], theirs, []))


if __name__ == "__main__":
    unittest.main()
