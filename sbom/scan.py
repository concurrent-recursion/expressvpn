#!/usr/bin/env python3
"""Scan the image's SBOM with Grype and fail on fixable high or critical findings in what we ship.

ExpressVPN's binaries and everything it bundles under /opt/expressvpn can only be fixed by an ExpressVPN
release, so their findings are reported but don't fail the scan. Accepted findings live in .grype.yaml, each
with its reason.

Usage: scan.py <sbom.spdx.json> [grype-report.json]
"""

import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

GRYPE_IMAGE = "anchore/grype:v0.122.1"
CONFIG = Path(__file__).resolve().parent.parent / ".grype.yaml"
FAIL_ON = ("Critical", "High")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")
VENDOR_PATH = "/opt/expressvpn"


def run_grype(sbom):
    sbom = sbom.resolve()
    result = subprocess.run(
        [
            "docker", "run", "--rm",
            "-v", f"{sbom.parent}:/sbom:ro",
            "-v", f"{CONFIG}:/grype.yaml:ro",
            GRYPE_IMAGE, f"sbom:/sbom/{sbom.name}",
            "--config", "/grype.yaml", "--only-fixed", "-o", "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        sys.exit(f"grype failed ({result.returncode}):\n{result.stderr}")
    return json.loads(result.stdout)


def vendor_ids(spdx):
    return {
        package["SPDXID"].removeprefix("SPDXRef-")
        for package in spdx["packages"]
        if VENDOR_PATH in package.get("sourceInfo", "")
    }


def finding(match):
    artifact, vulnerability = match["artifact"], match["vulnerability"]
    return {
        "id": vulnerability["id"],
        "severity": vulnerability.get("severity", "Unknown"),
        "package": artifact["name"],
        "version": artifact["version"],
        "fixed_in": ", ".join(vulnerability.get("fix", {}).get("versions", [])),
        "artifact": artifact["id"],
        "reasons": sorted({rule["reason"] for rule in match.get("appliedIgnoreRules", []) if rule.get("reason")}),
    }


def unique(matches):
    seen = {}
    for match in matches:
        item = finding(match)
        seen.setdefault((item["artifact"], item["id"]), item)
    return sorted(seen.values(), key=lambda item: (SEVERITIES.index(item["severity"]), item["package"], item["id"]))


def classify(report, spdx):
    vendor = vendor_ids(spdx)
    found = unique(report.get("matches", []))
    ours = [item for item in found if item["artifact"] not in vendor]
    theirs = [item for item in found if item["artifact"] in vendor]
    accepted = [match for match in report.get("ignoredMatches", []) if any("vulnerability" in rule for rule in match.get("appliedIgnoreRules", []))]
    return ours, theirs, unique(accepted)


def failing(ours):
    return [item for item in ours if item["severity"] in FAIL_ON]


def render(ours, theirs, ignored):
    lines = ["## Vulnerability scan", "", f"Fixable findings in components we ship: {len(ours)}", ""]
    if ours:
        lines += ["| Severity | Package | Version | Fixed in | ID |", "| --- | --- | --- | --- | --- |"]
        lines += [
            f"| {item['severity']} | {item['package']} | {item['version']} | {item['fixed_in']} | {item['id']} |"
            for item in ours
        ]
        lines.append("")
    lines += [f"ExpressVPN components (need an ExpressVPN release): {len(theirs)}", ""]
    if theirs:
        counts = {}
        for item in theirs:
            counts.setdefault((item["package"], item["version"]), Counter())[item["severity"]] += 1
        lines += ["| Package | Version | " + " | ".join(SEVERITIES) + " |", "| --- " * (len(SEVERITIES) + 2) + "|"]
        lines += [
            f"| {package} | {version} | " + " | ".join(str(count[severity]) for severity in SEVERITIES) + " |"
            for (package, version), count in sorted(counts.items())
        ]
        lines.append("")
    if ignored:
        lines += ["Accepted in .grype.yaml:", ""]
        lines += [
            f"- {item['id']} in {item['package']} {item['version']}: {'; '.join(item['reasons']) or 'no reason given'}"
            for item in ignored
        ]
        lines.append("")
    blocking = failing(ours)
    if blocking:
        lines.append(f"Failing: {len(blocking)} fixable {' or '.join(FAIL_ON).lower()} finding(s) in components we ship.")
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) not in (2, 3):
        sys.exit(__doc__.strip().splitlines()[-1])
    sbom = Path(argv[1])
    report = run_grype(sbom)
    if len(argv) == 3:
        Path(argv[2]).write_text(json.dumps(report, indent=2) + "\n")
    ours, theirs, ignored = classify(report, json.loads(sbom.read_text()))
    summary = render(ours, theirs, ignored)
    print(summary, end="")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write(summary)
    return 1 if failing(ours) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
