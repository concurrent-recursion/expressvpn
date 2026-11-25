#!/usr/bin/env python3
"""Add the components Syft can't see to its SPDX JSON for the image.

Syft only finds Debian packages and Go build info. ExpressVPN comes from a
.run installer and bundles its own Qt, ICU, OpenVPN, Unbound and shadowsocks
(its bundled OpenSSL is removed at build time, so it's listed only if a copy is
ever present again); microsocks and cloudflare-speed-cli are plain binaries.
Their versions are read from the image itself: the manifest the Dockerfile
writes, plus the bundled libraries and binaries. Rust crates are read from the
source paths compiled into expressvpn-lightway-rs and cloudflare-speed-cli, so
only crates that left such a path are listed.

Usage: add_components.py <image> <syft-spdx.json> <output.json>
"""

import json
import re
import subprocess
import sys

PROBE = r"""
import glob, json, os, re, subprocess

def first_file(pattern):
    for path in sorted(glob.glob(pattern)):
        if not os.path.islink(path):
            return path
    return None

def search(pattern, regex):
    path = first_file(pattern)
    if not path:
        return None, None
    with open(path, "rb") as handle:
        match = re.search(regex, handle.read())
    return (match.group(1).decode() if match else None), path

def output(args):
    env = dict(os.environ, LD_LIBRARY_PATH="/opt/expressvpn/lib")
    try:
        result = subprocess.run(args, capture_output=True, text=True, env=env, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout + result.stderr

def from_output(args, regex):
    match = re.search(regex, output(args))
    return match.group(1) if match else None

with open("/usr/share/doc/expressvpn-container/components.json") as handle:
    manifest = json.load(handle)

found = {"manifest": manifest, "bundled": {}}
openssl, openssl_path = search("/opt/expressvpn/lib/libcrypto.so*", rb"OpenSSL (\d+\.\d+\.\d+[a-z]?) ")
qt, qt_path = search("/opt/expressvpn/lib/libQt6Core.so*", rb"\x00(6\.\d+\.\d+)\x00")
icu, icu_path = search("/opt/expressvpn/lib/libicuuc.so*", rb"\x00(\d{2}\.\d+(?:\.\d+)?)\x00")
if openssl_path:
    found["bundled"]["openssl"] = (openssl, openssl_path)
found["bundled"]["qt"] = (qt, qt_path)
found["bundled"]["icu"] = (icu, icu_path)
found["bundled"]["openvpn"] = (
    from_output(["/opt/expressvpn/bin/expressvpn-openvpn", "--version"], r"OpenVPN (\S+) "),
    "/opt/expressvpn/bin/expressvpn-openvpn",
)
found["bundled"]["unbound"] = (
    from_output(["/opt/expressvpn/bin/expressvpn-unbound", "-V"], r"Version (\S+)"),
    "/opt/expressvpn/bin/expressvpn-unbound",
)
found["bundled"]["shadowsocks-libev"] = (
    from_output(["/opt/expressvpn/bin/expressvpn-ss-local", "-h"], r"shadowsocks-libev (\S+)"),
    "/opt/expressvpn/bin/expressvpn-ss-local",
)
def crates(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return []
    pattern = rb"index\.crates\.io-[0-9a-f]+/([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)/"
    return sorted({(m.group(1).decode(), m.group(2).decode()) for m in re.finditer(pattern, data)})

found["crates"] = {
    "expressvpn": ["/opt/expressvpn/bin/expressvpn-lightway-rs", crates("/opt/expressvpn/bin/expressvpn-lightway-rs")],
    "cloudflare-speed-cli": ["/usr/local/bin/cloudflare-speed-cli", crates("/usr/local/bin/cloudflare-speed-cli")],
}
found["expressvpnctl"] = from_output(["expressvpnctl", "--version"], r"(\d+\.\d+\.\d+)\+(\d+)")
found["speed_cli"] = from_output(["cloudflare-speed-cli", "--version"], r"cloudflare-speed-cli (\S+)")
print(json.dumps(found))
"""

# name: (supplier, license, CPE vendor:product). Licenses are the upstream projects' declared licenses.
BUNDLED = {
    "openssl": ("Organization: OpenSSL Software Foundation", "Apache-2.0", "openssl:openssl"),
    "qt": ("Organization: The Qt Company", "LGPL-3.0-only", "qt:qt"),
    "icu": ("Organization: Unicode, Inc.", "Unicode-3.0", "unicode:international_components_for_unicode"),
    "openvpn": ("Organization: OpenVPN Inc.", "GPL-2.0-only", "openvpn:openvpn"),
    "unbound": ("Organization: NLnet Labs", "BSD-3-Clause", "nlnetlabs:unbound"),
    "shadowsocks-libev": ("Organization: shadowsocks", "GPL-3.0-or-later", "shadowsocks:shadowsocks-libev"),
}


def fail(message):
    sys.exit(f"add_components: {message}")


def probe(image):
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint", "python3", image, "-c", PROBE],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        fail(f"probing {image} failed:\n{result.stderr}")
    return json.loads(result.stdout)


def spdx_id(name):
    return "SPDXRef-Package-added-" + re.sub(r"[^A-Za-z0-9.-]", "-", name)


def package(name, version, supplier, license_declared, source, refs, download="NOASSERTION", sha256=None):
    entry = {
        "name": name,
        "SPDXID": spdx_id(name),
        "versionInfo": version,
        "supplier": supplier,
        "downloadLocation": download,
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": license_declared,
        "copyrightText": "NOASSERTION",
        "sourceInfo": source,
        "externalRefs": refs,
    }
    if sha256:
        entry["checksums"] = [{"algorithm": "SHA256", "checksumValue": sha256}]
    return entry


def cpe(vendor_product, version):
    return {
        "referenceCategory": "SECURITY",
        "referenceType": "cpe23Type",
        "referenceLocator": f"cpe:2.3:a:{vendor_product}:{version}:*:*:*:*:*:*:*",
    }


def purl(locator):
    return {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": locator}


def build_packages(found):
    manifest = found["manifest"]
    expressvpn = manifest["expressvpn"]
    ctl_version = found.get("expressvpnctl")
    if not ctl_version:
        fail("expressvpnctl --version gave no version")

    packages = [
        package(
            "expressvpn",
            expressvpn["version"],
            "Organization: ExpressVPN",
            "LicenseRef-ExpressVPN-proprietary",
            f"installed from the signed ExpressVPN .run installer (signer {expressvpn['signed_by']}) into /opt/expressvpn",
            [cpe("expressvpn:expressvpn", expressvpn["version"]), purl(f"pkg:generic/expressvpn@{expressvpn['version']}")],
            download=expressvpn["url"],
            sha256=expressvpn["sha256"],
        ),
        package(
            "microsocks",
            manifest["microsocks"]["commit"],
            "Person: rofl0r",
            "MIT",
            "built from source at the pinned commit; /usr/local/bin/microsocks",
            [purl(f"pkg:github/rofl0r/microsocks@{manifest['microsocks']['commit']}")],
            download=f"git+{manifest['microsocks']['url']}@{manifest['microsocks']['commit']}",
        ),
        package(
            "cloudflare-speed-cli",
            manifest["cloudflare_speed_cli"]["version"],
            "Person: kavehtehrani",
            "MIT",
            "prebuilt x86_64-musl release binary, checksum verified at build; /usr/local/bin/cloudflare-speed-cli",
            [purl(f"pkg:cargo/cloudflare-speed-cli@{manifest['cloudflare_speed_cli']['version']}")],
            download=manifest["cloudflare_speed_cli"]["url"],
            sha256=manifest["cloudflare_speed_cli"]["sha256"],
        ),
    ]

    if found.get("speed_cli") != manifest["cloudflare_speed_cli"]["version"]:
        fail(f"cloudflare-speed-cli reports {found.get('speed_cli')}, manifest says {manifest['cloudflare_speed_cli']['version']}")

    bundled_ids = []
    for name, (version, path) in found["bundled"].items():
        if not version:
            fail(f"could not determine the version of bundled {name} ({path or 'not found'})")
        supplier, license_declared, vendor_product = BUNDLED[name]
        packages.append(
            package(
                name,
                version,
                supplier,
                license_declared,
                f"bundled by ExpressVPN; version read from {path}",
                [cpe(vendor_product, version), purl(f"pkg:generic/{name}@{version}")],
            )
        )
        bundled_ids.append(spdx_id(name))

    crate_ids = []
    for parent, (binary, crate_list) in found["crates"].items():
        if not crate_list:
            fail(f"found no Rust crate paths in {binary}")
        for name, version in crate_list:
            entry = package(
                name,
                version,
                "NOASSERTION",
                "NOASSERTION",
                f"Rust crate compiled into {binary}; version read from its embedded source path",
                [purl(f"pkg:cargo/{name}@{version}")],
                download=f"https://crates.io/crates/{name}/{version}",
            )
            entry["SPDXID"] = spdx_id(f"{parent}-crate-{name}-{version}")
            packages.append(entry)
            crate_ids.append((spdx_id(parent), entry["SPDXID"]))
    return packages, bundled_ids, crate_ids


def main(image, syft_path, output_path):
    with open(syft_path) as handle:
        document = json.load(handle)

    roots = [
        rel["relatedSpdxElement"]
        for rel in document.get("relationships", [])
        if rel["spdxElementId"] == "SPDXRef-DOCUMENT" and rel["relationshipType"] == "DESCRIBES"
    ]
    if not roots:
        fail("the Syft document has no DESCRIBES relationship to the image")
    root = roots[0]

    packages, bundled_ids, crate_ids = build_packages(probe(image))
    existing = {pkg["SPDXID"] for pkg in document["packages"]}
    if existing & {pkg["SPDXID"] for pkg in packages}:
        fail("the document already contains added components")
    document["packages"].extend(packages)

    expressvpn_id = spdx_id("expressvpn")
    relationships = document.setdefault("relationships", [])
    for pkg in packages[:3]:
        relationships.append({"spdxElementId": root, "relationshipType": "CONTAINS", "relatedSpdxElement": pkg["SPDXID"]})
    for bundled in bundled_ids:
        relationships.append(
            {"spdxElementId": expressvpn_id, "relationshipType": "CONTAINS", "relatedSpdxElement": bundled}
        )
    for parent_id, crate_id in crate_ids:
        relationships.append({"spdxElementId": parent_id, "relationshipType": "CONTAINS", "relatedSpdxElement": crate_id})
    for pkg in document["packages"]:
        if pkg["SPDXID"] not in existing:
            continue
        if "/opt/expressvpn/" in pkg.get("sourceInfo", ""):
            relationships.append(
                {"spdxElementId": expressvpn_id, "relationshipType": "CONTAINS", "relatedSpdxElement": pkg["SPDXID"]}
            )

    document["creationInfo"]["creators"].append("Tool: expressvpn-container-sbom/add_components.py")
    document.setdefault("hasExtractedLicensingInfos", []).append(
        {
            "licenseId": "LicenseRef-ExpressVPN-proprietary",
            "extractedText": "ExpressVPN client software, distributed under ExpressVPN's terms of service.",
            "name": "ExpressVPN proprietary",
        }
    )

    with open(output_path, "w") as handle:
        json.dump(document, handle, indent=2)
    named = [p for p in packages if p["SPDXID"] not in {crate for _, crate in crate_ids}]
    print(
        f"Added {len(packages)} components to {output_path}: "
        + ", ".join(f"{p['name']} {p['versionInfo']}" for p in named)
        + f", plus {len(crate_ids)} Rust crates"
    )


if __name__ == "__main__":
    if len(sys.argv) != 4:
        fail("usage: add_components.py <image> <syft-spdx.json> <output.json>")
    main(*sys.argv[1:])
