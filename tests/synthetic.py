"""A tiny synthetic snapshot of every source, shared by the tests that need a raw directory (no network).

If your distro reads a file of its own, write a small one here with at least one
fixed and one still-open CVE.
"""

import json
import subprocess
import zipfile
from pathlib import Path


def osv_zip(path: Path, records: list[dict]) -> None:
    with zipfile.ZipFile(path, "w") as z:
        for r in records:
            z.writestr(r["id"] + ".json", json.dumps(r))


def aff(eco, name, fixed=None):
    ev = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"package": {"name": name, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": ev}]}


def kernel_cve(cve: str, fixed: str | None) -> dict:
    return {"id": cve, "published": "2026-05-05T09:00:00Z", "affected": [aff("Linux", "Kernel", fixed)]}


def write_raw(root: Path) -> None:
    (root / "kev.json").write_text(json.dumps({"dateReleased": "2026-11-06T00:00:00Z", "vulnerabilities": [
        {"cveID": "CVE-2025-1000", "dateAdded": "2025-01-10", "vendorProject": "OpenSSL", "product": "OpenSSL"},
        {"cveID": "CVE-2025-2000", "dateAdded": "2025-03-01", "vendorProject": "Roundcube", "product": "Webmail"},
        {"cveID": "CVE-2020-9999", "dateAdded": "2021-01-01", "vendorProject": "Old", "product": "Thing"},
        {"cveID": "CVE-2025-4000", "dateAdded": "2025-02-01", "vendorProject": "X", "product": "NoTrackerFile"},
        {"cveID": "CVE-2025-5000", "dateAdded": "2025-02-01", "vendorProject": "Y", "product": "Withdrawn"},
    ]}))
    (root / "debian_tracker.json").write_text(json.dumps({
        "openssl": {"CVE-2025-1000": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "3.0.15-1~deb12u1"},
            "trixie": {"status": "resolved", "fixed_version": "0"}}}},     # never affected
        "roundcube": {"CVE-2025-2000": {"releases": {"bookworm": {"status": "open", "nodsa": "Minor"}}}},
        "old": {"CVE-2020-9999": {"releases": {"bookworm": {"status": "open"}}}},  # predates Debian 12
        "linux": {"CVE-2025-3000": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "6.1.128-1"},  # dated by DSA
            "trixie": {"status": "resolved", "fixed_version": "6.12.9-1"}}},   # trixie not out yet
                  "CVE-2025-3001": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "6.1.120-1"}}}},  # upload long before CVE
    }))
    osv_zip(root / "Debian.zip", [
        {"id": "DSA-5900-1", "published": "2025-01-06T00:00:00Z", "upstream": ["CVE-2025-1000"],
         "affected": [aff("Debian:12", "openssl", "3.0.15-1~deb12u1")]},
        {"id": "DSA-5950-1", "published": "2025-02-20T00:00:00Z", "upstream": ["CVE-2025-3000"],
         "affected": [aff("Debian:12", "linux", "6.1.128-1")]},
        {"id": "DEBIAN-CVE-2025-1000", "published": "2025-01-07T15:00:00Z", "upstream": ["CVE-2025-1000"], "affected": []},
    ])
    osv_zip(root / "Ubuntu.zip", [
        {"id": "UBUNTU-CVE-2025-1000", "published": "2025-01-07T15:00:00Z",
         "affected": [aff("Ubuntu:24.04:LTS", "openssl", "3.0.13-0ubuntu3.4"),
                      aff("Ubuntu:22.04:LTS", "openssl"), aff("Ubuntu:22.04:LTS", "openssl3-compat")]},
        {"id": "UBUNTU-CVE-2025-2000", "published": "2025-02-01T00:00:00Z",
         "affected": [aff("Ubuntu:Pro:24.04:LTS", "roundcube", "1.6.5+dfsg-1ubuntu0.1~esm1")]},
        {"id": "UBUNTU-CVE-2025-3000", "published": "2025-02-10T00:00:00Z",
         "affected": [aff("Ubuntu:24.04:LTS", "linux"), aff("Ubuntu:24.04:LTS", "linux-aws")]},
        {"id": "UBUNTU-CVE-2025-4000", "published": "2025-01-20T00:00:00Z",
         "affected": [aff("Ubuntu:24.04:LTS", "golang-x-client")]},
        {"id": "UBUNTU-CVE-2025-5000", "published": "2025-01-20T00:00:00Z", "withdrawn": "2025-03-01T00:00:00Z",
         "affected": [aff("Ubuntu:24.04:LTS", "openssl")]},
        {"id": "USN-7200-1", "published": "2025-01-21T00:00:00Z", "upstream": ["CVE-2025-1000"],
         "affected": [aff("Ubuntu:24.04:LTS", "openssl", "3.0.13-0ubuntu3.4")]},
        {"id": "USN-7300-1", "published": "2025-03-05T00:00:00Z", "upstream": ["CVE-2025-2000"],
         "affected": [aff("Ubuntu:Pro:24.04:LTS", "roundcube", "1.6.5+dfsg-1ubuntu0.1~esm1")]},
    ])
    osv_zip(root / "Linux.zip", [
        {"id": "CVE-2025-3000", "published": "2025-02-10T09:00:00Z", "affected": []},
        {"id": "CVE-2025-3001", "published": "2025-02-10T09:00:00Z", "affected": []},
        # For distros whose state follows from upstream versions (upstream_kernel.py):
        # one bug no kernel has a fix for, and some fixed in successive series.
        kernel_cve("CVE-2026-6000", None), kernel_cve("CVE-2026-6001", "7.0.10"), kernel_cve("CVE-2026-6002", "7.1"),
        kernel_cve("CVE-2026-6003", "7.2"), kernel_cve("CVE-2026-6004", "7.3"),
    ])
    (root / "redhat").mkdir()
    (root / "redhat" / "CVE-2025-1000.json").write_text(json.dumps({
        "affected_release": [{"product_name": "Red Hat Enterprise Linux 9", "release_date": "2025-01-15T00:00:00Z",
                              "advisory": "RHSA-2025:100", "package": "openssl-1:3.0.7-29.el9_5"},
                             {"product_name": "Red Hat Enterprise Linux 9.2 Extended Update Support",
                              "release_date": "2025-01-30T00:00:00Z", "advisory": "RHSA-2025:200",
                              "package": "openssl-1:3.0.7-20.el9_2"}],
        "package_state": [{"product_name": "Red Hat Enterprise Linux 8", "fix_state": "Affected", "package_name": "openssl"}]}))
    for c in ("CVE-2025-2000", "CVE-2020-9999", "CVE-2025-4000", "CVE-2025-5000"):
        (root / "redhat" / f"{c}.json").write_text("{}")
    # The Ubuntu CVE Tracker clone. CVE-2025-4000 has no file in it.
    uct = root / "uct"
    (uct / "active").mkdir(parents=True)
    (uct / "active" / "CVE-2025-1000").write_text("Candidate: CVE-2025-1000\njammy_openssl: needed\n"
                                                  "jammy_openssl3-compat: needs-triage\n"
                                                  "noble_openssl: released (3.0.13-0ubuntu3.4)\n")
    # kernel.org's CVE records, for distros whose state follows from upstream versions
    for cve, fixed in (("CVE-2026-6000", None), ("CVE-2026-6001", "7.0.10"), ("CVE-2026-6002", "7.1"),
                       ("CVE-2026-6003", "7.2"), ("CVE-2026-6004", "7.3")):
        rows = [{"version": "0", "status": "affected", "versionType": "semver", "lessThan": fixed or "99.0"}]
        f = root / "vulns" / "cve" / "published" / "2026" / f"{cve}.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"containers": {"cna": {"title": cve, "affected": [{"defaultStatus": "unaffected", "versions": rows}]}}}))
    for repo in (uct, root / "vulns"):
        commit(repo)


def commit(path: Path) -> None:
    git = ["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    for cmd in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *cmd], check=True)
