"""Readers for each public data source.

All readers take the raw cache directory and return plain dicts keyed by
(cve, release_key, package). Nothing here does statistics.
"""

from __future__ import annotations

import json
import re
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Iterator

from .model import Date, Release, parse_date

# Releases we follow. GA dates are from the distros' release announcements.
RELEASES: list[Release] = [
    Release("debian", "12", Date(2023, 6, 10)),
    Release("debian", "13", Date(2025, 8, 9)),
    Release("ubuntu", "22.04", Date(2022, 4, 21)),
    Release("ubuntu", "24.04", Date(2024, 4, 25)),
    Release("ubuntu", "26.04", Date(2026, 4, 23)),
    Release("ubuntu", "22.04", Date(2022, 4, 21), "pro"),
    Release("ubuntu", "24.04", Date(2024, 4, 25), "pro"),
    Release("ubuntu", "26.04", Date(2026, 4, 23), "pro"),
    Release("rhel", "8", Date(2019, 5, 7)),
    Release("rhel", "9", Date(2022, 5, 17)),
    Release("rhel", "10", Date(2025, 5, 20)),
    Release("fedora", "44", Date(2026, 4, 28)),
    Release("fedora", "45", Date(2026, 11, 3)),
]
RELEASE_BY_KEY = {r.key: r for r in RELEASES}

DEBIAN_CODENAMES = {"bookworm": "12", "trixie": "13"}

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


# --------------------------------------------------------------------- KEV

def load_kev(root: Path) -> tuple[dict[str, dict], Date]:
    doc = json.loads((root / "kev.json").read_text())
    out = {}
    for v in doc["vulnerabilities"]:
        out[v["cveID"]] = {
            "added": parse_date(v["dateAdded"]),
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known",
        }
    return out, parse_date(doc.get("dateReleased"))


# --------------------------------------------------------------------- OSV

def iter_osv(zpath: Path, prefixes: tuple[str, ...], only: set[str] | None = None) -> Iterator[dict]:
    """Yield OSV records from an all.zip whose file names start with a prefix.

    `only` restricts to exact record ids (cheap: we never parse the rest).
    Withdrawn records (the publisher retracted them) are skipped.
    """
    with zipfile.ZipFile(zpath) as zf:
        for name in zf.namelist():
            if not name.startswith(prefixes):
                continue
            if only is not None and name[:-5] not in only:
                continue
            rec = json.loads(zf.read(name))
            if rec.get("withdrawn"):
                continue
            yield rec


def _fixed_versions(affected: dict) -> list[str]:
    return [e["fixed"] for r in affected.get("ranges", []) for e in r.get("events", []) if "fixed" in e]


def osv_published(root: Path, cves: set[str]) -> dict[str, Date]:
    """Earliest publication date any of the OSV feeds reports for each CVE.

    The kernel CNA records (Linux.zip) carry the CVE's own publish time; the
    Debian and Ubuntu per-CVE records copy the NVD publish time. We take the
    minimum, which is the moment the CVE became public.
    """
    best: dict[str, Date] = {}

    def offer(cve: str, d: Date | None) -> None:
        if d and (cve not in best or d < best[cve]):
            best[cve] = d

    for rec in iter_osv(root / "Linux.zip", ("CVE-",), {c for c in cves}):
        offer(rec["id"], parse_date(rec.get("published")))
    for rec in iter_osv(root / "Ubuntu.zip", ("UBUNTU-CVE-",), {f"UBUNTU-{c}" for c in cves}):
        offer(rec["id"][len("UBUNTU-"):], parse_date(rec.get("published")))
    for rec in iter_osv(root / "Debian.zip", ("DEBIAN-CVE-",), {f"DEBIAN-{c}" for c in cves}):
        offer(rec["id"][len("DEBIAN-"):], parse_date(rec.get("published")))
    return best


def kernel_cves(root: Path, since: Date) -> dict[str, Date]:
    """CVEs issued by the kernel CNA (Linux.zip, id CVE-*) since a date."""
    out = {}
    for rec in iter_osv(root / "Linux.zip", ("CVE-",)):
        if rec.get("withdrawn"):
            continue
        d = parse_date(rec.get("published"))
        if d and d >= since and CVE_RE.match(rec["id"]):
            out[rec["id"]] = d
    return out


def kernel_ranges(root: Path, cves: set[str]) -> dict[str, list[tuple]]:
    """CVE -> [(introduced, fixed or None)] upstream version ranges, from the kernel CNA records."""
    from .fedora import parse_version
    out = {}
    for rec in iter_osv(root / "Linux.zip", ("CVE-",), cves):
        rows = []
        for a in rec.get("affected", []):
            for g in a.get("ranges", []):
                if g["type"] != "ECOSYSTEM":
                    continue
                lo = None
                for e in g["events"]:
                    if "introduced" in e:
                        lo = parse_version(e["introduced"])
                    elif "fixed" in e and lo is not None:
                        rows.append((lo, parse_version(e["fixed"])))
                        lo = None
                if lo is not None:
                    rows.append((lo, None))
        out[rec["id"]] = rows
    return out


# ------------------------------------------------------------------ Debian

def debian_advisories(root: Path) -> dict[tuple[str, str, str], list[tuple[Date, str, str]]]:
    """(cve, 'debian:12', source package) -> [(date, DSA/DLA id, fixed version)]."""
    idx: dict[tuple[str, str, str], list] = defaultdict(list)
    for rec in iter_osv(root / "Debian.zip", ("DSA-", "DLA-")):
        d = parse_date(rec.get("published"))
        cves = [c for c in rec.get("upstream", []) + rec.get("aliases", []) if CVE_RE.match(c)]
        for a in rec.get("affected", []):
            eco = a["package"]["ecosystem"]  # "Debian:12"
            if not eco.startswith("Debian:"):
                continue
            rel = "debian:" + eco.split(":", 1)[1]
            if rel not in RELEASE_BY_KEY:
                continue
            fixed = _fixed_versions(a)
            for c in cves:
                idx[(c, rel, a["package"]["name"])].append((d, rec["id"], fixed[0] if fixed else ""))
    for v in idx.values():
        v.sort()
    return idx


def debian_tracker(root: Path, cves: set[str] | None) -> dict[tuple[str, str, str], dict]:
    """(cve, 'debian:12', source package) -> {'status', 'fixed_version', 'nodsa'}.

    Entries with fixed_version '0' mean "never affected" and are dropped.
    """
    doc = json.loads((root / "debian_tracker.json").read_text())
    out = {}
    for pkg, entries in doc.items():
        for cve, e in entries.items():
            if cves is not None and cve not in cves:
                continue
            for codename, r in e.get("releases", {}).items():
                ver = DEBIAN_CODENAMES.get(codename)
                if not ver:
                    continue
                fv = r.get("fixed_version")
                if r.get("status") == "resolved" and fv == "0":
                    continue
                urgency = r.get("urgency", "")
                out[(cve, f"debian:{ver}", pkg)] = {
                    "status": "fixed" if r.get("status") == "resolved" else "open",
                    "fixed_version": fv or "",
                    # Debian's word for "decided not to fix" lives in urgency
                    # (end-of-life, unimportant) or the no-DSA reason (ignored, postponed).
                    "nodsa": (urgency if urgency in ("end-of-life", "unimportant") else "")
                             or r.get("nodsa_reason") or ("nodsa" if "nodsa" in r else ""),
                }
    return out


# ------------------------------------------------------------------ Ubuntu

UBUNTU_ECO = re.compile(r"^Ubuntu:(?:(Pro):)?(\d\d\.\d\d)(?::LTS)?$")


def ubuntu_release_key(ecosystem: str) -> str | None:
    """'Ubuntu:24.04:LTS' -> 'ubuntu:24.04'; 'Ubuntu:Pro:24.04:LTS' -> 'ubuntu:24.04:pro'.

    FIPS, Realtime and other Pro sub-streams are ignored.
    """
    m = UBUNTU_ECO.match(ecosystem)
    if not m:
        return None
    key = f"ubuntu:{m.group(2)}" + (":pro" if m.group(1) else "")
    return key if key in RELEASE_BY_KEY else None


def ubuntu_notices(root: Path) -> dict[tuple[str, str, str], list[tuple[Date, str, str]]]:
    """(cve, release key, source package) -> [(USN date, USN id, fixed version)]."""
    idx: dict[tuple[str, str, str], list] = defaultdict(list)
    for rec in iter_osv(root / "Ubuntu.zip", ("USN-",)):
        d = parse_date(rec.get("published"))
        cves = [c for c in rec.get("upstream", []) if CVE_RE.match(c)]
        for a in rec.get("affected", []):
            rel = ubuntu_release_key(a["package"]["ecosystem"])
            if not rel:
                continue
            fixed = _fixed_versions(a)
            for c in cves:
                idx[(c, rel, a["package"]["name"])].append((d, rec["id"], fixed[0] if fixed else ""))
    for v in idx.values():
        v.sort()
    return idx


def ubuntu_status(root: Path, cves: set[str]) -> dict[tuple[str, str, str], dict]:
    """(cve, release key, source package) -> {'status', 'fixed_version'} from UBUNTU-CVE records.

    A package listed with a 'fixed' event is fixed; listed without one it is
    still vulnerable (needed / deferred / needs-triage). Packages Canonical
    considers not affected are not listed at all.
    """
    out = {}
    for rec in iter_osv(root / "Ubuntu.zip", ("UBUNTU-CVE-",), {f"UBUNTU-{c}" for c in cves}):
        cve = rec["id"][len("UBUNTU-"):]
        for a in rec.get("affected", []):
            rel = ubuntu_release_key(a["package"]["ecosystem"])
            if not rel:
                continue
            fixed = _fixed_versions(a)
            out[(cve, rel, a["package"]["name"])] = {
                "status": "fixed" if fixed else "open",
                "fixed_version": fixed[0] if fixed else "",
            }
    return out
