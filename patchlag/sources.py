"""Readers for the data every distro shares: KEV, OSV exports, kernel CNA records.

What only one distro needs lives in its module under distros/.
"""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Iterator

from .model import Date, parse_date
from .upstream_kernel import parse_version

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


def fixed_versions(affected: dict) -> list[str]:
    return [e["fixed"] for r in affected.get("ranges", []) for e in r.get("events", []) if "fixed" in e]


# The files osv_published() reads.
PUBLISHED_FILES = ("Linux.zip", "Ubuntu.zip", "Debian.zip")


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
