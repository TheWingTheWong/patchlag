"""Debian: the security tracker lists a state per CVE, package and release.

Fix dates come from DSA/DLA advisories and from snapshot.debian.org, which
records when a version first reached debian-security.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .. import fetch, snapshot
from ..model import Date, Release, parse_date
from ..sources import CVE_RE, fixed_versions, iter_osv

NAME, LABEL, KERNEL = "debian", "Debian", "linux"
RELEASES = [
    Release(NAME, "12", Date(2023, 6, 10), color="#2a78d6", default_on=True),
    Release(NAME, "13", Date(2025, 8, 9), color="#6250d6", default_on=True),
]
KEYS = {r.key for r in RELEASES}
CODENAMES = {"bookworm": "12", "trixie": "13"}
FILES = {f: fetch.SOURCES[f] for f in ("debian_tracker.json", "Debian.zip")}


def read(ctx) -> tuple[dict, dict, dict]:
    status = ctx.memo("debian_status", lambda: ctx.scope(tracker(ctx.root, ctx.wanted)), "debian_tracker.json")
    need = {(pkg, st["fixed_version"]) for (_, _, pkg), st in status.items() if st["status"] == "fixed"}
    return (status, ctx.memo("debian_advisories", lambda: advisories(ctx.root), "Debian.zip"),
            snapshot.first_seen(need, network=ctx.network))


def advisories(root: Path) -> dict[tuple[str, str, str], list[tuple[Date, str, str]]]:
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
            if rel not in KEYS:
                continue
            fixed = fixed_versions(a)
            for c in cves:
                idx[(c, rel, a["package"]["name"])].append((d, rec["id"], fixed[0] if fixed else ""))
    for v in idx.values():
        v.sort()
    return idx


def tracker(root: Path, cves: set[str] | None) -> dict[tuple[str, str, str], dict]:
    """(cve, 'debian:12', source package) -> {'status', 'fixed_version', 'state'}.

    Entries with fixed_version '0' mean "never affected" and are dropped.
    """
    doc = json.loads((root / "debian_tracker.json").read_text())
    out = {}
    for pkg, entries in doc.items():
        for cve, e in entries.items():
            if cves is not None and cve not in cves:
                continue
            for codename, r in e.get("releases", {}).items():
                ver = CODENAMES.get(codename)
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
                    "state": (urgency if urgency in ("end-of-life", "unimportant") else "")
                             or r.get("nodsa_reason") or ("nodsa" if "nodsa" in r else ""),
                }
    return out
