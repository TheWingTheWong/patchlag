"""Ubuntu, with and without Pro.

Per-CVE states come from Canonical's OSV export, corrected with the triage
states in the Ubuntu CVE Tracker (see ubuntu_cve.py for why the export is not
enough). Fix dates come from USNs and from Launchpad, which records when a
version reached -security or -updates.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from .. import fetch, launchpad, ubuntu_cve
from ..model import Date, Release, parse_date
from ..sources import CVE_RE, fixed_versions, iter_osv

NAME, LABEL, KERNEL = "ubuntu", "Ubuntu", "linux"
RELEASES = [
    Release(NAME, "22.04", Date(2022, 4, 21), color="#eb6834", default_on=True),
    Release(NAME, "24.04", Date(2024, 4, 25), color="#eda100", default_on=True),
    Release(NAME, "26.04", Date(2026, 4, 23), color="#e87ba4", default_on=True),
    Release(NAME, "22.04", Date(2022, 4, 21), "pro"),
    Release(NAME, "24.04", Date(2024, 4, 25), "pro"),
    Release(NAME, "26.04", Date(2026, 4, 23), "pro"),
]
KEYS = {r.key: r for r in RELEASES}
FILES = {"Ubuntu.zip": fetch.SOURCES["Ubuntu.zip"]}


def read(ctx) -> tuple[dict, dict, dict]:
    status = ctx.memo("ubuntu_status", lambda: ctx.scope(cve_records(ctx.root, ctx.wanted)), "Ubuntu.zip")
    # Ubuntu Pro archives are private, so Launchpad cannot date Pro-only fixes.
    need = {(pkg, st["fixed_version"]) for (_, rel, pkg), st in status.items()
            if st["status"] == "fixed" and KEYS[rel].track == "main"}
    archive = launchpad.published(need, network=ctx.network)
    ctx.tracked.update(cve for cve, _, _ in status)  # before triage() drops any
    return (triage(ctx, status, archive), ctx.memo("ubuntu_notices", lambda: notices(ctx.root), "Ubuntu.zip"),
            archive)


def triage(ctx, status: dict, archive: dict) -> dict:
    """Apply Canonical's own triage state: drop exploited CVEs nobody has
    triaged or that do not affect Ubuntu, and count a kernel fix as shipped if
    the tracker still says pending but the kernel is out (added to `archive`)."""
    states = ubuntu_cve.statuses({cve for (cve, _, pkg), st in status.items()
                                  if cve in ctx.kev or (pkg == KERNEL and st["status"] == "open")}, ctx.root)
    kernels = {v: [k for k in ks if k[0] <= ctx.as_of] for v, ks in launchpad.kernels(network=ctx.network).items()}
    ctx.diag.update(ubuntu_untriaged_or_not_affected=0, ubuntu_shipped_before_tracker=0)
    out = {}
    for key, st in status.items():
        cve, rel_key, pkg = key
        rel = KEYS[rel_key]
        if rel.track != "main" or not ctx.after_release(key):
            out[key] = st
            continue
        entry = states.get(cve, {}).get(rel.version, {}).get(pkg)
        if cve in ctx.kev:
            # No entry, or no tracker file at all, counts as untriaged.
            state = entry[0] if entry else "needs-triage"
            if state in ("needs-triage", "not-affected", "DNE"):
                ctx.diag["ubuntu_untriaged_or_not_affected"] += 1
                continue
            st = {**st, "state": state}
        if pkg == KERNEL and st["status"] == "open":
            shipped = ubuntu_cve.shipped_pending(entry, kernels.get(rel.version, []))
            if shipped:
                day, version = shipped
                st = {"status": "fixed", "fixed_version": version, "state": "pending"}
                archive[(pkg, version)] = (day, "published")
                ctx.diag["ubuntu_shipped_before_tracker"] += 1
        out[key] = st
    return out


ECOSYSTEM = re.compile(r"^Ubuntu:(?:(Pro):)?(\d\d\.\d\d)(?::LTS)?$")


def release_key(ecosystem: str) -> str | None:
    """'Ubuntu:24.04:LTS' -> 'ubuntu:24.04'; 'Ubuntu:Pro:24.04:LTS' -> 'ubuntu:24.04:pro'.

    FIPS, Realtime and other Pro sub-streams are ignored.
    """
    m = ECOSYSTEM.match(ecosystem)
    if not m:
        return None
    key = f"ubuntu:{m.group(2)}" + (":pro" if m.group(1) else "")
    return key if key in KEYS else None


def notices(root: Path) -> dict[tuple[str, str, str], list[tuple[Date, str, str]]]:
    """(cve, release key, source package) -> [(USN date, USN id, fixed version)]."""
    idx: dict[tuple[str, str, str], list] = defaultdict(list)
    for rec in iter_osv(root / "Ubuntu.zip", ("USN-",)):
        d = parse_date(rec.get("published"))
        cves = [c for c in rec.get("upstream", []) if CVE_RE.match(c)]
        for a in rec.get("affected", []):
            rel = release_key(a["package"]["ecosystem"])
            if not rel:
                continue
            fixed = fixed_versions(a)
            for c in cves:
                idx[(c, rel, a["package"]["name"])].append((d, rec["id"], fixed[0] if fixed else ""))
    for v in idx.values():
        v.sort()
    return idx


def cve_records(root: Path, cves: set[str]) -> dict[tuple[str, str, str], dict]:
    """(cve, release key, source package) -> {'status', 'fixed_version'} from UBUNTU-CVE records.

    A package listed with a 'fixed' event is fixed; listed without one it is
    still vulnerable (needed / deferred / needs-triage). Packages Canonical
    considers not affected are not listed at all.
    """
    out = {}
    for rec in iter_osv(root / "Ubuntu.zip", ("UBUNTU-CVE-",), {f"UBUNTU-{c}" for c in cves}):
        cve = rec["id"][len("UBUNTU-"):]
        for a in rec.get("affected", []):
            rel = release_key(a["package"]["ecosystem"])
            if not rel:
                continue
            fixed = fixed_versions(a)
            out[(cve, rel, a["package"]["name"])] = {
                "status": "fixed" if fixed else "open",
                "fixed_version": fixed[0] if fixed else "",
            }
    return out
