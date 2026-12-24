"""Join every source into one list of Observations."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

from . import distros, sources
from .context import Context
from .model import Date, Observation, parse_date

KERNEL_CNA_START = Date(2024, 2, 13)  # kernel.org became a CNA


def _pick(advisories: list[tuple], fixed_version: str) -> tuple | None:
    """Earliest advisory, preferring one that ships the tracker's fixed version."""
    if not advisories:
        return None
    exact = [a for a in advisories if fixed_version and a[2] == fixed_version]
    return (exact or advisories)[0]


def build(root: Path, network: bool = True, log=print) -> tuple[list[Observation], Date, dict]:
    kev, kev_released = sources.load_kev(root)
    kernel = sources.kernel_cves(root, KERNEL_CNA_START)
    log(f"KEV entries: {len(kev)}; kernel-CNA CVEs since {KERNEL_CNA_START}: {len(kernel)}")

    # Censoring date: the day the raw files were downloaded. Anything fixed up
    # to then counts as fixed, anything open is open "at least until then".
    files = {"kev.json"}.union(*(a.FILES for a in distros.ADAPTERS))
    as_of = min(Date.fromtimestamp((root / f).stat().st_mtime) for f in files)

    diag = {"dropped_before_release": 0, "fixed_undated": 0, "fixed_before_disclosure": 0}
    ctx = Context(root, kev, kernel, distros.RELEASE_BY_KEY, distros.KERNEL_PACKAGES, as_of, network, diag=diag)
    published = ctx.memo("published", lambda: sources.osv_published(root, ctx.wanted), *sources.PUBLISHED_FILES)
    ctx.published = {**kernel, **published}

    obs: list[Observation] = []
    for adapter in distros.ADAPTERS:
        table, advisories, archive = adapter.read(ctx)
        ctx.tracked.update(cve for cve, _, _ in table)
        log(f"{adapter.LABEL}: {len(table)} status rows")
        for key, st in table.items():
            cve, rel_key, pkg = key
            if not ctx.in_scope(key):
                continue
            if not ctx.after_release(key):
                diag["dropped_before_release"] += 1
                continue
            pub = ctx.published[cve]
            o = Observation(
                cohort="kev" if cve in kev else "kernel",
                cve=cve, release=rel_key, package=pkg, published=pub, status="open",
                kev_added=kev[cve]["added"] if cve in kev else None, state=st.get("state", ""),
            )
            if st["status"] == "fixed":
                o.fixed_version = st.get("fixed_version", "")
                hit = _pick(advisories.get(key, []), o.fixed_version)
                # An advisory can trail the package by days, so the fix date is
                # the earlier of the two. Fixes with no advisory at all are
                # dated by the archive alone.
                up = archive.get((pkg, o.fixed_version))
                if hit:
                    o.fixed, o.advisory, o.date_source = hit[0], hit[1], "advisory"
                    o.fixed_version = o.fixed_version or hit[2]
                    if up and up[1] != "point-release" and up[0] < o.fixed:
                        o.fixed, o.date_source = up[0], "archive"
                elif up:
                    o.fixed, o.advisory = up[0], ""
                    o.date_source = "point-release" if up[1] == "point-release" else "archive"
                else:
                    diag["fixed_undated"] += 1
                    continue
                # A fix that shipped more than a day before the CVE went public
                # (kernel CVEs assigned to old fixes, embargoes) means the
                # release was never exposed after disclosure.
                if (pub - o.fixed).days > 1:
                    o.status = "pre"
                    diag["fixed_before_disclosure"] += 1
                else:
                    o.status = "fixed"
            obs.append(o)
    obs.sort(key=lambda o: (o.release, o.cve, o.package))
    log(f"observations: {len(obs)}  as_of={as_of}  {diag}")
    return obs, as_of, diag


FIELDS = ["cohort", "cve", "release", "package", "published", "status", "fixed", "advisory", "date_source",
          "fixed_version", "kev_added", "state"]


def write_csv(obs: list[Observation], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        for o in obs:
            w.writerow({k: v for k, v in o.to_row().items() if k in FIELDS})


def read_csv(path: Path) -> list[Observation]:
    out = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            out.append(Observation(
                cohort=r["cohort"], cve=r["cve"], release=r["release"], package=r["package"],
                published=parse_date(r["published"]), status=r["status"], fixed=parse_date(r["fixed"]),
                advisory=r["advisory"] or None, fixed_version=r.get("fixed_version", ""),
                date_source=r.get("date_source", ""), state=r.get("state", ""),
                kev_added=parse_date(r["kev_added"]),
            ))
    return out


if __name__ == "__main__":
    from .fetch import fetch_all
    root = fetch_all()
    o, as_of, _ = build(root, log=lambda m: print(m, file=sys.stderr))
    write_csv(o, Path("data/observations.csv"))
