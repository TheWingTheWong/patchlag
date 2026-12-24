"""Join every source into one list of Observations."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import pickle

from . import fedora, launchpad, redhat, snapshot, sources, ubuntu_cve
from .model import Date, Observation, parse_date
from .sources import RELEASE_BY_KEY

KERNEL_CNA_START = Date(2024, 2, 13)  # kernel.org became a CNA
KERNEL_PACKAGES = {"debian": "linux", "ubuntu": "linux", "rhel": "kernel", "fedora": "kernel"}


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

    wanted = set(kev) | set(kernel)

    def memo(name, fn, *inputs):
        """Cache a slow reader's result next to the raw files (local only)."""
        path = root / f".cache-{name}.pickle"
        newest = max((root / i).stat().st_mtime for i in inputs)
        if path.exists() and path.stat().st_mtime > newest:
            return pickle.loads(path.read_bytes())
        val = fn()
        path.write_bytes(pickle.dumps(val))
        return val

    scope = lambda table: {k: v for k, v in table.items() if _in_scope(k, kev, kernel)}
    deb_status = memo("deb_status", lambda: scope(sources.debian_tracker(root, wanted)), "debian_tracker.json", "kev.json")
    deb_adv = memo("deb_adv", lambda: sources.debian_advisories(root), "Debian.zip")
    ub_status = memo("ub_status", lambda: scope(sources.ubuntu_status(root, wanted)), "Ubuntu.zip", "kev.json")
    ub_adv = memo("ub_adv", lambda: sources.ubuntu_notices(root), "Ubuntu.zip")
    published = memo("published", lambda: sources.osv_published(root, wanted), "Linux.zip", "Ubuntu.zip", "Debian.zip", "kev.json")
    published.update({c: d for c, d in kernel.items() if c not in published})
    log(f"Debian tracker rows: {len(deb_status)}; Ubuntu status rows: {len(ub_status)}")

    # Ask Red Hat only about KEV CVEs that some distro tracks, plus Linux/Red Hat
    # vendor entries; the API has nothing on Windows or appliance firmware.
    linuxy = {c for (c, _, _) in deb_status} | {c for (c, _, _) in ub_status}
    rh_query = {c for c in kev if c in linuxy or kev[c]["vendor"] in ("Linux", "Red Hat")}
    rhel_keys = {k for k in RELEASE_BY_KEY if k.startswith("rhel:")}
    rh_status, rh_fix = redhat.status(root, rh_query, rhel_keys)

    # Censoring date: the day the raw files were downloaded. Anything fixed up
    # to then counts as fixed, anything open is open "at least until then".
    as_of = min(Date.fromtimestamp((root / f).stat().st_mtime)
                for f in ("kev.json", "debian_tracker.json", "Debian.zip", "Ubuntu.zip"))

    # Fedora has no per-CVE states; for the kernel they follow from the shipped
    # versions (see fedora.py). Exploited CVEs need every package, so Fedora is
    # in the kernel cohort only.
    ranges = memo("kernel_ranges", lambda: sources.kernel_ranges(root, set(kernel)), "Linux.zip")
    fed_status, fed_adv = fedora.status({c: r for c, r in ranges.items() if c not in kev},
                                        published, as_of, network=network)

    # When did the fixed version reach the archive users pull from? An
    # advisory can trail the package by days (Ubuntu kernels routinely reach
    # -security/-updates several days before their USN), so the fix date is the
    # earlier of the two. Fixes with no advisory at all are dated this way too.
    deb_need = {(k[2], st["fixed_version"]) for k, st in deb_status.items() if st["status"] == "fixed"}
    ub_need = {(k[2], st["fixed_version"]) for k, st in ub_status.items()
               if st["status"] == "fixed" and not k[1].endswith(":pro")}
    uploads = {"debian": snapshot.first_seen(deb_need, network=network),
               "ubuntu": launchpad.published(ub_need, network=network)}

    # Canonical's own triage state, for exploited CVEs and for kernel fixes that
    # shipped before the tracker said so (see ubuntu_cve.py).
    triage = ubuntu_cve.statuses({k[0] for k, st in ub_status.items()
                                  if k[0] in kev or (k[2] == "linux" and st["status"] == "open")}, root)
    ub_kernels = launchpad.kernels(network=network)

    diag = {"dropped_before_release": 0, "fixed_undated": 0, "fixed_before_disclosure": 0,
            "ubuntu_untriaged_or_not_affected": 0, "ubuntu_shipped_before_tracker": 0}
    obs: list[Observation] = []
    rows = [("debian", deb_status, deb_adv), ("ubuntu", ub_status, ub_adv), ("rhel", rh_status, rh_fix),
            ("fedora", fed_status, fed_adv)]
    for distro, table, advisories in rows:
        for key, st in table.items():
            cve, rel_key, pkg = key
            if not _in_scope(key, kev, kernel):
                continue
            rel = RELEASE_BY_KEY[rel_key]
            pub = published.get(cve)
            if pub is None or pub < rel.released:
                diag["dropped_before_release"] += 1
                continue
            state = st.get("state") or st.get("nodsa") or ""
            if distro == "ubuntu" and cve in kev and not rel_key.endswith(":pro"):
                # Exploited CVEs on Ubuntu must be in Canonical's tracker and
                # triaged; a CVE with no tracker file at all counts as untriaged.
                if cve in triage:
                    state = triage[cve].get(rel.version, {}).get(pkg, ["needs-triage", ""])[0]
                    if state in ("needs-triage", "not-affected", "DNE"):
                        diag["ubuntu_untriaged_or_not_affected"] += 1
                        continue
            if distro == "ubuntu" and pkg == "linux" and st["status"] == "open" and rel.track == "main":
                k = ubuntu_cve.shipped_pending(triage.get(cve, {}).get(rel.version, {}).get(pkg),
                                               [k for k in ub_kernels.get(rel.version, []) if k[0] <= as_of])
                if k:
                    st = {"status": "fixed", "fixed_version": k[1]}
                    uploads["ubuntu"][(pkg, k[1])] = (k[0], "published")
                    state = "pending"
                    diag["ubuntu_shipped_before_tracker"] += 1
            o = Observation(
                cohort="kev" if cve in kev else "kernel",
                cve=cve, release=rel_key, package=pkg, published=pub, status="open",
                kev_added=kev[cve]["added"] if cve in kev else None, state=state,
            )
            if st["status"] == "fixed":
                o.fixed_version = st.get("fixed_version", "")
                hit = _pick(advisories.get(key, []), o.fixed_version)
                up = uploads.get(distro, {}).get((pkg, o.fixed_version))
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


def _in_scope(key: tuple[str, str, str], kev: dict, kernel: dict) -> bool:
    cve, rel_key, pkg = key
    if rel_key not in RELEASE_BY_KEY:
        return False
    if cve in kev:
        # Exploited CVEs: every package except kernel flavours (linux-aws,
        # linux-oem-6.11, kernel-rt ...); the main kernel stands for the kernel.
        return not pkg.startswith(("linux-", "kernel-"))
    distro = rel_key.split(":")[0]
    return cve in kernel and pkg == KERNEL_PACKAGES.get(distro)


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
