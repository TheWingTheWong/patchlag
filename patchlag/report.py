"""Turn observations into the numbers the README and the site show."""

from __future__ import annotations

import statistics
from collections import defaultdict

from .model import Date, Observation
from .sources import RELEASE_BY_KEY
from .survival import kaplan_meier, logrank

MAIN_RELEASES = ["debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04", "ubuntu:26.04",
                 "rhel:8", "rhel:9", "rhel:10"]
PRO_RELEASES = ["ubuntu:22.04:pro", "ubuntu:24.04:pro", "ubuntu:26.04:pro"]
KERNEL_PACKAGES = {"linux", "kernel"}


def is_kernel(o: Observation) -> bool:
    return o.cohort == "kernel" or o.package in KERNEL_PACKAGES


def cohort(obs: list[Observation], name: str) -> list[Observation]:
    if name == "kev":
        return [o for o in obs if o.kev_added is not None]
    if name == "kernel":
        return [o for o in obs if o.cohort == "kernel"]
    raise ValueError(name)


def per_cve(obs: list[Observation]) -> list[Observation]:
    """Collapse packages: one unit per (CVE, release), fixed when the release
    shipped its first fix for that CVE. Distros split the same upstream code
    into different package sets (Ubuntu has a dozen kernel flavours, Debian
    ships chromium as a .deb, Ubuntu as a snap), so package counts are not
    comparable across distros; "did this release ship a fix" is."""
    groups: dict[tuple[str, str], list[Observation]] = defaultdict(list)
    for o in obs:
        groups[(o.cve, o.release)].append(o)
    out = []
    for (cve, rel), os_ in groups.items():
        fixed = [o for o in os_ if o.status in ("fixed", "pre")]
        if fixed:
            best = min(fixed, key=lambda o: o.fixed)
        else:
            best = os_[0]
        out.append(best)
    out.sort(key=lambda o: (o.release, o.cve))
    return out


def shift_point_releases(obs: list[Observation], days: int) -> list[Observation]:
    """Sensitivity check: Debian fixes dated by an upload that reached stable
    only through a point release get `days` added to their fix date."""
    import dataclasses
    out = []
    for o in obs:
        if o.status == "fixed" and o.date_source == "point-release":
            o = dataclasses.replace(o, fixed=o.fixed + __import__("datetime").timedelta(days=days))
        out.append(o)
    return out


def curve(obs: list[Observation], as_of: Date, start: str = "published") -> dict:
    """KM summary for one group. 'pre' observations (fixed before the clock
    started) are reported as a share and kept out of the curve."""
    exposed = [o for o in obs if o.status in ("fixed", "open")]
    pre = len(obs) - len(exposed)
    durs, evs = [], []
    for o in exposed:
        t0 = o.published if start == "published" else max(o.published, o.kev_added)
        if o.status == "fixed":
            durs.append(max(0, (o.fixed - t0).days))
            evs.append(True)
        else:
            durs.append(max(0, (as_of - t0).days))
            evs.append(False)
    out = {"n": len(exposed), "pre_disclosure": pre, "open": evs.count(False)}
    if not exposed:
        return out
    km = kaplan_meier(durs, evs)
    lo, hi = km.median_ci()
    out.update({
        "median": km.quantile(0.5), "median_lo": lo, "median_hi": hi,
        "p75": km.quantile(0.75), "p90": km.quantile(0.9),
        "fixed_7": round(1 - km.at(7), 4), "fixed_30": round(1 - km.at(30), 4),
        "fixed_90": round(1 - km.at(90), 4), "fixed_365": round(1 - km.at(365), 4),
        "curve": [[t, round(s, 4), round(l, 4), round(h, 4)] for t, s, l, h in zip(km.times, km.surv, km.lo, km.hi)],
        "_durs": durs, "_evs": evs,
    })
    return out


def by_release(obs: list[Observation], releases: list[str], as_of: Date, start: str = "published") -> dict:
    groups = defaultdict(list)
    for o in obs:
        groups[o.release].append(o)
    return {r: curve(groups[r], as_of, start) for r in releases if groups.get(r)}


def kev_listing_gap(obs: list[Observation]) -> dict:
    """Share of exploited-CVE exposures still unfixed on the day CISA listed them."""
    out = {}
    groups = defaultdict(list)
    for o in cohort(obs, "kev"):
        if o.status in ("fixed", "open") and o.kev_added >= o.published:
            groups[o.release].append(o)
    for r, os_ in groups.items():
        unfixed = sum(1 for o in os_ if o.status == "open" or o.fixed > o.kev_added)
        out[r] = {"n": len(os_), "unfixed_at_listing": unfixed}
    return out


def paired(obs: list[Observation], a: str, b: str, as_of: Date, by_cve: bool = False) -> dict:
    """Same CVE, same source package, both releases exposed and both fixed:
    how many days later did b ship than a?"""
    key = (lambda o: o.cve) if by_cve else (lambda o: (o.cve, o.package))
    fa = {key(o): o for o in obs if o.release == a and o.status == "fixed"}
    fb = {key(o): o for o in obs if o.release == b and o.status == "fixed"}
    diffs = [(fb[k].fixed - fa[k].fixed).days for k in fa.keys() & fb.keys()]
    if not diffs:
        return {"n": 0}
    return {
        "n": len(diffs),
        "median_diff": statistics.median(diffs),
        "b_later": sum(d > 0 for d in diffs), "same_day": sum(d == 0 for d in diffs),
        "a_later": sum(d < 0 for d in diffs),
    }


def leader_lag(obs: list[Observation], releases: list[str]) -> dict:
    """Days behind the first distro release (of those we follow) to fix each CVE."""
    first: dict[str, Date] = {}
    for o in obs:
        if o.status in ("fixed", "pre") and o.fixed is not None:
            if o.cve not in first or o.fixed < first[o.cve]:
                first[o.cve] = o.fixed
    out = {}
    for r in releases:
        lags = [(o.fixed - first[o.cve]).days for o in obs
                if o.release == r and o.status == "fixed" and o.cve in first]
        if lags:
            out[r] = {"n": len(lags), "median": statistics.median(lags),
                      "p90": sorted(lags)[int(0.9 * (len(lags) - 1))],
                      "same_day_as_leader": round(sum(1 for x in lags if x == 0) / len(lags), 4)}
    return out


def still_open(units: list[Observation], obs: list[Observation], as_of: Date, releases: list[str]) -> list[dict]:
    """Exploited CVEs for which a release has shipped no fix in any package."""
    pkgs = defaultdict(set)
    for o in obs:
        pkgs[(o.cve, o.release)].add(o.package)
    rows = []
    for o in cohort(units, "kev"):
        if o.status == "open" and o.release in releases:
            rows.append({"cve": o.cve, "release": o.release, "package": " ".join(sorted(pkgs[(o.cve, o.release)])),
                         "published": o.published.isoformat(), "kev_added": o.kev_added.isoformat(),
                         "days_open": (as_of - o.published).days})
    rows.sort(key=lambda r: (-r["days_open"], r["release"], r["cve"]))
    return rows


def compare(c: dict, a: str, b: str) -> dict:
    if "_durs" not in c.get(a, {}) or "_durs" not in c.get(b, {}):
        return {}
    chi2, p = logrank(c[a]["_durs"], c[a]["_evs"], c[b]["_durs"], c[b]["_evs"])
    return {"a": a, "b": b, "chi2": round(chi2, 2), "p": p}


def summarize(obs: list[Observation], as_of: Date, kev_meta: dict | None = None) -> dict:
    kev = per_cve(cohort(obs, "kev"))
    ker = cohort(obs, "kernel")
    kev_curves = by_release(kev, MAIN_RELEASES + PRO_RELEASES, as_of)
    ker_curves = by_release(ker, MAIN_RELEASES, as_of)
    s = {
        "as_of": as_of.isoformat(),
        "labels": {k: RELEASE_BY_KEY[k].label for k in RELEASE_BY_KEY},
        "kev": kev_curves,
        "kev_from_listing": by_release(kev, MAIN_RELEASES, as_of, start="kev"),
        "kev_listing_gap": kev_listing_gap(kev),
        "kernel": ker_curves,
        "kernel_point_release_plus60": {
            r: {k: v for k, v in c.items() if not k.startswith("_") and k != "curve"}
            for r, c in by_release(shift_point_releases(ker, 60), MAIN_RELEASES, as_of).items()},
        "kev_point_release_plus60": {
            r: {k: v for k, v in c.items() if not k.startswith("_") and k != "curve"}
            for r, c in by_release(per_cve(shift_point_releases(cohort(obs, "kev"), 60)), MAIN_RELEASES, as_of).items()},
        "kernel_leader_lag": leader_lag(ker, MAIN_RELEASES),
        "kev_leader_lag": leader_lag(kev, MAIN_RELEASES),
        "pairs": {
            "kernel debian:12 vs ubuntu:24.04": paired(ker, "debian:12", "ubuntu:24.04", as_of),
            "kernel debian:13 vs ubuntu:24.04": paired(ker, "debian:13", "ubuntu:24.04", as_of),
            "kernel ubuntu:24.04 vs ubuntu:22.04": paired(ker, "ubuntu:24.04", "ubuntu:22.04", as_of),
            "kev debian:12 vs ubuntu:24.04": paired(kev, "debian:12", "ubuntu:24.04", as_of, by_cve=True),
            "kev debian:12 vs rhel:9": paired(kev, "debian:12", "rhel:9", as_of, by_cve=True),
            "kev ubuntu:22.04 vs rhel:9": paired(kev, "ubuntu:22.04", "rhel:9", as_of, by_cve=True),
        },
        "logrank": {
            "kernel debian:12 vs ubuntu:24.04": compare(ker_curves, "debian:12", "ubuntu:24.04"),
            "kev debian:12 vs ubuntu:24.04": compare(kev_curves, "debian:12", "ubuntu:24.04"),
        },
        "still_open_kev": still_open(kev, cohort(obs, "kev"), as_of, MAIN_RELEASES),
        "kev_packages": by_release(cohort(obs, "kev"), MAIN_RELEASES, as_of),
        "counts": {"observations": len(obs), "kev_cves": len({o.cve for o in kev}),
                   "kernel_cves": len({o.cve for o in ker})},
    }
    return s


def strip_private(s: dict) -> dict:
    """Remove the raw duration arrays before writing JSON for the site."""
    if isinstance(s, dict):
        return {k: strip_private(v) for k, v in s.items() if not k.startswith("_")}
    if isinstance(s, list):
        return [strip_private(v) for v in s]
    return s
