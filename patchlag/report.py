"""Turn observations into the numbers the README and the site show."""

from __future__ import annotations

import dataclasses
import datetime
import statistics
from collections import defaultdict

from .distros import KERNEL_PACKAGES, RELEASE_BY_KEY, RELEASES
from .model import Date, Observation
from .survival import kaplan_meier, logrank

MAIN_RELEASES = [r.key for r in RELEASES if r.track == "main"]
PRO_RELEASES = [r.key for r in RELEASES if r.track != "main"]
# Browsers ship as snaps on Ubuntu (outside the deb security tracker) and
# Chromium is not in RHEL, so exploited browser CVEs would compare different
# things across distros. They are reported on their own.
BROWSER_PACKAGES = {"chromium", "firefox", "firefox-esr", "thunderbird"}
MIN_AT_RISK = 10  # stop reading a curve once fewer than min(10, 5% of exposures, >=3) remain


def is_browser(o: Observation) -> bool:
    return o.package in BROWSER_PACKAGES or o.package.startswith("mozjs")


def is_kernel(o: Observation) -> bool:
    return o.cohort == "kernel" or o.package in KERNEL_PACKAGES.values()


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
    out = []
    for o in obs:
        if o.status == "fixed" and o.date_source == "point-release":
            o = dataclasses.replace(o, fixed=o.fixed + datetime.timedelta(days=days))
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
    # The tail of a KM curve rests on the few exposures still under
    # observation; past the point where fewer than MIN_AT_RISK remain, report
    # nothing rather than a confident-looking 100%.
    ds = sorted(durs)
    floor = max(3, min(MIN_AT_RISK, -(-len(ds) * 5 // 100)))
    horizon = ds[-floor] if len(ds) >= floor else -1
    if not any(not e and d >= horizon for d, e in zip(durs, evs)):
        horizon = 10 ** 6  # no censoring in the tail: it is fully observed, report all of it
    ok = lambda t: t is not None and t <= horizon
    lo, hi = km.median_ci()
    q = lambda p: (lambda t: t if ok(t) else None)(km.quantile(p))
    frac = lambda t: round(1 - km.at(t), 4) if ok(t) else None
    out.update({
        "median": q(0.5), "median_lo": lo if ok(lo) else None, "median_hi": hi if ok(hi) else None,
        "p75": q(0.75), "p90": q(0.9), "horizon": horizon,
        "fixed_7": frac(7), "fixed_30": frac(30), "fixed_90": frac(90), "fixed_365": frac(365),
        "curve": [[t, round(s, 4), round(l, 4), round(h, 4)]
                  for t, s, l, h in zip(km.times, km.surv, km.lo, km.hi) if t <= horizon],
        "_durs": durs, "_evs": evs,
    })
    return out


def matched(obs: list[Observation], a: str, b: str, as_of: Date, by_cve: bool = False,
            until: Date | None = None) -> dict:
    """Both releases on the same footing: only CVEs published after both were
    released, that both trackers list as exposed at disclosure (fixed or still
    open, not fixed beforehand). Unfixed ones stay in, censored."""
    since = max(RELEASE_BY_KEY[a].released, RELEASE_BY_KEY[b].released)
    key = (lambda o: o.cve) if by_cve else (lambda o: (o.cve, o.package))
    keep = lambda o, r: (o.release == r and o.status in ("fixed", "open") and o.published >= since
                         and (until is None or o.published < until))
    ea = {key(o): o for o in obs if keep(o, a)}
    eb = {key(o): o for o in obs if keep(o, b)}
    common = ea.keys() & eb.keys()
    ca = curve([ea[k] for k in common], as_of)
    cb = curve([eb[k] for k in common], as_of)
    follow = sorted((as_of - ea[k].published).days for k in common)
    out = {"a": a, "b": b, "since": since.isoformat(), "until": until.isoformat() if until else None,
           "n": len(common), "a_curve": ca, "b_curve": cb,
           "median_followup": follow[len(follow) // 2] if follow else None}
    if common:
        chi2, p = logrank(ca["_durs"], ca["_evs"], cb["_durs"], cb["_evs"])
        out.update({"chi2": round(chi2, 1), "p": p})
    return out


def matched_set(obs: list[Observation], releases: list[str], as_of: Date) -> dict:
    """matched() for any number of releases: one curve each, over the CVEs that
    every one of them was exposed to at disclosure."""
    since = max(RELEASE_BY_KEY[r].released for r in releases)
    exposed = {r: {o.cve: o for o in obs if o.release == r and o.status in ("fixed", "open") and o.published >= since}
               for r in releases}
    common = set.intersection(*(set(d) for d in exposed.values()))
    follow = sorted((as_of - exposed[releases[0]][c].published).days for c in common)
    return {"releases": releases, "since": since.isoformat(), "n": len(common),
            "median_followup": follow[len(follow) // 2] if follow else None,
            "curves": {r: curve([exposed[r][c] for c in common], as_of) for r in releases}}


def trend(obs: list[Observation], releases: list[str], as_of: Date, since: Date) -> dict:
    """Kernel median by the quarter a CVE was published in: is a release getting faster?"""
    groups = defaultdict(list)
    for o in obs:
        if o.release in releases and o.published >= since:
            groups[(o.release, f"{o.published.year} Q{(o.published.month + 2) // 3}")].append(o)
    out: dict = {r: {} for r in releases}
    for (r, q), os_ in sorted(groups.items()):
        c = curve(os_, as_of)
        if c["n"] >= 50:  # a quarter with a handful of exposures says nothing
            out[r][q] = {k: c[k] for k in ("n", "median", "fixed_30", "open")}
    return out


def reach(obs: list[Observation], a: str, b: str) -> dict:
    """How many kernel CVEs ever applied to each release's kernel, whether or
    not the fix came first? Only CVEs published after both releases existed.
    A bug counts if a kernel shipped since then had it; fixes that were already
    in on both sides' common start day do not."""
    since = max(RELEASE_BY_KEY[a].released, RELEASE_BY_KEY[b].released)
    hit = {r: {o.cve for o in obs if o.release == r and o.published >= since
               and (o.status != "pre" or o.fixed > since)} for r in (a, b)}
    return {"a": a, "b": b, "since": since.isoformat(), "a_total": len(hit[a]), "b_total": len(hit[b]),
            "both": len(hit[a] & hit[b]), "only_a": len(hit[a] - hit[b]), "only_b": len(hit[b] - hit[a])}


def cadence(obs: list[Observation], as_of: Date, days: int = 365) -> dict:
    """On how many distinct days did each release ship a kernel CVE fix in the
    last `days` days, and how long were the gaps between them?"""
    start = as_of - datetime.timedelta(days=days)
    dates = defaultdict(set)
    for o in obs:
        if o.cohort == "kernel" and o.status == "fixed" and o.fixed >= start:
            dates[o.release].add(o.fixed)
    out = {}
    for r, ds in dates.items():
        ds = sorted(ds)
        gaps = [(y - x).days for x, y in zip(ds, ds[1:])]
        out[r] = {"fix_days": len(ds), "median_gap": round(statistics.median(gaps)) if gaps else None,
                  "max_gap": max(gaps) if gaps else None}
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
        if not is_browser(o):
            pkgs[(o.cve, o.release)].add(f"{o.package} ({o.state})" if o.state else o.package)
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
    kev_all = cohort(obs, "kev")
    kev = per_cve([o for o in kev_all if not is_browser(o)])
    browsers = per_cve([o for o in kev_all if is_browser(o)])
    ker = cohort(obs, "kernel")
    kev_curves = by_release(kev, MAIN_RELEASES + PRO_RELEASES, as_of)
    ker_curves = by_release(ker, MAIN_RELEASES, as_of)
    s = {
        "as_of": as_of.isoformat(),
        "labels": {r.key: r.label for r in RELEASES},
        # What the site draws, in this order.
        "releases": [{"key": r.key, "color": r.color, "on": r.default_on} for r in RELEASES if r.track == "main"],
        "kev": kev_curves,
        "kev_from_listing": by_release(kev, MAIN_RELEASES, as_of, start="kev"),
        "kev_browsers": by_release(browsers, MAIN_RELEASES, as_of),
        "matched": {
            "kernel debian:13 vs ubuntu:24.04": matched(ker, "debian:13", "ubuntu:24.04", as_of),
            "kernel debian:13 vs ubuntu:24.04, published before 2026-08": matched(
                ker, "debian:13", "ubuntu:24.04", as_of, until=Date(2026, 8, 1)),
            "kernel debian:12 vs ubuntu:24.04": matched(ker, "debian:12", "ubuntu:24.04", as_of),
            "kernel debian:12 vs ubuntu:22.04": matched(ker, "debian:12", "ubuntu:22.04", as_of),
            "kernel fedora:44 vs debian:13": matched(ker, "fedora:44", "debian:13", as_of, by_cve=True),
            "kernel fedora:44 vs ubuntu:26.04": matched(ker, "fedora:44", "ubuntu:26.04", as_of, by_cve=True),
            "kernel fedora:44 vs ubuntu:24.04": matched(ker, "fedora:44", "ubuntu:24.04", as_of, by_cve=True),
            "kev debian:12 vs ubuntu:24.04": matched(kev, "debian:12", "ubuntu:24.04", as_of, by_cve=True),
            "kev debian:12 vs rhel:9": matched(kev, "debian:12", "rhel:9", as_of, by_cve=True),
            "kev ubuntu:24.04 vs rhel:9": matched(kev, "ubuntu:24.04", "rhel:9", as_of, by_cve=True),
        },
        "matched_fedora": matched_set(ker, ["fedora:44", "debian:13", "ubuntu:26.04"], as_of),
        "kernel_reach": reach(ker, "fedora:44", "debian:13"),
        "kernel_trend": trend(ker, ["debian:13", "ubuntu:24.04", "ubuntu:22.04"], as_of, Date(2025, 10, 1)),
        "kernel_cadence": cadence(ker, as_of),
        "kev_listing_gap": kev_listing_gap(kev),
        "kernel": ker_curves,
        "kernel_point_release_plus60": {
            r: {k: v for k, v in c.items() if not k.startswith("_") and k != "curve"}
            for r, c in by_release(shift_point_releases(ker, 60), MAIN_RELEASES, as_of).items()},
        "kev_point_release_plus60": {
            r: {k: v for k, v in c.items() if not k.startswith("_") and k != "curve"}
            for r, c in by_release(per_cve([o for o in shift_point_releases(kev_all, 60) if not is_browser(o)]),
                                   MAIN_RELEASES, as_of).items()},
        "kernel_leader_lag": leader_lag(ker, MAIN_RELEASES),
        "kev_leader_lag": leader_lag(kev, MAIN_RELEASES),
        "pairs": {
            "kernel debian:12 vs ubuntu:24.04": paired(ker, "debian:12", "ubuntu:24.04", as_of),
            "kernel debian:13 vs ubuntu:24.04": paired(ker, "debian:13", "ubuntu:24.04", as_of),
            "kernel ubuntu:24.04 vs ubuntu:22.04": paired(ker, "ubuntu:24.04", "ubuntu:22.04", as_of),
            "kernel fedora:44 vs debian:13": paired(ker, "fedora:44", "debian:13", as_of, by_cve=True),
            "kernel fedora:44 vs ubuntu:26.04": paired(ker, "fedora:44", "ubuntu:26.04", as_of, by_cve=True),
            "kev debian:12 vs ubuntu:24.04": paired(kev, "debian:12", "ubuntu:24.04", as_of, by_cve=True),
            "kev debian:12 vs rhel:9": paired(kev, "debian:12", "rhel:9", as_of, by_cve=True),
            "kev ubuntu:24.04 vs rhel:9": paired(kev, "ubuntu:24.04", "rhel:9", as_of, by_cve=True),
        },
        "logrank": {
            "kernel debian:12 vs ubuntu:24.04": compare(ker_curves, "debian:12", "ubuntu:24.04"),
            "kev debian:12 vs ubuntu:24.04": compare(kev_curves, "debian:12", "ubuntu:24.04"),
        },
        "still_open_kev": still_open(kev, kev_all, as_of, MAIN_RELEASES),
        "counts": {"observations": len(obs), "kev_cves": len({o.cve for o in kev}),
                   "kev_browser_cves": len({o.cve for o in browsers}),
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
