"""patchlag command line.

  python -m patchlag build    fetch public data, join, write data/ + site/ + assets/
  python -m patchlag report   print the headline tables from data/observations.csv (offline)
  python -m patchlag check    which open kernel bugs matter on this machine? (see check.py)
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from . import check, feed, report, sources
from .build import build, read_csv, write_csv
from .chart import km_svg
from .fetch import fetch_all
from .model import Date

REPO = Path(__file__).resolve().parent.parent
OBS = REPO / "data" / "observations.csv"
SUMMARY = REPO / "data" / "summary.json"


def fmt_days(v) -> str:
    return "n/a*" if v is None else str(v)


def fmt_pct(v) -> str:
    return "n/a*" if v is None else f"{v:.0%}"


def table(curves: dict, labels: dict, releases: list[str]) -> list[str]:
    rows = ["| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |",
            "|---|---:|---:|---:|---:|---:|---:|"]
    for r in releases:
        c = curves.get(r)
        if not c or not c.get("n"):
            continue
        ci = f"{fmt_days(c.get('median_lo'))}-{fmt_days(c.get('median_hi'))}"
        rows.append(f"| {labels[r]} | {c['n']} | {fmt_days(c.get('median'))} ({ci}) | "
                    f"{fmt_pct(c['fixed_7'])} | {fmt_pct(c['fixed_30'])} | {fmt_pct(c['fixed_90'])} | {c['open']} |")
    return rows


def print_report(s: dict) -> None:
    L = s["labels"]
    c = s["counts"]
    print(f"patchlag: data as of {s['as_of']}  ({c['kev_cves']} exploited CVEs outside browsers, "
          f"{c['kev_browser_cves']} in browsers, {c['kernel_cves']} kernel CVEs)\n")
    print("1. Matched comparisons: same CVEs, published after both releases existed, exposed in both at")
    print("   disclosure; unfixed ones counted as censored. Median days to a fix (95% CI), share fixed in 30 d:\n")
    for k, m in s["matched"].items():
        if not m.get("n"):
            continue
        a, b = m["a_curve"], m["b_curve"]
        print(f"  {k.split(',')[0]:34s} n={m['n']:5d}   {L[m['a']]:13s} {fmt_days(a.get('median')):>4s} "
              f"({fmt_days(a.get('median_lo'))}-{fmt_days(a.get('median_hi'))}) {fmt_pct(a.get('fixed_30')):>4s}   "
              f"{L[m['b']]:13s} {fmt_days(b.get('median')):>4s} ({fmt_days(b.get('median_lo'))}-{fmt_days(b.get('median_hi'))}) "
              f"{fmt_pct(b.get('fixed_30')):>4s}   log-rank p{'=' + format(m['p'], '.1g') if m['p'] > 0 else '<1e-300'}")
        if "," in k:
            print(f"  {'':34s} ^ same comparison, only CVEs published before {m['until']}")
        else:
            print(f"  {'':34s}   median follow-up {m['median_followup']} d")
    print("\n2. Same CVE, both fixed: who shipped first? (positive = second release later)\n")
    for k, v in s["pairs"].items():
        if v.get("n"):
            print(f"  {k:38s} n={v['n']:5d}  median {v['median_diff']:+.0f} d   "
                  f"second later {v['b_later']}, same day {v['same_day']}, first later {v['a_later']}")
    print("\n3. Kernel CVEs (kernel.org CNA, since 2024-02-13), main kernel package, all CVEs each release was exposed to:\n")
    print("\n".join(table(s["kernel"], L, report.MAIN_RELEASES)))
    print("\n   Median days by the quarter the CVE was published in:\n")
    for r, qs in s["kernel_trend"].items():
        print(f"  {L[r]:14s} " + "   ".join(f"{q} {fmt_days(v['median']):>4s}" for q, v in qs.items()))
    print("\n4. Actively exploited CVEs (CISA KEV) outside browsers, one unit per (CVE, release):\n")
    print("\n".join(table(s["kev"], L, report.MAIN_RELEASES + report.PRO_RELEASES)))
    print("\n   Browser packages only (chromium, firefox, thunderbird; snaps on Ubuntu, so not tracked there):\n")
    print("\n".join(table(s["kev_browsers"], L, report.MAIN_RELEASES)))
    print("\n5. Kernel fix cadence, last 365 days: distinct days a kernel CVE fix shipped, median and longest gap:\n")
    for r in report.MAIN_RELEASES:
        v = s["kernel_cadence"].get(r)
        if v:
            print(f"  {L[r]:14s} {v['fix_days']:3d} days   median gap {v['median_gap']} d   longest {v['max_gap']} d")
    print("\n6. Sensitivity: Debian fixes that reached stable only via a point release, dated +60 days. Kernel medians:")
    print("   " + ",  ".join(f"{L[r]} {fmt_days(v.get('median'))}" for r, v in s["kernel_point_release_plus60"].items()))
    v = s["kernel_reach"]
    print(f"\n   How many kernel CVEs hit each at all, fixed early or not? Published since {v['since']}:")
    print(f"   {L[v['a']]} {v['a_total']}, {L[v['b']]} {v['b_total']}; both {v['both']}, only {L[v['a']]} {v['only_a']}, "
          f"only {L[v['b']]} {v['only_b']}")
    gaps = s["kev_listing_gap"]
    print("\n7. Exploited CVEs not yet fixed on the day CISA added them to KEV:")
    for r in report.MAIN_RELEASES:
        if r in gaps:
            g = gaps[r]
            print(f"  {L[r]:14s} {g['unfixed_at_listing']:4d} of {g['n']:4d}")
    rows = s["still_open_kev"]
    print(f"\n8. Exploited CVEs with no fix in any non-browser package on a supported release (tracker state in brackets): {len({r['cve'] for r in rows})} CVEs, "
          f"{len(rows)} (CVE, release) pairs")
    for row in rows:
        print(f"  {L[row['release']]:14s} {row['cve']:16s} public {row['days_open']:4d} d   {row['package']}")
    print("\n* n/a: past the point where fewer than min(10, 5% of exposures) were still under observation, or never reached")


def cmd_build(args) -> None:
    root = fetch_all(refresh=args.refresh)
    obs, as_of, diag = build(root, log=lambda m: print(m, file=sys.stderr))
    write_csv(obs, OBS)
    s = report.summarize(obs, as_of)
    s["diagnostics"] = diag
    s.update(write_feed(root, REPO / "site", obs, as_of))
    write_outputs(s)
    print_report(s)


def write_feed(root: Path, site: Path, obs, as_of: Date) -> dict:
    published = sources.kernel_cves(root, Date(1999, 1, 1))
    for o in obs:
        if o.cve in published:
            published[o.cve] = min(published[o.cve], o.published)
    shutil.copy(Path(check.__file__), site / "check.py")
    return feed.write(root, site, obs, published, as_of, log=lambda m: print(m, file=sys.stderr))


def cmd_feed(args) -> None:
    summary = json.loads(SUMMARY.read_text())
    Path(args.out).mkdir(parents=True, exist_ok=True)
    write_feed(fetch_all(), Path(args.out), read_csv(OBS), Date.fromisoformat(summary["as_of"]))


def write_outputs(s: dict) -> None:
    clean = report.strip_private(s)
    SUMMARY.write_text(json.dumps(clean, indent=1))
    (REPO / "site").mkdir(exist_ok=True)
    (REPO / "site" / "data.json").write_text(json.dumps(clean, separators=(",", ":")))
    L = s["labels"]
    m = s["matched"]["kernel debian:13 vs ubuntu:24.04"]
    svg = km_svg(
        [{"title": f"Kernel CVEs both were exposed to (n={m['n']:,})",
          "curves": {"debian:13": m["a_curve"], "ubuntu:24.04": m["b_curve"]},
          "releases": ["debian:13", "ubuntu:24.04"], "xmax": 180, "ticks": [0, 30, 60, 90, 120, 150, 180]},
         {"title": "Actively exploited CVEs (CISA KEV), no browsers", "curves": s["kev"],
          "releases": ["debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04", "rhel:9"], "xmax": 120,
          "ticks": [0, 30, 60, 90, 120]}],
        L, "How fast do distros ship security fixes?",
        f"Share fixed by days since disclosure (Kaplan-Meier; unfixed CVEs censored). Data as of {s['as_of']}.")
    (REPO / "assets").mkdir(exist_ok=True)
    (REPO / "assets" / "curves.svg").write_text(svg)


def cmd_report(args) -> None:
    obs = read_csv(OBS)
    as_of = Date.fromisoformat(json.loads(SUMMARY.read_text())["as_of"]) if SUMMARY.exists() else max(
        o.fixed for o in obs if o.fixed)
    s = report.summarize(obs, as_of)
    if args.write:
        old = json.loads(SUMMARY.read_text()) if SUMMARY.exists() else {}
        s["diagnostics"] = old.get("diagnostics", {})
        s.update({k: old.get(k, {}) for k in ("behind", "feed_sizes")})
        write_outputs(s)
    print_report(s)


def main(argv=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["check"]:  # has its own options, and also runs as a single file
        sys.exit(check.main(argv[1:]))
    p = argparse.ArgumentParser(prog="patchlag", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="fetch data and rebuild everything")
    b.add_argument("--refresh", action="store_true", help="re-download the raw files")
    b.set_defaults(fn=cmd_build)
    r = sub.add_parser("report", help="print headline numbers from the committed data")
    r.add_argument("--write", action="store_true", help="also rewrite summary.json, site data and chart")
    r.set_defaults(fn=cmd_report)
    f = sub.add_parser("feed", help="write only the data feed, from the committed dataset")
    f.add_argument("--out", default=str(REPO / "site"))
    f.set_defaults(fn=cmd_feed)
    sub.add_parser("check", help="which open kernel bugs matter on this machine?")
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
