"""patchlag command line.

  python -m patchlag build    fetch public data, join, write data/ + site/ + assets/
  python -m patchlag report   print the headline tables from data/observations.csv (offline)
  python -m patchlag check    which exploited CVEs is *this* machine still exposed to?
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import report
from .build import build, read_csv, write_csv
from .chart import km_svg
from .fetch import fetch_all
from .model import Date

REPO = Path(__file__).resolve().parent.parent
OBS = REPO / "data" / "observations.csv"
SUMMARY = REPO / "data" / "summary.json"


def fmt_days(v) -> str:
    return "never*" if v is None else str(v)


def table(curves: dict, labels: dict, releases: list[str]) -> list[str]:
    rows = ["| Release | exposures | median days (95% CI) | fixed in 7 d | 30 d | 90 d | still open |",
            "|---|---:|---:|---:|---:|---:|---:|"]
    for r in releases:
        c = curves.get(r)
        if not c or not c.get("n"):
            continue
        ci = f"{fmt_days(c.get('median_lo'))}-{fmt_days(c.get('median_hi'))}"
        rows.append(f"| {labels[r]} | {c['n']} | {fmt_days(c.get('median'))} ({ci}) | "
                    f"{c['fixed_7']:.0%} | {c['fixed_30']:.0%} | {c['fixed_90']:.0%} | {c['open']} |")
    return rows


def print_report(s: dict) -> None:
    L = s["labels"]
    print(f"patchlag: data as of {s['as_of']}  ({s['counts']['kev_cves']} exploited CVEs, "
          f"{s['counts']['kernel_cves']} kernel CVEs)\n")
    print("Actively exploited CVEs (CISA KEV), days from public disclosure to a fix:\n")
    print("\n".join(table(s["kev"], L, report.MAIN_RELEASES + report.PRO_RELEASES)))
    print("\nKernel CVEs (kernel.org CNA, since 2024-02-13), main kernel package, days to a fix:\n")
    print("\n".join(table(s["kernel"], L, report.MAIN_RELEASES)))
    print("\nSame CVE, same package, both fixed (positive = second release shipped later):\n")
    for k, v in s["pairs"].items():
        if v.get("n"):
            print(f"  {k:38s} n={v['n']:5d}  median {v['median_diff']:+.0f} d   "
                  f"second later {v['b_later']}, same day {v['same_day']}, first later {v['a_later']}")
    print("\nLog-rank tests:")
    for k, v in s["logrank"].items():
        if v:
            print(f"  {k:38s} chi2={v['chi2']:.1f}  p={v['p']:.2g}")
    gaps = s["kev_listing_gap"]
    print("\nExposures still unfixed on the day CISA added the CVE to KEV:")
    for r in report.MAIN_RELEASES:
        if r in gaps:
            g = gaps[r]
            print(f"  {L[r]:14s} {g['unfixed_at_listing']:4d} of {g['n']:4d}")
    print(f"\nExploited CVEs still open today on a followed release: {len(s['still_open_kev'])}")
    for row in s["still_open_kev"][:15]:
        print(f"  {row['release']:14s} {row['cve']:16s} {row['package']:22s} public {row['days_open']} days")
    print("\n* never: the curve does not reach 50% within the observed window")


def cmd_build(args) -> None:
    root = fetch_all(refresh=args.refresh)
    obs, as_of, diag = build(root, log=lambda m: print(m, file=sys.stderr))
    write_csv(obs, OBS)
    s = report.summarize(obs, as_of)
    s["diagnostics"] = diag
    write_outputs(s)
    print_report(s)


def write_outputs(s: dict) -> None:
    clean = report.strip_private(s)
    SUMMARY.write_text(json.dumps(clean, indent=1))
    (REPO / "site").mkdir(exist_ok=True)
    (REPO / "site" / "data.json").write_text(json.dumps(clean, separators=(",", ":")))
    L = s["labels"]
    svg = km_svg(
        [{"title": "Actively exploited CVEs (CISA KEV)", "curves": s["kev"],
          "releases": ["debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04", "rhel:9"], "xmax": 120,
          "ticks": [0, 30, 60, 90, 120]},
         {"title": "Kernel CVEs, main kernel package", "curves": s["kernel"],
          "releases": ["debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04"], "xmax": 180,
          "ticks": [0, 30, 60, 90, 120, 150, 180]}],
        L, "How fast do distros ship security fixes?",
        f"Kaplan-Meier share of exposures fixed, unfixed CVEs counted as censored. Data as of {s['as_of']}.")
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
        write_outputs(s)
    print_report(s)


def cmd_check(args) -> None:
    from . import check
    if args.os_release:
        release = check.parse_os_release(Path(args.os_release).read_text())
        text = Path(args.packages).read_text() if args.packages else ""
        installed = (check.parse_rpm if release and release.startswith("rhel:") else check.parse_dpkg)(text)
    else:
        release, installed = check.gather()
    if not release:
        sys.exit("patchlag check: unsupported OS (needs Debian 12/13, Ubuntu 22.04/24.04/26.04 or RHEL 8/9/10)")
    obs = read_csv(OBS)
    as_of = Date.fromisoformat(json.loads(SUMMARY.read_text())["as_of"])
    found = check.evaluate(release, installed, obs, as_of)
    print(f"{release}: {len(installed)} source packages installed; data as of {as_of}")
    if not found:
        print("No known-exploited CVE applies to the installed versions.")
        return
    for f in found:
        want = f"fix {f.fixed_version}" if f.fixed_version else "no fix from the distro yet"
        print(f"  {f.state:13s} {f.cve:16s} {f.package:20s} installed {f.installed}  ->  {want}  "
              f"(public {f.days_public} d, KEV since {f.kev_added})")
    sys.exit(1 if any(f.state == "not-installed" for f in found) else 0)


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="patchlag", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="fetch data and rebuild everything")
    b.add_argument("--refresh", action="store_true", help="re-download the raw files")
    b.set_defaults(fn=cmd_build)
    r = sub.add_parser("report", help="print headline numbers from the committed data")
    r.add_argument("--write", action="store_true", help="also rewrite summary.json, site data and chart")
    r.set_defaults(fn=cmd_report)
    c = sub.add_parser("check", help="check this machine against exploited CVEs")
    c.add_argument("--os-release", help="read this os-release file instead of /etc/os-release")
    c.add_argument("--packages", help="dpkg-query / rpm output to use instead of running them")
    c.set_defaults(fn=cmd_check)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
