"""Check random samples of patchlag's joins against a second source.

  A. Ubuntu status and fixed version (from the OSV export) vs the Ubuntu CVE Tracker files
     (git.launchpad.net/ubuntu-cve-tracker). Canonical generates its OSV records from these
     files, so this checks patchlag's parsing and joins, not Canonical's data. Stratified:
     half exploited-CVE rows outside the kernel, half kernel rows.
  B. Debian fix dates taken from snapshot.debian.org (the day the fixed version reached
     debian-security) vs the DSA list in the security tracker's git repository. Independent:
     two different systems record the same event. Rows dated by a DSA are not sampled,
     because the OSV DSA records are generated from that same list.
  C. RHEL fix dates (Red Hat Security Data API) vs the advisory's CSAF document.
  D. Not a check but a measurement: how many days Ubuntu's USN trails the package reaching
     -security/-updates, over every Ubuntu observation that has both dates.

Usage: python bench/verify_joins.py [--n 30] [--seed 7]    (network; writes bench/verify_joins.md)
"""

from __future__ import annotations

import argparse
import json
import random
import re
import statistics
import sys
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from patchlag import ubuntu_cve  # noqa: E402
from patchlag.build import read_csv  # noqa: E402
from patchlag.fetch import USER_AGENT, raw_dir, retry  # noqa: E402
from patchlag.model import parse_date  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
DSA_LIST = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list"
CSAF = "https://security.access.redhat.com/data/csaf/v2/advisories/{y}/{name}.json"
OPEN = {"needed", "pending", "deferred", "ignored", "needs-triage"}
CODENAME = {"bookworm": "debian:12", "trixie": "debian:13"}


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def dsa_index() -> dict[tuple[str, str, str], str]:
    """(release, package, version) -> DSA date, parsed from data/DSA/list."""
    idx, date = {}, None
    for line in retry(get, DSA_LIST).decode().splitlines():
        m = re.match(r"^\[(\d\d \w\w\w \d{4})\] DSA-", line)
        if m:
            date = datetime.strptime(m.group(1), "%d %b %Y").date()
            continue
        m = re.match(r"^\s+\[(\w+)\] - (\S+) (\S+)", line)
        if m and date and m.group(1) in CODENAME:
            idx.setdefault((CODENAME[m.group(1)], m.group(2), m.group(3)), date)
    return idx


def rhsa_issued(adv: str):
    y = adv.split("-")[1].split(":")[0]
    doc = json.loads(retry(get, CSAF.format(y=y, name=adv.lower().replace(":", "_"))))
    return parse_date(doc["document"]["tracking"]["initial_release_date"])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    obs = read_csv(REPO / "data" / "observations.csv")
    out = ["# Join verification", "",
           f"Random samples (seed {args.seed}, up to n={args.n} per check). See the module docstring of",
           "`bench/verify_joins.py` for what each check can and cannot show. Re-run: `python bench/verify_joins.py`.", ""]
    summary = []

    # A. Ubuntu status/version vs Ubuntu CVE Tracker
    pool = [o for o in obs if o.release.startswith("ubuntu") and not o.release.endswith("pro") and o.status in ("fixed", "open")]
    kev_pool = [o for o in pool if o.kev_added and o.package != "linux"]
    ker_pool = [o for o in pool if o.package == "linux"]
    half = args.n // 2
    sample = rng.sample(kev_pool, min(half, len(kev_pool))) + rng.sample(ker_pool, min(args.n - half, len(ker_pool)))
    uct = ubuntu_cve.statuses({o.cve for o in sample}, raw_dir())
    rows, agree, known, fixed_rows, fixed_agree = [], 0, 0, 0, 0
    for o in sample:
        st, note = uct.get(o.cve, {}).get(o.release.split(":")[1], {}).get(o.package, ["(absent)", ""])
        if st == "(absent)":
            verdict = "no UCT entry"
        else:
            known += 1
            ok = (o.status == "fixed" and st == "released" and note == o.fixed_version) or (o.status == "open" and st in OPEN) \
                or (o.state == "pending" and st == "pending" and o.status == "fixed")
            agree += ok
            if o.status == "fixed":
                fixed_rows += 1
                fixed_agree += ok
            verdict = "agree" if ok else "DISAGREE"
        rows.append(f"| {o.cve} | {o.release} | {o.package} | {o.status} {o.fixed_version} | {st} {note} | {verdict} |")
    summary.append(f"| A. Ubuntu status + fixed version vs Ubuntu CVE Tracker files (join check; half exploited "
                   f"non-kernel rows, half kernel) | {agree}/{known} agree, of which fixed rows (status and exact version) "
                   f"{fixed_agree}/{fixed_rows}; {len(sample) - known} not in the tracker |")
    out_a = ["## A. Ubuntu status and fixed version vs Ubuntu CVE Tracker", "",
             "| CVE | release | package | patchlag (OSV) | Ubuntu CVE Tracker | verdict |", "|---|---|---|---|---|---|", *rows, ""]

    # B. Debian dates vs DSA list
    dsa = dsa_index()
    deb_fixed = [o for o in obs if o.release.startswith("debian") and o.status == "fixed"]
    pool = [o for o in deb_fixed if o.date_source == "archive" and (o.release, o.package, o.fixed_version) in dsa]
    # Stratified like A: half exploited non-kernel rows, half kernel rows.
    kev_pool = [o for o in pool if o.kev_added and o.package != "linux"]
    ker_pool = [o for o in pool if o.package == "linux"]
    half = min(args.n // 2, len(kev_pool))
    sample = rng.sample(kev_pool, half) + rng.sample(ker_pool, min(args.n - half, len(ker_pool)))
    rows, diffs = [], []
    for o in sample:
        d = dsa[(o.release, o.package, o.fixed_version)]
        diffs.append((d - o.fixed).days)
        rows.append(f"| {o.cve} | {o.release} | {o.package} {o.fixed_version} | {o.fixed} ({o.date_source}) | {d} | {diffs[-1]:+d} |")
    within = sum(abs(x) <= 1 for x in diffs)
    pr = sum(1 for o in deb_fixed if o.date_source == "point-release")
    summary.append(f"| B. Debian fix date from snapshot.debian.org vs DSA list (independent) | {within}/{len(diffs)} "
                   f"within 1 day ({half} exploited non-kernel, {len(diffs) - half} kernel); {len(pool)} snapshot-dated "
                   f"fixes have a DSA to compare with; {pr} point-release "
                   f"fixes have no second source |")
    out_b = ["## B. Debian fix dates vs the DSA list", "",
             "| CVE | release | package version | patchlag date (source) | DSA date | DSA minus patchlag (d) |",
             "|---|---|---|---|---|---:|", *rows, ""]

    # C. RHEL dates vs CSAF
    pool = [o for o in obs if o.release.startswith("rhel") and o.status == "fixed"]
    sample = rng.sample(pool, min(args.n, len(pool)))
    rows, diffs = [], []
    for o in sample:
        try:
            d = rhsa_issued(o.advisory)
        except Exception as e:
            rows.append(f"| {o.cve} | {o.release} | {o.advisory} | {o.fixed} | lookup failed: {e} | - |")
            continue
        diffs.append((d - o.fixed).days)
        rows.append(f"| {o.cve} | {o.release} | {o.advisory} | {o.fixed} | {d} | {diffs[-1]:+d} |")
    summary.append(f"| C. RHEL fix date vs RHSA CSAF document | {sum(abs(x) <= 1 for x in diffs)}/{len(diffs)} within 1 day |")
    out_c = ["## C. RHEL fix dates vs CSAF", "", "| CVE | release | advisory | patchlag date | CSAF issued | diff (d) |",
             "|---|---|---|---|---|---:|", *rows, ""]

    # D. USN lag behind the archive (all observations, no sampling)
    ub = zipfile.ZipFile(raw_dir() / "Ubuntu.zip")
    usn_date = {}
    lags = []
    for o in obs:
        if o.release.startswith("ubuntu") and o.status == "fixed" and (o.advisory or "").startswith("USN"):
            if o.advisory not in usn_date:
                try:
                    usn_date[o.advisory] = parse_date(json.loads(ub.read(o.advisory + ".json"))["published"])
                except KeyError:
                    usn_date[o.advisory] = None
            if usn_date[o.advisory]:
                lags.append((usn_date[o.advisory] - o.fixed).days)
    later = sum(x > 1 for x in lags)
    summary.append(f"| D. USN date minus the day the package reached -security/-updates | median "
                   f"{statistics.median(lags):+.0f} d over {len(lags)} fixes; USN more than a day later in {later} |")

    doc = out + ["| check | result |", "|---|---|", *summary, "", *out_a, *out_b, *out_c]
    (REPO / "bench" / "verify_joins.md").write_text("\n".join(doc) + "\n")
    print("\n".join(summary))


if __name__ == "__main__":
    main()
