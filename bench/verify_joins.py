"""Cross-check a random sample of fix dates against a second, independent source.

  Ubuntu  USN date            vs  Launchpad: when the fixed version was published to -security/-updates
  Debian  DSA date            vs  snapshot.debian.org: when the fixed version's .dsc reached debian-security
  RHEL    Red Hat API date    vs  the RHSA's own OSV record (Red_Hat.zip)

Usage: python bench/verify_joins.py [--n 15] [--seed 7]   (needs network for Launchpad/snapshot)
Writes bench/verify_joins.md.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from patchlag import launchpad, snapshot  # noqa: E402
from patchlag.build import read_csv  # noqa: E402
from patchlag.fetch import raw_dir  # noqa: E402
from patchlag.model import parse_date  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


CSAF = "https://security.access.redhat.com/data/csaf/v2/advisories/{y}/{name}.json"


def rhsa_issued(adv: str):
    """Initial release date from Red Hat's CSAF advisory document."""
    import urllib.request
    y = adv.split("-")[1].split(":")[0]
    name = adv.lower().replace(":", "_")
    with urllib.request.urlopen(CSAF.format(y=y, name=name), timeout=60) as r:
        return parse_date(json.load(r)["document"]["tracking"]["initial_release_date"])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=15)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    obs = [o for o in read_csv(REPO / "data" / "observations.csv") if o.status == "fixed"]
    ub = zipfile.ZipFile(raw_dir() / "Ubuntu.zip")
    deb = zipfile.ZipFile(raw_dir() / "Debian.zip")

    def osv_date(z, adv):
        try:
            return parse_date(json.loads(z.read(f"{adv}.json"))["published"])
        except KeyError:
            return None

    def is_(o, distro, src, cohort=None):
        return (o.release.startswith(distro) and not o.release.endswith("pro") and o.date_source == src
                and (cohort is None or o.cohort == cohort))

    strata = {
        # (pool, second source name, function giving the second source's date)
        "ubuntu, dated by archive (kernel)": ([o for o in obs if is_(o, "ubuntu", "archive", "kernel") and o.advisory],
                                              "USN date", lambda o: osv_date(ub, o.advisory)),
        "ubuntu, dated by archive (exploited)": ([o for o in obs if is_(o, "ubuntu", "archive", "kev") and o.advisory],
                                                 "USN date", lambda o: osv_date(ub, o.advisory)),
        "ubuntu, dated by USN": ([o for o in obs if is_(o, "ubuntu", "advisory")], "Launchpad publish",
                                 lambda o: parse_date(launchpad._lookup(o.package, o.fixed_version))),
        "debian, dated by DSA": ([o for o in obs if is_(o, "debian", "advisory") and o.advisory.startswith("DSA")],
                                 "snapshot first seen",
                                 lambda o: parse_date((snapshot._lookup(o.package, o.fixed_version) or " ").split()[0] or None)),
        "debian, dated by security upload": ([o for o in obs if is_(o, "debian", "archive") and o.advisory],
                                             "DSA date", lambda o: osv_date(deb, o.advisory)),
        "rhel, dated by Red Hat API": ([o for o in obs if o.release.startswith("rhel")], "CSAF initial release",
                                       lambda o: rhsa_issued(o.advisory)),
    }
    rows, agree = [], {}
    for name, (pool, src, fn) in strata.items():
        sample = rng.sample(pool, min(args.n, len(pool)))
        diffs = []
        for o in sample:
            try:
                other = fn(o)
            except Exception as e:  # network hiccup: record, don't hide
                other = None
                print(f"  {name}: {o.cve} lookup failed: {e}", file=sys.stderr)
            diff = (other - o.fixed).days if other else None
            diffs.append(diff)
            rows.append((name, o.cve, o.release, o.package, o.fixed_version, o.advisory or "-", o.fixed, src, other, diff))
        known = [d for d in diffs if d is not None]
        agree[name] = (sum(abs(d) <= 1 for d in known), sum(d >= -1 for d in known), len(known), len(sample),
                       sorted(known)[len(known) // 2] if known else None)
    out = ["# Join verification", "",
           f"Random sample (seed {args.seed}), up to {args.n} fixed observations per stratum. For each one, the date",
           "patchlag uses is compared with a second, independent source. `diff` = second source minus patchlag.",
           "patchlag takes the earliest date a fix was available, so a second source should never be earlier",
           "(diff >= -1); advisories that trail the package (positive diff) are expected.", "",
           "| stratum | within 1 day | never earlier | checked | median diff (d) |", "|---|---:|---:|---:|---:|"]
    out += [f"| {k} | {a} | {ne} | {n}/{m} | {med} |" for k, (a, ne, n, m, med) in agree.items()]
    out += ["", "| stratum | CVE | release | package | fixed version | advisory | patchlag date | second source | its date | diff (d) |",
            "|---|---|---|---|---|---|---|---|---|---:|"]
    for r in rows:
        out.append("| " + " | ".join(str(x) if x is not None else "-" for x in r) + " |")
    (REPO / "bench" / "verify_joins.md").write_text("\n".join(out) + "\n")
    for k, (a, ne, n, m, med) in agree.items():
        print(f"{k:38s} within 1 day {a}/{n}, never earlier {ne}/{n}, median diff {med}")


if __name__ == "__main__":
    main()
