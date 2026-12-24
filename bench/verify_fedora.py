"""Check the Fedora numbers, which are worked out from kernel versions rather than read from a tracker.

  E. Fix commit vs kernel.org changelog. For random Fedora fixes, the commit that fixes the CVE must be
     listed in the ChangeLog of a stable release newer than the kernel Fedora shipped before and no newer
     than the one patchlag credits. Checks the version ranges and the choice of kernel.
  F. The same method on Debian 13, which also follows an upstream stable series but has a tracker with
     per-CVE states. Runs the version method on Debian's own kernel uploads and compares the result with
     the tracker-based rows used everywhere else.

Usage: python bench/verify_fedora.py [--n 30] [--seed 7]    (network; writes bench/verify_fedora.md)
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import urllib.request
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from patchlag import fedora, sources, upstream_kernel  # noqa: E402
from patchlag.build import read_csv  # noqa: E402
from patchlag.distros import RELEASE_BY_KEY  # noqa: E402
from patchlag.fetch import USER_AGENT, raw_dir, retry  # noqa: E402
from patchlag.model import Date  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
CHANGELOG = "https://cdn.kernel.org/pub/linux/kernel/v{}.x/ChangeLog-{}"


def changelog(v: upstream_kernel.Version) -> str:
    name = ".".join(map(str, v if v[2] else v[:2]))
    req = urllib.request.Request(CHANGELOG.format(v[0], name), headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read().decode("utf-8", "replace")


def check_commits(obs, ranges, as_of, n, rng):
    zf = zipfile.ZipFile(raw_dir() / "Linux.zip")
    builds = fedora.kernels([], network=False)
    pool = [o for o in obs if o.release.startswith("fedora") and o.status == "fixed"]
    todo = []
    for o in rng.sample(pool, min(n, len(pool))):
        rel = RELEASE_BY_KEY[o.release]
        tl = upstream_kernel.timeline(builds[rel.version], rel.released, as_of)
        i = next(i for i, k in enumerate(tl) if k[2] == o.fixed_version)
        old, new = tl[i - 1][1], tl[i][1]
        upstream = next(hi for lo, hi in ranges[o.cve] if lo <= old and hi and old < hi)
        rec = json.loads(zf.read(o.cve + ".json"))
        commits = [e["fixed"] for a in rec["affected"] for g in a["ranges"] if g["type"] == "GIT"
                   for e in g["events"] if "fixed" in e]
        todo.append((o, old, new, upstream, commits))
    versions = sorted({t[3] for t in todo})
    with ThreadPoolExecutor(max_workers=4) as pool_:
        logs = dict(zip(versions, pool_.map(lambda v: retry(changelog, v), versions)))
    rows, good = [], 0
    for o, old, new, up, commits in todo:
        ok = old < up <= new and any("commit " + c in logs[up] for c in commits)
        good += ok
        s = lambda v: ".".join(map(str, v))
        rows.append(f"| {o.cve} | {o.release} | {s(old)} | {s(up)} | {o.fixed_version} | {o.fixed} | {'yes' if ok else 'NO'} |")
    return good, len(todo), rows


def check_debian(obs, ranges):
    seen = json.loads((REPO / "data" / "debian_first_seen.json").read_text())
    ups = []
    for k, v in seen.items():
        pkg, ver = k.split(" ", 1)
        if pkg == "linux" and ver.startswith("6.12.") and v.endswith("security") and "~" not in ver:
            ups.append((Date.fromisoformat(v.split()[0]), upstream_kernel.parse_version(ver), ver, ""))
    tl = []
    for row in sorted(ups):
        if not tl or row[1] > tl[-1][1]:
            tl.append(row)
    table, diffs = Counter(), []
    for o in obs:
        if o.release != "debian:13" or o.cohort != "kernel" or o.published < tl[0][0] or o.cve not in ranges:
            continue
        st, k = upstream_kernel.exposure(tl, o.published, ranges[o.cve])
        if st == "fixed" and (o.published - k[0]).days > 1:
            st = "pre"
        table[(o.status, st)] += 1
        if o.status == st == "fixed":
            diffs.append((k[0] - o.fixed).days)
    return table, diffs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    obs = read_csv(REPO / "data" / "observations.csv")
    as_of = Date.fromisoformat(json.loads((REPO / "data" / "summary.json").read_text())["as_of"])
    ranges = sources.kernel_ranges(raw_dir(), {o.cve for o in obs if o.cohort == "kernel"})
    good, n, rows = check_commits(obs, ranges, as_of, args.n, random.Random(args.seed))
    table, diffs = check_debian(obs, ranges)
    same = sum(d == 0 for d in diffs)
    exposed = {k: v for k, v in table.items() if k[0] in ("fixed", "open") and k[1] in ("fixed", "open")}
    agree = sum(v for k, v in exposed.items() if k[0] == k[1])
    summary = [
        f"| E. Fedora fix: commit listed in the kernel.org ChangeLog of a version Fedora had just moved to | {good}/{n} |",
        f"| F. Version method on Debian 13 vs Debian's tracker: fixed or still open | {agree}/{sum(exposed.values())} agree |",
        f"| F. Same, fix date where both say fixed | {same}/{len(diffs)} the same day; "
        f"method later on {sum(d > 0 for d in diffs)}, earlier on {sum(d < 0 for d in diffs)} |",
    ]
    doc = ["# Fedora verification", "",
           f"Data as of {as_of}, seed {args.seed}. See the module docstring of `bench/verify_fedora.py` for what each",
           "check shows. Re-run after a build: `python bench/verify_fedora.py`.", "",
           "| check | result |", "|---|---|", *summary, "",
           "## E. Fix commits vs kernel.org changelogs", "",
           "| CVE | release | kernel before | fixed upstream in | kernel credited | date | commit found |",
           "|---|---|---|---|---|---|---|", *rows, "",
           "## F. Version method vs Debian's tracker, Debian 13", "",
           "| tracker says | version method says | CVEs |", "|---|---|---:|",
           *[f"| {a} | {b} | {v} |" for (a, b), v in sorted(table.items(), key=lambda kv: -kv[1])], "",
           "`pre` = fixed more than a day before the CVE was published; `never` = no shipped kernel was affected."]
    (REPO / "bench" / "verify_fedora.md").write_text("\n".join(doc) + "\n")
    print("\n".join(summary))


if __name__ == "__main__":
    main()
