"""Check the Arch numbers against two sources the arch module does not read.

  Date.    The Arch Linux Archive keeps a copy of the `core` package database for every day. The credited
           kernel must be in the copy from the day after its date, and not in the copy from two days before.
           (The copies are taken once a day, so a day either way is the best this can resolve.)
  Commit.  The commit that fixes the CVE must be in the kernel.org ChangeLog of a stable release newer than
           the kernel Arch shipped before, and no newer than the one credited.

Usage: python bench/verify_arch.py [--n 30] [--seed 7]    (network; writes bench/verify_arch.md)
"""

from __future__ import annotations

import argparse
import io
import json
import random
import re
import sys
import tarfile
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from patchlag import sources, upstream_kernel  # noqa: E402
from patchlag.build import read_csv  # noqa: E402
from patchlag.distros import arch  # noqa: E402
from patchlag.fetch import USER_AGENT, raw_dir, retry  # noqa: E402
from patchlag.model import Date  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


def get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=120) as r:
        return r.read()


def in_core(day: Date) -> str:
    """Version of `linux` in that day's copy of the core database."""
    db = tarfile.open(fileobj=io.BytesIO(retry(get, f"https://archive.archlinux.org/repos/{day:%Y/%m/%d}/core/os/x86_64/core.db")))
    return next(m[1] for n in db.getnames() if (m := re.fullmatch(r"linux-(\d[^/]*)", n)))


def changelog(v) -> str:
    name = ".".join(map(str, v if v[2] else v[:2]))
    return retry(get, f"https://cdn.kernel.org/pub/linux/kernel/v{v[0]}.x/ChangeLog-{name}").decode("utf-8", "replace")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=30)
    p.add_argument("--seed", type=int, default=7)
    a = p.parse_args()
    as_of = Date.fromisoformat(json.loads((REPO / "data" / "summary.json").read_text())["as_of"])
    obs = [o for o in read_csv(REPO / "data" / "observations.csv") if o.release == "arch:rolling" and o.status == "fixed"]
    pick = random.Random(a.seed).sample(obs, min(a.n, len(obs)))
    ranges = sources.kernel_ranges(raw_dir(), {o.cve for o in pick})
    tl = upstream_kernel.timeline(arch.kernels(network=False), arch.RELEASES[0].released, as_of)
    zf = zipfile.ZipFile(raw_dir() / "Linux.zip")
    todo = []
    for o in pick:
        i = next(i for i, k in enumerate(tl) if k[2] == o.fixed_version)
        old, new = tl[i - 1][1], tl[i][1]
        up = next(hi for lo, hi in ranges[o.cve] if lo <= old and hi and old < hi)
        commits = [e["fixed"] for x in json.loads(zf.read(o.cve + ".json"))["affected"] for g in x["ranges"]
                   if g["type"] == "GIT" for e in g["events"] if "fixed" in e]
        todo.append((o, old, new, up, commits))
    days = sorted({o.fixed + timedelta(days=k) for o in pick for k in (-2, 1)})
    ups = sorted({t[3] for t in todo})
    with ThreadPoolExecutor(max_workers=4) as pool:
        core = dict(zip(days, pool.map(in_core, days)))
        logs = dict(zip(ups, pool.map(changelog, ups)))
    dates = fixes = 0
    rows = []
    for o, old, new, up, commits in todo:
        before, after = core[o.fixed - timedelta(days=2)], core[o.fixed + timedelta(days=1)]
        d = upstream_kernel.parse_version(before) < new <= upstream_kernel.parse_version(after)
        c = old < up <= new and any("commit " + x in logs[up] for x in commits)
        dates += d
        fixes += c
        rows.append(f"| {o.cve} | {o.fixed_version} | {o.fixed} | {before} | {after} | {'yes' if d else 'NO'} | {'yes' if c else 'NO'} |")
    text = (f"# Arch check, data from {as_of}\n\nWritten by `python bench/verify_arch.py --n {a.n} --seed {a.seed}`.\n\n"
            f"- Dates that match the daily `core` database: **{dates}/{len(todo)}**\n"
            f"- Fix commits found in the right kernel.org ChangeLog: **{fixes}/{len(todo)}**\n\n"
            "| CVE | credited kernel | date | core 2 days before | core 1 day after | date ok | commit ok |\n|---|---|---|---|---|---|---|\n"
            + "\n".join(rows) + "\n")
    (REPO / "bench" / "verify_arch.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
