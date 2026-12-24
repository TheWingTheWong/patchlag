"""For distros that ship upstream stable kernels almost unmodified: which CVEs
was the shipped kernel exposed to, and when did that end?

Such a distro does not need a tracker with per-CVE states, because they follow
from two public records:

  * the day each kernel version reached the repository users update from;
  * the kernel CNA's CVE records: the upstream versions each CVE affects
    (introduced <= version < fixed, one range per stable branch).

A release is exposed to a CVE while the newest kernel it has shipped falls in
an affected range. Fixes the distro backports ahead of the upstream version are
not visible this way, so the method can only make a distro look slower.
bench/verify_fedora.py checks it, including against Debian 13, whose tracker
does list per-CVE states.

The dates must be when users could install the kernel. The day it was built,
tagged or put in a testing repository is earlier and flatters the distro.
"""

from __future__ import annotations

import re

from .model import Date, Release

Version = tuple[int, int, int]
Kernel = tuple[Date, Version, str, str]  # date shipped, upstream version, full version, advisory


def parse_version(s: str) -> Version:
    """'7.2.10-200.fc44' -> (7, 2, 10); '6.19' and '0' are padded with zeros."""
    parts = [int(x) for x in re.match(r"\d+(?:\.\d+)*", s).group(0).split(".")[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def timeline(builds: dict[str, list[str]], released: Date, as_of: Date) -> list[Kernel]:
    """What an up-to-date machine ran, oldest first: the kernel available on
    release day, then every later kernel with a higher upstream version."""
    rows = sorted((Date.fromisoformat(d), parse_version(v), v, adv) for v, (d, adv) in builds.items())
    out: list[Kernel] = []
    for row in rows:
        if row[0] > as_of or (out and row[1] <= out[-1][1]):
            continue
        if row[0] <= released:
            out = [row]
        else:
            out.append(row)
    return out


def affected(v: Version, ranges: list[tuple[Version, Version | None]]) -> bool:
    return any(lo <= v and (hi is None or v < hi) for lo, hi in ranges)


def exposure(tl: list[Kernel], published: Date, ranges: list) -> tuple[str, Kernel | None]:
    """('open' | 'fixed' | 'never', kernel that ended the exposure).

    Exposed on the day the CVE went public: the first later kernel outside the
    affected ranges fixes it. Not exposed that day: the fix is the kernel that
    ended the last earlier exposure, if there was one."""
    bad = [affected(k[1], ranges) for k in tl]
    now = max((i for i, k in enumerate(tl) if k[0] <= published), default=0)
    if bad[now]:
        return next((("fixed", tl[j]) for j in range(now + 1, len(tl)) if not bad[j]), ("open", None))
    return next((("fixed", tl[j]) for j in range(now, 0, -1) if bad[j - 1] and not bad[j]), ("never", None))


def tables(ctx, package: str, shipped: dict[Release, dict[str, list[str]]]) -> tuple[dict, dict, dict]:
    """The three tables a distro module returns, for the kernel CVEs.

    shipped: {release: {full version: [ISO date it reached users, advisory id or ""]}}.
    Exploited CVEs are left out: that cohort needs every package, not just the kernel."""
    status, advisories, archive = {}, {}, {}
    for rel, builds in shipped.items():
        tl = timeline(builds, rel.released, ctx.as_of)
        if not tl:
            continue
        for cve, ranges in ctx.ranges.items():
            key = (cve, rel.key, package)
            if cve in ctx.kev or not ctx.after_release(key):
                continue
            st, k = exposure(tl, ctx.published[cve], ranges)
            if st == "never":
                continue
            status[key] = {"status": st, "fixed_version": k[2] if k else ""}
            if k and k[3]:
                advisories[key] = [(k[0], k[3], k[2])]
            elif k:
                archive[(package, k[2])] = (k[0], "published")
    return status, advisories, archive
