"""Fedora kernels: which CVEs was the shipped kernel exposed to, and when did that end?

Fedora has no per-CVE "still affected" list. It does not need one for the
kernel, because it ships upstream stable releases almost unmodified. So the
state is worked out from two public records:

  * Bodhi, Fedora's update system: the day each kernel reached the stable
    updates repository, per release.
  * the kernel CNA's CVE records: the upstream versions each CVE affects
    (introduced <= version < fixed, one range per stable branch).

A release is exposed to a CVE while the newest kernel it has shipped falls in
an affected range. Fixes Fedora backports ahead of the upstream version are
not visible this way, so the method can only make Fedora look slower.
bench/verify_fedora.py checks it, including against Debian 13, whose tracker
does list per-CVE states.

Bodhi answers slowly, so kernels already seen are cached in
data/fedora_kernels.json (committed) and only the newest page is fetched.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .fetch import USER_AGENT, retry
from .model import Date
from .sources import RELEASE_BY_KEY

API = ("https://bodhi.fedoraproject.org/updates/?packages=kernel&releases=F{rel}&status=stable"
       "&rows_per_page={rows}&page={page}")
CACHE = Path(__file__).resolve().parent.parent / "data" / "fedora_kernels.json"
PAGE = 20
BUILD_RE = re.compile(r"^kernel-(\d+\.\d+(?:\.\d+)?-\d\S*)$")

Version = tuple[int, int, int]
Kernel = tuple[Date, Version, str, str]  # stable date, upstream version, full version, advisory


def parse_version(s: str) -> Version:
    """'7.2.10-200.fc44' -> (7, 2, 10); '6.19' and '0' are padded with zeros."""
    parts = [int(x) for x in re.match(r"\d+(?:\.\d+)*", s).group(0).split(".")[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def _page(rel: str, page: int, rows: int = PAGE) -> dict:
    req = urllib.request.Request(API.format(rel=rel, rows=rows, page=page), headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.load(r)


def _builds(doc: dict) -> dict[str, list[str]]:
    """{full version: [stable date, advisory id]} for the kernel builds on one page."""
    out = {}
    for u in doc["updates"]:
        for b in u["builds"]:
            m = BUILD_RE.match(b["nvr"])
            # 0.rc builds are development snapshots, only seen before a release is out.
            if m and u.get("date_stable") and "-0.rc" not in b["nvr"]:
                out[m.group(1)] = [u["date_stable"][:10], u["alias"]]
    return out


def _update(rel: str, known: dict[str, list[str]]) -> dict[str, list[str]]:
    first = retry(_page, rel, 1)
    new = _builds(first)
    if first["pages"] > 1 and not new.keys() & known.keys():
        # Nothing on the newest page is cached: fetch the whole history.
        with ThreadPoolExecutor(max_workers=3) as pool:
            for doc in pool.map(lambda p: retry(_page, rel, p), range(2, first["pages"] + 1)):
                new.update(_builds(doc))
    return {**known, **new}


def kernels(network: bool = True) -> dict[str, dict[str, list[str]]]:
    """{'44': {full version: [stable date, advisory id]}} for every Fedora release we follow."""
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    if network:
        rels = [r.version for r in RELEASE_BY_KEY.values() if r.distro == "fedora"]
        print(f"bodhi.fedoraproject.org: kernel updates for Fedora {', '.join(rels)}", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=2) as pool:
            cache = dict(zip(rels, pool.map(lambda r: _update(r, cache.get(r, {})), rels)))
        CACHE.write_text(json.dumps({r: dict(sorted(v.items(), key=lambda kv: (kv[1], kv[0])))
                                     for r, v in cache.items()}, indent=0))
    return cache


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


def status(ranges: dict[str, list], published: dict[str, Date], as_of: Date,
           network: bool = True) -> tuple[dict, dict]:
    """The same two tables the other distros give: status and advisories by (cve, release, package)."""
    table, advisories = {}, {}
    for rel, builds in kernels(network).items():
        r = RELEASE_BY_KEY.get(f"fedora:{rel}")
        tl = timeline(builds, r.released, as_of) if r else []
        if not tl:
            continue
        for cve, rg in ranges.items():
            pub = published.get(cve)
            if pub is None or pub < r.released:
                continue
            st, k = exposure(tl, pub, rg)
            if st == "never":
                continue
            key = (cve, r.key, "kernel")
            table[key] = {"status": st, "fixed_version": k[2] if k else ""}
            if k:
                advisories[key] = [(k[0], k[3], k[2])]
    return table, advisories
