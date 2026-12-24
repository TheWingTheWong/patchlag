"""When each kernel reached Fedora's stable updates repository, from Bodhi, its update system.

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

API = ("https://bodhi.fedoraproject.org/updates/?packages=kernel&releases=F{rel}&status=stable"
       "&rows_per_page={rows}&page={page}")
CACHE = Path(__file__).resolve().parent.parent / "data" / "fedora_kernels.json"
PAGE = 20
BUILD_RE = re.compile(r"^kernel-(\d+\.\d+(?:\.\d+)?-\d\S*)$")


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


def kernels(rels: list[str], network: bool = True) -> dict[str, dict[str, list[str]]]:
    """{'44': {full version: [stable date, advisory id]}} for these Fedora releases."""
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    if network:
        print(f"bodhi.fedoraproject.org: kernel updates for Fedora {', '.join(rels)}", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=2) as pool:
            cache = dict(zip(rels, pool.map(lambda r: _update(r, cache.get(r, {})), rels)))
        CACHE.write_text(json.dumps({r: dict(sorted(v.items(), key=lambda kv: (kv[1], kv[0])))
                                     for r, v in cache.items()}, indent=0))
    return cache
