"""Arch Linux, kernel CVEs only (package `linux`).

Arch ships upstream stable kernels almost unmodified, so states follow from the
versions it shipped (see upstream_kernel.py).

Dates come from Arch's `state` git repository, where every change to the
package repositories is a commit: the date is the day (UTC) `linux` changed in
core-x86_64, the repository users update from. The Arch Linux Archive listing
is not used. Its file dates are uploads, which for the kernel go to
core-testing first: 0 to 8 days (median 1) before core, and 40 of the 224
kernels listed since February 2024 never reached core.

Rolling, so there is no release date. Counting starts on 13 February 2024, the
day kernel.org began issuing CVEs: there are no kernel-cohort CVEs before it.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import upstream_kernel
from ..fetch import USER_AGENT, retry
from ..model import Date, Release

NAME, LABEL, KERNEL = "arch", "Arch Linux", "linux"
RELEASES = [Release(NAME, "rolling", Date(2024, 2, 13), color="#56606e")]
FILES: dict[str, str] = {}

API = "https://gitlab.archlinux.org/api/v4/projects/archlinux%2Fpackaging%2Fstate/repository/"
CACHE = Path(__file__).resolve().parents[2] / "data" / "arch_kernels.json"


def _get(path: str) -> tuple[str, str]:
    req = urllib.request.Request(API + path, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read().decode(), r.headers.get("x-next-page") or ""


def _version(commit: str) -> str:
    return retry(_get, f"files/core-x86_64%2Flinux/raw?ref={commit}")[0].split()[1]


def kernels(network: bool = True) -> dict[str, list[str]]:
    """{full version: [day it reached core, ""]}; Arch has no advisory ids for these."""
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    if network:
        # From the day before the newest one we have, or the last kernel before counting starts.
        since = max((d for d, _ in cache.values()), default="2024-02-01")
        print("gitlab.archlinux.org: linux in core", file=sys.stderr)
        commits, page = [], "1"
        while page:
            body, page = retry(_get, f"commits?path=core-x86_64/linux&per_page=100&since={since}T00:00:00Z&page={page}")
            commits += json.loads(body)
        with ThreadPoolExecutor(max_workers=3) as pool:
            for c, v in zip(commits, pool.map(lambda c: _version(c["id"]), commits)):
                day = c["committed_date"][:10]
                cache[v] = [min(day, cache.get(v, [day])[0]), ""]
        CACHE.write_text(json.dumps(dict(sorted(cache.items(), key=lambda kv: (kv[1], kv[0]))), indent=0))
    return cache


def read(ctx) -> tuple[dict, dict, dict]:
    return upstream_kernel.tables(ctx, KERNEL, {RELEASES[0]: kernels(ctx.network)})
