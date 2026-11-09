"""Dates for Debian fixes that shipped without a DSA/DLA.

Some fixes reach a stable release through a point release or a
no-DSA security upload, so no advisory carries a date. snapshot.debian.org
records when each source version first appeared in any Debian archive; that
is the upload date to within the snapshot interval (about 6 hours).

Lookups are cached in data/debian_first_seen.json, which is committed so a
rebuild gives the same numbers without hitting the service again.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .fetch import USER_AGENT
from .model import Date

API = "https://snapshot.debian.org/mr/package/{}/{}/srcfiles?fileinfo=1"
CACHE = Path(__file__).resolve().parent.parent / "data" / "debian_first_seen.json"


def _lookup(pkg: str, version: str) -> str:
    url = API.format(urllib.parse.quote(pkg), urllib.parse.quote(version))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            doc = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return ""
        raise
    seen = [f["first_seen"] for files in doc.get("fileinfo", {}).values() for f in files if f.get("first_seen")]
    # first_seen looks like 20261017T101328Z. The orig tarball can be shared
    # with older uploads, so it says nothing about this version; the .dsc and
    # .debian.tar are unique to it. Take the earliest non-orig file, and fall
    # back to the newest file of any kind.
    non_orig = [
        f["first_seen"] for files in doc.get("fileinfo", {}).values() for f in files
        if f.get("first_seen") and ".orig." not in f.get("name", "")
    ]
    pick = min(non_orig) if non_orig else (max(seen) if seen else "")
    return f"{pick[:4]}-{pick[4:6]}-{pick[6:8]}" if pick else ""


def first_seen(wanted: set[tuple[str, str]], network: bool = True) -> dict[tuple[str, str], Date | None]:
    cache: dict[str, str] = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    missing = [w for w in sorted(wanted) if f"{w[0]} {w[1]}" not in cache]
    if missing and network:
        print(f"snapshot.debian.org: {len(missing)} lookups", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=4) as pool:
            for (pkg, ver), res in zip(missing, pool.map(lambda w: _lookup(*w), missing)):
                cache[f"{pkg} {ver}"] = res
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_text(json.dumps(dict(sorted(cache.items())), indent=0))
    out = {}
    for pkg, ver in wanted:
        s = cache.get(f"{pkg} {ver}")
        out[(pkg, ver)] = Date.fromisoformat(s) if s else None
    return out
