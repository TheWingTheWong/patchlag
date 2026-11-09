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

from .fetch import USER_AGENT, retry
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
    # The orig tarball can be shared with older uploads; the .dsc is unique to
    # this version. A .dsc in debian-security reached users that day; one only
    # in the main archive reached stable users only at a later point release
    # (via proposed-updates, or unstable first), so its date is optimistic and
    # it is flagged.
    dsc = [(f["first_seen"], f.get("archive_name", "")) for files in doc.get("fileinfo", {}).values()
           for f in files if f.get("name", "").endswith(".dsc") and f.get("first_seen")]
    sec = sorted(t for t, a in dsc if a == "debian-security")
    main = sorted(t for t, a in dsc if a == "debian")
    if sec:
        t, kind = sec[0], "security"
    elif main:
        t, kind = main[0], "point-release"
    else:
        return ""
    return f"{t[:4]}-{t[4:6]}-{t[6:8]} {kind}"


def first_seen(wanted: set[tuple[str, str]], network: bool = True) -> dict[tuple[str, str], tuple[Date, str] | None]:
    """(package, version) -> (date first seen, 'security' | 'point-release')."""
    cache: dict[str, str] = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    cache = {k: v for k, v in cache.items() if " " in v or not v}  # drop old-format entries
    missing = [w for w in sorted(wanted) if f"{w[0]} {w[1]}" not in cache]
    if missing and network:
        print(f"snapshot.debian.org: {len(missing)} lookups", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=4) as pool:
            for (pkg, ver), res in zip(missing, pool.map(lambda w: retry(_lookup, *w), missing)):
                cache[f"{pkg} {ver}"] = res
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_text(json.dumps(dict(sorted(cache.items())), indent=0))
    out = {}
    for pkg, ver in wanted:
        s = cache.get(f"{pkg} {ver}")
        out[(pkg, ver)] = (Date.fromisoformat(s.split()[0]), s.split()[1]) if s else None
    return out
