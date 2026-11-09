"""Dates for Ubuntu fixes that shipped without a USN.

Ubuntu's per-CVE records mark a package "fixed" at some version, but when the
fix arrived before the CVE existed (common for kernel CVEs, which the kernel
CNA assigns after the fix is already in a stable release) no USN mentions it.
Launchpad's public API records when each source version was published to the
Release, Updates or Security pocket. Lookups are cached in
data/ubuntu_published.json, which is committed. Ubuntu Pro (ESM) archives are
private, so Pro-only fixes cannot be dated this way.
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

API = ("https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources"
       "&source_name={}&version={}&exact_match=true")
CACHE = Path(__file__).resolve().parent.parent / "data" / "ubuntu_published.json"
POCKETS = {"Release", "Security", "Updates"}


def _lookup(pkg: str, version: str) -> str:
    url = API.format(urllib.parse.quote(pkg), urllib.parse.quote(version))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            doc = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code in (400, 404):
            return ""
        raise
    dates = [e["date_published"][:10] for e in doc.get("entries", [])
             if e.get("pocket") in POCKETS and e.get("date_published")]
    return min(dates) if dates else ""


def published(wanted: set[tuple[str, str]], network: bool = True) -> dict[tuple[str, str], Date | None]:
    cache: dict[str, str] = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    missing = [w for w in sorted(wanted) if f"{w[0]} {w[1]}" not in cache]
    if missing and network:
        print(f"launchpad: {len(missing)} lookups", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=3) as pool:
            for (pkg, ver), res in zip(missing, pool.map(lambda w: retry(_lookup, *w), missing)):
                cache[f"{pkg} {ver}"] = res
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_text(json.dumps(dict(sorted(cache.items())), indent=0))
    return {w: ((Date.fromisoformat(cache[k]), "published") if cache.get(k := f"{w[0]} {w[1]}") else None)
            for w in wanted}
