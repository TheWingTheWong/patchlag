"""Red Hat Security Data API (no key): per-CVE fix dates and open states.

https://access.redhat.com/hydra/rest/securitydata/cve/<CVE>.json lists every
shipped fix ("affected_release", with the advisory's release date) and every
package Red Hat still considers affected ("package_state": Affected, Fix
deferred, Will not fix, ...). Responses are cached on disk, one file per CVE.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .fetch import USER_AGENT, retry
from .model import parse_date

API = "https://access.redhat.com/hydra/rest/securitydata/cve/{}.json"
PRODUCT = re.compile(r"^Red Hat Enterprise Linux (\d+)$")
NVR = re.compile(r"^(.+?)-(?:\d+:)?\d")
OPEN_STATES = {"Affected", "Fix deferred", "Will not fix", "Under investigation"}


def _get(cve: str, dest: Path) -> None:
    req = urllib.request.Request(API.format(cve), headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        body = b"{}"  # Red Hat has no record: treat as not tracked
    dest.write_bytes(body)


def fetch(root: Path, cves: set[str]) -> Path:
    cache = root / "redhat"
    cache.mkdir(parents=True, exist_ok=True)
    todo = [c for c in sorted(cves) if not (cache / f"{c}.json").exists()]
    if todo:
        print(f"fetching {len(todo)} Red Hat CVE records", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=4) as pool:
            for f in [pool.submit(retry, _get, c, cache / f"{c}.json") for c in todo]:
                f.result()
    return cache


def package_name(nvr: str) -> str | None:
    """'libwebp-0:1.2.0-7.el9_2' -> 'libwebp'. Container/flatpak builds -> None."""
    if "/" in nvr:
        return None
    m = NVR.match(nvr)
    return m.group(1) if m else None


def status(root: Path, cves: set[str], releases: set[str]) -> tuple[dict, dict]:
    """Returns (status, fixes):
    status[(cve, 'rhel:9', pkg)] = {'status': 'fixed'|'open', 'state': str}
    fixes[(cve, 'rhel:9', pkg)] = [(date, advisory, nvr)]
    Only the main 'Red Hat Enterprise Linux N' product counts (not EUS/AUS/SAP).
    """
    cache = fetch(root, cves)
    st: dict = {}
    fixes: dict = {}
    for cve in cves:
        doc = json.loads((cache / f"{cve}.json").read_text() or "{}")
        for a in doc.get("affected_release", []) or []:
            m = PRODUCT.match(a.get("product_name", ""))
            pkg = package_name(a.get("package") or "")
            if not m or not pkg or f"rhel:{m.group(1)}" not in releases:
                continue
            if not (a.get("advisory") or "").startswith("RHSA"):
                continue
            key = (cve, f"rhel:{m.group(1)}", pkg)
            evr = a["package"][len(pkg) + 1:]  # "0:1.2.0-7.el9_2"
            fixes.setdefault(key, []).append((parse_date(a.get("release_date")), a["advisory"], evr))
            st[key] = {"status": "fixed", "state": "Fixed"}
        for p in doc.get("package_state", []) or []:
            m = PRODUCT.match(p.get("product_name", ""))
            if not m or f"rhel:{m.group(1)}" not in releases:
                continue
            name = p.get("package_name", "")
            if "/" in name:
                continue  # module streams ("php:7.2/php") and flatpak/container images
            key = (cve, f"rhel:{m.group(1)}", name)
            if p.get("fix_state") in OPEN_STATES and key not in st:
                st[key] = {"status": "open", "state": p["fix_state"]}
    for v in fixes.values():
        v.sort()
    return st, fixes
