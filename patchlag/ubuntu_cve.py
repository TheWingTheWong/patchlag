"""Canonical's own per-CVE triage status, from the Ubuntu CVE Tracker.

The OSV export says only "fixed at version X" or "affected"; it cannot tell
"Canonical checked and a fix is needed" from "nobody has looked yet". The
Ubuntu CVE Tracker (git.launchpad.net/ubuntu-cve-tracker, the source the
ubuntu.com CVE pages are generated from) can: needs-triage, needed, pending,
deferred, ignored, released, not-affected, DNE. patchlag uses it for
exploited CVEs to drop entries nobody has triaged or that Canonical rates
not affected, and the verification script uses it as an independent
check of the OSV-derived status and fixed version.

Results are summarized into data/ubuntu_cve_status.json (committed).
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import re

from .fetch import USER_AGENT, retry

UCT = "https://git.launchpad.net/ubuntu-cve-tracker/plain/{}/{}"
CACHE = Path(__file__).resolve().parent.parent / "data" / "ubuntu_cve_status.json"
CODENAMES = {"jammy": "22.04", "noble": "24.04", "resolute": "26.04"}
LINE = re.compile(r"^(jammy|noble|resolute)_(\S+?):\s*(\S+)(?:\s+\((.*)\))?\s*$")


def parse(text: str) -> dict:
    """UCT file text -> {'24.04': {package: [status, note]}}."""
    out: dict = {}
    for line in text.splitlines():
        m = LINE.match(line)
        if m:
            out.setdefault(CODENAMES[m.group(1)], {})[m.group(2)] = [m.group(3), m.group(4) or ""]
    return out


def _get(cve: str) -> dict:
    for folder in ("active", "retired", "ignored"):
        req = urllib.request.Request(UCT.format(folder, cve), headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return parse(r.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    return {}


def statuses(cves: set[str], network: bool = True) -> dict[str, dict]:
    """CVE -> {'24.04': {package: [status, note]}}. CVEs the tracker has no file for map to {}."""
    cache: dict = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    missing = sorted(c for c in cves if c not in cache)
    if missing and network:
        print(f"ubuntu-cve-tracker: {len(missing)} CVE files", file=sys.stderr)

        def one(c):
            try:
                return c, retry(_get, c, tries=5, wait=3.0)
            except Exception as e:  # the site 504s now and then; keep going
                print(f"  ubuntu-cve-tracker {c}: {e}", file=sys.stderr)
                return c, None

        CACHE.parent.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            for i, (c, res) in enumerate(pool.map(one, missing)):
                if res is not None:
                    cache[c] = res
                if i % 25 == 24:  # save progress: a long run should not lose everything
                    CACHE.write_text(json.dumps(dict(sorted(cache.items())), indent=0, sort_keys=True))
        CACHE.write_text(json.dumps(dict(sorted(cache.items())), indent=0, sort_keys=True))
    return {c: cache[c] for c in cves if c in cache}
