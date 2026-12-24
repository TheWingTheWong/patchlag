"""Download the public inputs into a local cache (data/raw by default).

Every source is a plain HTTPS file that needs no account or key. Files are
only fetched when missing, so a rebuild is reproducible against a fixed
snapshot; pass refresh=True to pull new copies.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

OSV = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"

SOURCES: dict[str, str] = {
    "kev.json": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "debian_tracker.json": "https://security-tracker.debian.org/tracker/data/json",
    "Debian.zip": OSV.format("Debian"),
    "Ubuntu.zip": OSV.format("Ubuntu"),
    "Red_Hat.zip": OSV.format("Red%20Hat"),
    "AlmaLinux.zip": OSV.format("AlmaLinux"),
    "Linux.zip": OSV.format("Linux"),
}

USER_AGENT = "patchlag/0.1 (+https://github.com/TheWingTheWong/patchlag)"


def retry(fn, *args, tries: int = 4, wait: float = 2.0):
    """Call fn(*args), retrying network errors with exponential backoff."""
    import time
    import urllib.error
    for i in range(tries):
        try:
            return fn(*args)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if isinstance(e, urllib.error.HTTPError) and e.code < 500 and e.code != 429:
                raise
            if i == tries - 1:
                raise
            time.sleep(wait * 2 ** i)


def raw_dir() -> Path:
    return Path(os.environ.get("PATCHLAG_RAW", Path(__file__).resolve().parent.parent / "data" / "raw"))


def _download(url: str, dest: Path) -> None:
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=600) as resp, open(tmp, "wb") as out:
        shutil.copyfileobj(resp, out, length=1 << 20)
    tmp.replace(dest)


UCT_GIT = "https://git.launchpad.net/ubuntu-cve-tracker"


def _clone_tracker(root: Path) -> None:
    """Newest commit of the Ubuntu CVE Tracker, without a checkout (files are read from git)."""
    dest, tmp = root / "uct", root / "uct.part"
    shutil.rmtree(tmp, ignore_errors=True)
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--no-checkout", UCT_GIT, str(tmp)],
                   check=True, timeout=900)
    shutil.rmtree(dest, ignore_errors=True)
    tmp.replace(dest)


def fetch_all(refresh: bool = False, names: list[str] | None = None) -> Path:
    root = raw_dir()
    root.mkdir(parents=True, exist_ok=True)
    todo = []
    for name, url in SOURCES.items():
        if names and name not in names:
            continue
        dest = root / name
        if refresh or not dest.exists():
            todo.append((url, dest))
    clone = not names and (refresh or not (root / "uct").exists())
    if todo or clone:
        print(f"fetching {len(todo) + clone} source(s) into {root}", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(_clone_tracker, root)] if clone else []
            for fut in jobs + [pool.submit(_download, u, d) for u, d in todo]:
                fut.result()
    return root
