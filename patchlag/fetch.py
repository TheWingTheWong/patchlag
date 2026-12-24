"""Download the public inputs into a local cache (data/raw by default).

Every source is a plain HTTPS file that needs no account or key. Files are
only fetched when missing, so a rebuild is reproducible against a fixed
snapshot; pass refresh=True to pull new copies.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import http.client
import time
import urllib.error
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
    """Call fn(*args), retrying network errors with exponential backoff. A failed git command counts
    as one and gets longer pauses: Launchpad answers 503 for a minute or so when it is busy."""
    for i in range(tries):
        try:
            return fn(*args)
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError, subprocess.SubprocessError) as e:
            if isinstance(e, urllib.error.HTTPError) and e.code < 500 and e.code != 429:
                raise
            if i == tries - 1:
                raise
            time.sleep(wait * 2 ** i * (10 if isinstance(e, subprocess.SubprocessError) else 1))


def raw_dir() -> Path:
    return Path(os.environ.get("PATCHLAG_RAW", Path(__file__).resolve().parent.parent / "data" / "raw"))


def _download(url: str, dest: Path) -> None:
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=600) as resp, open(tmp, "wb") as out:
        shutil.copyfileobj(resp, out, length=1 << 20)
    tmp.replace(dest)


# Git repositories, cloned without history. Files are read straight from git.
CLONES = {
    "uct": "https://git.launchpad.net/ubuntu-cve-tracker",
    "vulns": "https://git.kernel.org/pub/scm/linux/security/vulns.git",  # the kernel CNA's own records
}
# Kernel Makefiles, from one release per long-lived series and the newest one
# (added at run time): enough to place files that have since moved.
KERNEL_GIT = "https://github.com/torvalds/linux.git"
KERNEL_TAGS = ["v5.15", "v6.1", "v6.6", "v6.8", "v6.12", "v6.18", "v7.0"]


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, timeout=900, stdout=subprocess.PIPE, text=True).stdout


def _replace(dest: Path, make) -> None:
    """Build a directory next to dest, then swap it in, so a failure leaves the old copy."""
    tmp = dest.with_name(dest.name + ".part")
    shutil.rmtree(tmp, ignore_errors=True)
    make(tmp)
    shutil.rmtree(dest, ignore_errors=True)
    tmp.replace(dest)


def _clone(url: str, dest: Path) -> None:
    _replace(dest, lambda tmp: _git("clone", "-q", "--depth", "1", "--no-checkout", url, str(tmp)))


def _makefiles(dest: Path) -> None:
    """dest/<tag>.json: {path: text} of every Makefile and Kbuild file of that kernel."""
    out = _git("ls-remote", "--tags", "--refs", KERNEL_GIT, "v[0-9]*")
    tags = re.findall(r"refs/tags/(v\d+\.\d+)$", out, re.M)
    newest = max(tags, key=lambda t: tuple(map(int, t[1:].split("."))))

    def make(tmp: Path) -> None:
        tmp.mkdir(parents=True)

        def one(tag: str) -> None:
            old, src = dest / f"{tag}.json", tmp / tag
            if old.exists():  # tags never change
                shutil.copy(old, tmp)
                return
            _git("clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout", "-c", "advice.detachedHead=false",
                 "--branch", tag, KERNEL_GIT, str(src))
            _git("-C", str(src), "sparse-checkout", "set", "--no-cone", "Makefile", "Kbuild")
            _git("-C", str(src), "checkout", "-q")
            names = [n for n in _git("-C", str(src), "ls-files").splitlines()
                     if n.rsplit("/", 1)[-1] in ("Makefile", "Kbuild") and (src / n).is_file()]
            (tmp / f"{tag}.json").write_text(json.dumps(
                {n: (src / n).read_text("utf-8", "replace") for n in names}))
            shutil.rmtree(src)

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(one, dict.fromkeys(KERNEL_TAGS + [newest])))
    _replace(dest, make)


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
    jobs = [(retry, _download, u, d) for u, d in todo]
    if not names:
        jobs = [(retry, _clone, u, root / d) for d, u in CLONES.items() if refresh or not (root / d).exists()] + jobs
        if refresh or not (root / "makefiles").exists():
            jobs.insert(0, (retry, _makefiles, root / "makefiles"))
    if jobs:
        print(f"fetching {len(jobs)} source(s) into {root}", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=4) as pool:
            for fut in [pool.submit(fn, *args) for fn, *args in jobs]:
                fut.result()
    return root
