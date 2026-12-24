"""Canonical's own per-CVE triage status, from the Ubuntu CVE Tracker.

The OSV export says only "fixed at version X" or "affected"; it cannot tell
"Canonical checked and a fix is needed" from "nobody has looked yet", nor "a
fix is needed" from "the fix is built, in version X". The Ubuntu CVE Tracker
(git.launchpad.net/ubuntu-cve-tracker, the source the ubuntu.com CVE pages and
the OSV export are generated from) can: needs-triage, needed, pending,
deferred, ignored, released, not-affected, DNE. patchlag uses it

  * for exploited CVEs, to drop entries nobody has triaged or that Canonical
    rates not affected;
  * for the kernel, to catch fixes that have shipped while the tracker still
    says "pending (version)". It is updated days after the package goes out:
    on 2026-11-09 it listed 2,228 CVEs as unfixed in Ubuntu 24.04 whose fixed
    kernel had reached -updates on 6 November.

It reads the local clone made by fetch.py, so states are always as fresh as
the other sources.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterator

CODENAMES = {"jammy": "22.04", "noble": "24.04", "resolute": "26.04"}
LINE = re.compile(r"^(jammy|noble|resolute)_(\S+?):\s*(\S+)(?:\s+\((.*)\))?\s*$")
FOLDERS = ("active", "retired", "ignored")


def parse(text: str) -> dict:
    """UCT file text -> {'24.04': {package: [status, note]}}."""
    out: dict = {}
    for line in text.splitlines():
        m = LINE.match(line)
        if m:
            out.setdefault(CODENAMES[m.group(1)], {})[m.group(2)] = [m.group(3), m.group(4) or ""]
    return out


def statuses(cves: set[str], root: Path) -> dict[str, dict]:
    """CVE -> {'24.04': {package: [status, note]}}. CVEs the tracker has no file for map to {}."""
    want = [(c, f) for c in sorted(cves) for f in FOLDERS]
    out: dict[str, dict] = {c: {} for c in cves}
    with tempfile.TemporaryFile() as ask:
        ask.write("".join(f"HEAD:{f}/{c}\n" for c, f in want).encode())
        ask.seek(0)
        # Read one file at a time: they are 100 KB each and there are thousands.
        with subprocess.Popen(["git", "-C", str(root / "uct"), "cat-file", "--batch"],
                              stdin=ask, stdout=subprocess.PIPE) as p:
            for c, _ in want:
                head = p.stdout.readline().decode().split()
                if head[-1] == "missing":
                    continue
                body = p.stdout.read(int(head[2]) + 1)
                out[c] = out[c] or parse(body.decode("utf-8", "replace"))
    if p.returncode:
        raise RuntimeError("could not read the Ubuntu CVE Tracker clone")
    return out


KERNEL_LINE = re.compile(r"^HEAD:\w+/(CVE-[\d-]+):(jammy|noble|resolute)_(linux[\w.+-]*):\s*(\S+)(?:\s+\((.*)\))?\s*$")


def kernel_entries(root: Path, states: set[str]) -> Iterator[tuple[str, str, str, str, str]]:
    """(CVE, '24.04', source package, state, note) for every kernel package, cloud and
    hardware variants included. git does the filtering: the tracker is gigabytes of text."""
    pattern = rf"^({'|'.join(CODENAMES)})_linux[A-Za-z0-9.+-]*: *({'|'.join(sorted(states))})( |$)"
    with subprocess.Popen(["git", "-C", str(root / "uct"), "grep", "-E", pattern, "HEAD", "--", *FOLDERS],
                          stdout=subprocess.PIPE, text=True, errors="replace") as p:
        for line in p.stdout:
            m = KERNEL_LINE.match(line)
            if m:
                yield m[1], CODENAMES[m[2]], sys.intern(m[3]), m[4], m[5] or ""
    if p.returncode:
        raise RuntimeError("could not search the Ubuntu CVE Tracker clone")


def kernel_version(s: str) -> tuple[int, ...] | None:
    """'5.15.0-217.227' -> (5, 15, 0, 217, 227). Ignores typos after it ('217.227i1')."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)-(\d+)\.(\d+)", s)
    return tuple(map(int, m.groups())) if m else None


def shipped_pending(entry: list[str] | None, kernels: list[tuple]) -> tuple | None:
    """The first kernel users got that contains a fix the tracker calls pending.

    entry: [status, note] for the main kernel; kernels: [(date, version)], from
    launchpad.kernels(). None if the fix is not pending or has not shipped."""
    want = kernel_version(entry[1]) if entry and entry[0] == "pending" else None
    if not want:
        return None
    hits = [(d, v) for d, v in kernels if (kernel_version(v) or ()) >= want]
    return min(hits) if hits else None
