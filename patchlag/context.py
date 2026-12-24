"""What a distro module gets to work with."""

from __future__ import annotations

import pickle
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from . import cna
from .model import Date, Release

Key = tuple[str, str, str]  # (cve, release key, source package)


@dataclass
class Context:
    root: Path                       # raw directory
    kev: dict[str, dict]             # exploited CVEs: {'added', 'vendor', 'product', ...}
    kernel: dict[str, Date]          # CVEs issued by the kernel CNA
    releases: dict[str, Release]     # every release we follow, by key
    kernel_packages: dict[str, str]  # distro -> its main kernel package
    as_of: Date                      # snapshot date: later fixes are not counted
    network: bool = True             # False: use cached lookups only
    published: dict[str, Date] = field(default_factory=dict)  # CVE -> disclosure date
    tracked: set[str] = field(default_factory=set)            # CVEs that the distros read so far list
    diag: dict[str, int] = field(default_factory=dict)        # counters, saved in summary.json

    @cached_property
    def wanted(self) -> set[str]:
        """Every CVE we measure."""
        return set(self.kev) | set(self.kernel)

    @cached_property
    def ranges(self) -> dict[str, list[tuple]]:
        """Kernel CVE -> [(introduced, fixed or None)] upstream version ranges."""
        return self.memo("kernel_ranges", self._ranges)

    def _ranges(self) -> dict[str, list[tuple]]:
        return {c: r["ranges"] for c, r in cna.records(self.root).items() if c in self.kernel}

    def memo(self, name: str, fn, *inputs: str):
        """Cache a slow reader's result next to the raw files (local only).

        `inputs` are the raw files it reads. The two that decide which CVEs are
        wanted always count, and so does our own code."""
        path = self.root / f".cache-{name}.pickle"
        files = [self.root / i for i in ("kev.json", "Linux.zip", *inputs)]
        files += Path(__file__).parent.rglob("*.py")
        if path.exists() and path.stat().st_mtime > max(f.stat().st_mtime for f in files):
            return pickle.loads(path.read_bytes())
        val = fn()
        path.write_bytes(pickle.dumps(val))
        return val

    def in_scope(self, key: Key) -> bool:
        cve, rel_key, pkg = key
        if rel_key not in self.releases:
            return False
        if cve in self.kev:
            # Exploited CVEs: every package except kernel flavours (linux-aws,
            # linux-oem-6.11, kernel-rt ...); the main kernel stands for the kernel.
            return not pkg.startswith(("linux-", "kernel-"))
        return cve in self.kernel and pkg == self.kernel_packages[self.releases[rel_key].distro]

    def scope(self, table: dict[Key, dict]) -> dict[Key, dict]:
        return {k: v for k, v in table.items() if self.in_scope(k)}

    def after_release(self, key: Key) -> bool:
        """Was the CVE published after the release came out? Others are not counted."""
        pub = self.published.get(key[0])
        return pub is not None and pub >= self.releases[key[1]].released
