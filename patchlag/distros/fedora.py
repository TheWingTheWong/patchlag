"""Fedora, kernel CVEs only.

Fedora has no per-CVE states, but it ships upstream stable kernels almost
unmodified, so for the kernel they follow from the versions it shipped (see
upstream_kernel.py). The versions and their dates come from Bodhi (see
patchlag/fedora.py).
"""

from __future__ import annotations

from .. import fedora, upstream_kernel
from ..model import Date, Release

NAME, LABEL, KERNEL = "fedora", "Fedora", "kernel"
RELEASES = [
    Release(NAME, "44", Date(2026, 4, 28), color="#0f8ea3", default_on=True),
    Release(NAME, "45", Date(2026, 11, 3), color="#7d6149"),
]
FILES: dict[str, str] = {}


def read(ctx) -> tuple[dict, dict, dict]:
    builds = fedora.kernels([r.version for r in RELEASES], network=ctx.network)
    return upstream_kernel.tables(ctx, KERNEL, {r: builds.get(r.version, {}) for r in RELEASES})
