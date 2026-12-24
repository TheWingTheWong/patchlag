"""RHEL, exploited CVEs only, from the Red Hat Security Data API (redhat.py).

The API is one request per CVE. Fetching every kernel CVE that way was out of
scope, so RHEL has no kernel cohort. Red Hat is asked only about exploited
CVEs that Debian or Ubuntu tracks, plus Linux and Red Hat vendor entries; it
has nothing on Windows or appliance firmware.
"""

from __future__ import annotations

from .. import redhat
from ..model import Date, Release

NAME, LABEL, KERNEL = "rhel", "RHEL", "kernel"
RELEASES = [
    Release(NAME, "8", Date(2019, 5, 7), color="#008300"),
    Release(NAME, "9", Date(2022, 5, 17), color="#1baf7a", default_on=True),
    Release(NAME, "10", Date(2025, 5, 20), color="#e34948"),
]
FILES: dict[str, str] = {}


def read(ctx) -> tuple[dict, dict, dict]:
    ask = {c for c, k in ctx.kev.items() if c in ctx.tracked or k["vendor"] in ("Linux", "Red Hat")}
    status, fixes = redhat.status(ctx.root, ask, {r.key for r in RELEASES})
    return status, fixes, {}
