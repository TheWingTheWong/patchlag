"""Core record types.

One Observation is one (CVE, distro release, source package) triple that the
distro itself says was affected. It starts at the CVE's public disclosure and
ends either at the first dated fix advisory for that package in that release
(an event) or at the snapshot date (censored: still unfixed).
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field, asdict

Date = dt.date


def parse_date(s: str | None) -> Date | None:
    if not s:
        return None
    return dt.date.fromisoformat(s[:10])


@dataclass(frozen=True)
class Release:
    distro: str          # "debian"
    version: str         # "12", "24.04", "9"
    released: Date       # general availability; for a rolling distro, the day we start counting
    track: str = "main"  # "main", or a paid stream reported on its own: "pro" (Ubuntu Pro / ESM)
    color: str = ""      # on the charts; needed for "main"
    default_on: bool = False  # shown on the site before anyone clicks
    name: str = ""       # "Debian"; filled in from the module's LABEL

    @property
    def key(self) -> str:
        base = f"{self.distro}:{self.version}"
        return base if self.track == "main" else f"{base}:{self.track}"

    @property
    def label(self) -> str:
        s = self.name or self.distro
        if self.version != "rolling":
            s += f" {self.version}"
        return s if self.track == "main" else f"{s} ({self.track})"


@dataclass
class Observation:
    cohort: str              # "kev" or "kernel"
    cve: str
    release: str             # Release.key
    package: str
    published: Date          # CVE public disclosure
    status: str              # "fixed" | "open" | "pre" (fixed before disclosure)
    fixed: Date | None = None
    advisory: str | None = None
    fixed_version: str = ""
    state: str = ""          # tracker's own word: ignored, deferred, Will not fix, nodsa reason...
    date_source: str = ""    # "advisory" | "archive" (package reached users first) | "point-release"
    kev_added: Date | None = None
    extra: dict = field(default_factory=dict)

    def duration(self, as_of: Date) -> tuple[int, bool]:
        """Days from disclosure to fix (event=True) or to as_of (censored).

        A fix dated up to a day before the CVE (embargoed, coordinated
        release) counts as day 0. Earlier fixes are status "pre" and are not
        part of the curves.
        """
        if self.status == "fixed" and self.fixed is not None:
            return max(0, (self.fixed - self.published).days), True
        return max(0, (as_of - self.published).days), False

    def to_row(self) -> dict:
        d = asdict(self)
        for k in ("published", "fixed", "kev_added"):
            d[k] = d[k].isoformat() if d[k] else ""
        d.pop("extra")
        return d
