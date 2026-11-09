"""`patchlag check`: which actively exploited CVEs is this machine exposed to?

Reads /etc/os-release and the installed source packages (dpkg-query or rpm),
then compares them with the fixed versions in data/observations.csv:

  NOT INSTALLED  the distro shipped a fix, this machine has an older version
  NO FIX YET     the distro itself still lists the CVE as open
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .model import Date, Observation
from .versions import dpkg_compare, rpm_compare


@dataclass
class Finding:
    cve: str
    package: str
    installed: str
    fixed_version: str
    state: str          # "not-installed" | "no-fix-yet"
    days_public: int
    kev_added: str


def parse_os_release(text: str) -> str | None:
    """os-release contents -> release key ('ubuntu:24.04', 'debian:12', 'rhel:9')."""
    kv = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip().strip('"')
    ids = [kv.get("ID", "")] + kv.get("ID_LIKE", "").split()
    ver = kv.get("VERSION_ID", "")
    if "ubuntu" in ids[:1]:
        return f"ubuntu:{ver}"
    if "debian" in ids[:1]:
        return f"debian:{ver.split('.')[0]}" if ver else None
    if ids[0] == "rhel" or ("rhel" in ids and ids[0] in ("almalinux", "rocky", "centos")):
        return f"rhel:{ver.split('.')[0]}" if ver else None
    return None


def parse_dpkg(text: str) -> dict[str, str]:
    """Output of dpkg-query -W -f='${source:Package} ${source:Version} ${db:Status-Status}\\n'.

    Several binaries map to one source; keep the oldest installed version,
    since that is the one an attacker would aim at.
    """
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or (len(parts) >= 3 and parts[2] != "installed"):
            continue
        src, ver = parts[0], parts[1]
        if src not in out or dpkg_compare(ver, out[src]) < 0:
            out[src] = ver
    return out


SRPM = re.compile(r"^(?P<name>.+)-(?P<ver>[^-]+)-(?P<rel>[^-]+)\.src\.rpm$")


def parse_rpm(text: str) -> dict[str, str]:
    """Output of rpm -qa --qf '%{SOURCERPM} %{EPOCHNUM}\\n' -> {source: 'E:V-R'}."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] == "(none)":
            continue
        m = SRPM.match(parts[0])
        if not m:
            continue
        epoch = parts[1] if len(parts) > 1 else "0"
        evr = f"{epoch}:{m['ver']}-{m['rel']}"
        name = m["name"]
        if name not in out or rpm_compare(evr, out[name]) < 0:
            out[name] = evr
    return out


def evaluate(release: str, installed: dict[str, str], obs: list[Observation], as_of: Date) -> list[Finding]:
    cmp = rpm_compare if release.startswith("rhel:") else dpkg_compare
    found = []
    for o in obs:
        if o.release != release or o.kev_added is None or o.package not in installed:
            continue
        have = installed[o.package]
        if o.status == "open":
            found.append(Finding(o.cve, o.package, have, "", "no-fix-yet", (as_of - o.published).days, o.kev_added.isoformat()))
        elif o.status in ("fixed", "pre") and o.fixed_version and cmp(have, o.fixed_version) < 0:
            found.append(Finding(o.cve, o.package, have, o.fixed_version, "not-installed",
                                 (as_of - o.published).days, o.kev_added.isoformat()))
    found.sort(key=lambda f: (f.state, -f.days_public, f.cve))
    return found


def gather() -> tuple[str | None, dict[str, str]]:
    release = parse_os_release(Path("/etc/os-release").read_text()) if Path("/etc/os-release").exists() else None
    if release is None:
        return None, {}
    if release.startswith("rhel:"):
        txt = subprocess.run(["rpm", "-qa", "--qf", "%{SOURCERPM} %{EPOCHNUM}\n"], capture_output=True, text=True).stdout
        return release, parse_rpm(txt)
    txt = subprocess.run(["dpkg-query", "-W", "-f", "${source:Package} ${source:Version} ${db:Status-Status}\n"],
                         capture_output=True, text=True).stdout
    return release, parse_dpkg(txt)
