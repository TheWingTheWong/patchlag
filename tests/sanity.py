"""Last look before publishing: is the freshly built site complete and plausible?

Compares it with the committed summary, so a source that silently returned half its data
stops the publication instead of making a distro look fast.

Usage: python tests/sanity.py SITE COMMITTED_SUMMARY   (reads the committed file from git)
"""

import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def problems(site: Path, old: dict) -> list[str]:
    bad = []
    new = json.loads((site / "data.json").read_text())
    for cohort, n in old["counts"].items():
        if new["counts"].get(cohort, 0) < 0.95 * n:
            bad.append(f"{cohort}: {new['counts'].get(cohort, 0)}, the committed dataset has {n}")
    v1 = site / "feed" / "v1"
    index = json.loads((v1 / "index.json").read_text())
    kernel = json.loads((v1 / "kernel.json").read_text())
    if len(kernel["cves"]) < 21_000 or len(kernel["places"]) < 3_000:
        bad.append(f"kernel.json has {len(kernel['cves'])} CVEs and {len(kernel['places'])} places")
    for system in ("ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04", "debian-12", "debian-13"):
        if "linux" not in index["systems"].get(system, []):
            bad.append(f"no main kernel for {system}")
            continue
        cves = json.loads((v1 / system / "linux.json").read_text())["cves"]
        odd = sorted({s for s in cves.values() if not s.startswith("!") and not re.fullmatch(r"[\d.]+-\d(?:[\w.+~]*\d)?", s)} |
                     {s for s in cves.values() if "i" in s.partition(" ")[2]})
        if odd:
            bad.append(f"{system}: strange versions {odd[:5]}")
        fixed = sum(not s.startswith("!") for s in cves.values())
        if fixed < 1000 or len(cves) - fixed < 50:
            bad.append(f"{system}: {fixed} fixed, {len(cves) - fixed} open")
    for f in (v1 / "behind").glob("*.xml"):
        ET.parse(f)
    compile((site / "check.py").read_text(), "check.py", "exec")
    return bad


if __name__ == "__main__":
    committed = json.loads(subprocess.run(["git", "show", "HEAD:" + sys.argv[2]], check=True, capture_output=True).stdout)
    found = problems(Path(sys.argv[1]), committed)
    print("\n".join(found) or "looks complete")
    sys.exit(bool(found))
