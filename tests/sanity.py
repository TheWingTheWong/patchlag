"""Last look before publishing: is the freshly built site complete and plausible?

Compares it with the committed summary and runs the new check.py on machines captured from real
cloud images (tests/facts), so that a source that silently returned half its data stops the
publication instead of calling bugs fixed.

Usage: python tests/sanity.py SITE COMMITTED_SUMMARY   (the committed file is read from git)
"""

import datetime
import gzip
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

FACTS = Path(__file__).parent / "facts"
VERSION = re.compile(r"\d+\.\d+[\d.]*-\d(?:[\w.+~]*[\d~])?")


def share(cves: dict, field: str) -> float:
    return sum(field in e for e in cves.values()) / max(len(cves), 1)


def machines(site: Path) -> list[str]:
    """Run the check as a user would, on each captured machine."""
    bad = []
    for f in sorted(FACTS.glob("*.json.gz")):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as t:
            t.write(gzip.decompress(f.read_bytes()).decode())
            t.flush()
            p = subprocess.run([sys.executable, str(site / "check.py"), "--facts", t.name, "--feed", str(site / "feed" / "v1"),
                                "--json"], capture_output=True, text=True)
        try:
            c = json.loads(p.stdout)["counts"]
        except (ValueError, KeyError):
            bad.append(f"{f.name}: check.py failed (exit {p.returncode}) {p.stderr[-200:]}")
            continue
        # These kernels only get older, so their open bugs only grow. The split barely moves.
        if c["open"] < 500 or not 0.15 < c["running"] / c["open"] < 0.6 or not 0.03 < c["absent"] / c["open"] < 0.7:
            bad.append(f"{f.name}: implausible {c}")
    return bad if any(FACTS.glob("*.json.gz")) else ["no captured machines in tests/facts"]


def problems(site: Path, old: dict) -> list[str]:
    bad = []
    new = json.loads((site / "data.json").read_text())
    for cohort, n in old["counts"].items():
        if new["counts"].get(cohort, 0) < 0.95 * n:
            bad.append(f"{cohort}: {new['counts'].get(cohort, 0)}, the committed dataset has {n}")
    v1 = site / "feed" / "v1"
    index = json.loads((v1 / "index.json").read_text())
    if index["as_of"] < (datetime.date.today() - datetime.timedelta(days=2)).isoformat():
        bad.append(f"the feed is dated {index['as_of']}")
    kernel = json.loads((v1 / "kernel.json").read_text())
    cves = kernel["cves"]
    if len(cves) < 21_000 or len(kernel["places"]) < 3_000:
        bad.append(f"kernel.json has {len(cves)} CVEs and {len(kernel['places'])} places")
    placed = sum(bool(e.get("w")) or "core" in e for e in cves.values()) / max(len(cves), 1)
    for what, got, least in (("version ranges", share(cves, "r"), 0.98), ("a location", placed, 0.95), ("a score", share(cves, "s"), 0.2),
                             ("a date", share(cves, "p"), 0.95), ("a fix somewhere", share(cves, "f"), 0.5)):
        if got < least:
            bad.append(f"only {got:.0%} of CVEs have {what}")
    for name, (total, is_open) in old["feed_sizes"].items():
        system, pkg = name.split("/")
        if pkg not in index["systems"].get(system, {}):
            bad.append(f"{name} is gone")
    for system, packages in index["systems"].items():
        for pkg, series in packages.items():
            states = json.loads((v1 / system / f"{pkg}.json").read_text())["cves"]
            total, was_open = old["feed_sizes"].get(f"{system}/{pkg}", (0, 0))
            is_open = sum(s.startswith("!") for s in states.values())
            if len(states) < 0.95 * total or not is_open or not re.fullmatch(r"\d+\.\d+", series):
                bad.append(f"{system}/{pkg} ({series}): {len(states)} CVEs, {is_open} open; the committed build had {total}, {was_open}")
            odd = sorted({s for s in states.values() if not (VERSION.fullmatch(s) or re.fullmatch(r"![a-z-]+( .*)?", s))} |
                         {s for s in states.values() if " " in s and not VERSION.fullmatch(s.split(" ", 1)[1])})
            if odd:
                bad.append(f"{system}/{pkg}: strange states {odd[:5]}")
    for f in (v1 / "behind").glob("*.xml"):
        ET.parse(f)
    return bad + machines(site)


if __name__ == "__main__":
    committed = json.loads(subprocess.run(["git", "show", "HEAD:" + sys.argv[2]], check=True, capture_output=True).stdout)
    found = problems(Path(sys.argv[1]), committed)
    print("\n".join(found) or "looks complete")
    sys.exit(bool(found))
