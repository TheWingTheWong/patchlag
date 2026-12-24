"""The kernel CNA's own CVE records (git.kernel.org, security/vulns.git).

They carry what the OSV copies leave out: the source files each bug is in, and
the kernel team's severity scores. A score is only published for some CVEs, and
nearly all published ones are 7.0 or higher, so "no score" means "not rated
high (yet)", not "harmless".
"""

from __future__ import annotations

import json
import pickle
import subprocess
from functools import lru_cache
from pathlib import Path

from .upstream_kernel import parse_version


def _blobs(repo: Path, names: list[str]):
    ask = "".join(f"HEAD:{n}\n" for n in names).encode()
    data = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"], input=ask,
                          stdout=subprocess.PIPE, check=True).stdout
    pos = 0
    for n in names:
        end = data.index(b"\n", pos)
        size = int(data[pos:end].split()[2])
        yield n, data[end + 1:end + 1 + size]
        pos = end + size + 2


def version_ranges(affected: list[dict]) -> list[tuple]:
    """[(first affected, fixed in or None)] upstream versions, from a record's `affected` blocks.

    A block either lists affected ranges, or says "affected by default" and lists what is not:
    everything before the bug came in, each stable series from its fix on ("6.12.*"), and
    mainline from the fix on ("*")."""
    out = set()
    for a in affected:
        rows = [v for v in a.get("versions", []) if v.get("versionType") != "git"]
        if a.get("defaultStatus") != "affected":
            out |= {(parse_version(v["version"]), parse_version(v["lessThan"])) for v in rows
                    if v["status"] == "affected" and "lessThan" in v}
            continue
        if not rows:
            continue
        fine = []
        for v in rows:
            if v["status"] != "unaffected":
                continue
            lo, upto = parse_version(v["version"]), v.get("lessThanOrEqual", "")
            if "lessThan" in v:
                fine.append((lo, parse_version(v["lessThan"])))
            elif upto == "*":
                fine.append((lo, None))
            else:
                s = parse_version(upto.rstrip(".*"))
                fine.append((lo, (s[0], s[1] + 1, 0)))
        at = (0, 0, 0)
        for lo, hi in sorted(fine, key=lambda r: r[0]):
            if lo > at:
                out.add((at, lo))
            if hi is None:
                break
            at = max(at, hi)
        else:
            out.add((at, None))
    return sorted(out, key=lambda r: r[0])


def parse(doc: dict) -> dict:
    c = doc["containers"]["cna"]
    score = next((m["cvssV3_1"] for m in c.get("metrics", []) if "cvssV3_1" in m), None)
    return {
        "title": c.get("title", ""),
        "files": sorted({f for a in c.get("affected", []) for f in a.get("programFiles", [])}),
        "ranges": version_ranges(c.get("affected", [])),
        "score": score["baseScore"] if score else None,
        "vector": score["vectorString"].split("/", 1)[1] if score else "",
    }


@lru_cache(maxsize=1)
def records(root: Path) -> dict[str, dict]:
    """CVE -> {'title', 'files', 'ranges', 'score', 'vector'} for every published kernel CVE."""
    repo = root / "vulns"
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], stdout=subprocess.PIPE, check=True, text=True).stdout
    cache = root / ".cache-cna.pickle"
    key = head + Path(__file__).read_text()
    if cache.exists():
        saved = pickle.loads(cache.read_bytes())
        if saved[0] == key:
            return saved[1]
    names = [n for n in subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "--name-only", "HEAD", "cve/published"],
                                       stdout=subprocess.PIPE, check=True, text=True).stdout.splitlines()
             if n.endswith(".json")]
    out = {n.rsplit("/", 1)[-1][:-5]: parse(json.loads(b)) for n, b in _blobs(repo, names)}
    cache.write_bytes(pickle.dumps((key, out)))
    return out
