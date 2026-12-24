"""The kernel CNA's own CVE records (git.kernel.org, security/vulns.git).

They carry what the OSV copies leave out: the source files each bug is in, and
the kernel team's severity scores. A score is only published for some CVEs, and
nearly all published ones are 7.0 or higher, so "no score" means "not rated
high (yet)", not "harmless".
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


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


def parse(doc: dict) -> dict:
    c = doc["containers"]["cna"]
    score = next((m["cvssV3_1"] for m in c.get("metrics", []) if "cvssV3_1" in m), None)
    return {
        "title": c.get("title", ""),
        "files": sorted({f for a in c.get("affected", []) for f in a.get("programFiles", [])}),
        "score": score["baseScore"] if score else None,
        "vector": score["vectorString"].split("/", 1)[1] if score else "",
    }


def records(root: Path) -> dict[str, dict]:
    """CVE -> {'title', 'files', 'score', 'vector'} for every published kernel CVE."""
    repo = root / "vulns"
    names = [n for n in subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "--name-only", "HEAD", "cve/published"],
                                       stdout=subprocess.PIPE, check=True, text=True).stdout.splitlines()
             if n.endswith(".json")]
    return {n.rsplit("/", 1)[-1][:-5]: parse(json.loads(b)) for n, b in _blobs(repo, names)}
