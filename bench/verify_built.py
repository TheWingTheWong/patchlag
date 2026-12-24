"""Does `patchlag check` ever call code absent that a kernel really contains?

A distribution's debug package records the source file behind every piece of its
kernel. This lists those files, and compares them with what patchlag concludes
from Makefiles and the kernel's options, for every source file named in a kernel
CVE. A file that is in the kernel but judged absent would hide a bug; a file
judged present that is not there only adds noise.

Usage: python bench/verify_built.py DEBUG_DIR KERNEL_DIR   (needs readelf; DEBUG_DIR holds the
unpacked debug files, KERNEL_DIR the unpacked kernel packages: boot/config-*, lib/modules/*)
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from patchlag import check, cna, feed, kbuild  # noqa: E402
from patchlag.fetch import raw_dir  # noqa: E402

TOP = r"(?:arch|block|certs|crypto|drivers|fs|init|io_uring|ipc|kernel|lib|mm|net|security|sound|virt)/"
NAME = re.compile(rf"DW_AT_name\s*:.*?(?:^|[\s/:])({TOP}[\w./+-]+\.[cS])\s*$")


def compiled(path: Path) -> set[str]:
    p = subprocess.Popen(["readelf", "--debug-dump=info", "--dwarf-depth=1", "-W", str(path)],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    return {m[1] for m in map(NAME.search, p.stdout) if m}


def main() -> None:
    debug, root = Path(sys.argv[1]), Path(sys.argv[2])
    config = next(root.glob("boot/config-*"))
    modules = next(p for p in root.glob("**/lib/modules/*") if (p / "modules.builtin").exists())
    # What `check --collect` would record on a machine with this kernel, nothing loaded yet.
    facts = {"release": config.name.split("-", 1)[1], "machine": "x86_64", "loaded": [], "drivers": {},
             "config": dict(re.findall(r"^(CONFIG_\w+)=([ym])$", config.read_text(), re.M)),
             "builtin": [check._module(x) for x in (modules / "modules.builtin").read_text().split()],
             "on_disk": [check._module(p.name) for p in modules.rglob("*.ko*")],
             "filesystems": [], "known_filesystems": []}
    elfs = [p for p in debug.rglob("*") if p.is_file() and (re.search(r"\.ko(\.debug)?$", p.name) or p.name.startswith("vmlinux"))]
    with ThreadPoolExecutor(4) as pool:
        real = set().union(*pool.map(compiled, elfs))
    objs, dirs, spans = feed.code_map(raw_dir())
    names = {f for r in cna.records(raw_dir()).values() for f in r["files"] if f.endswith((".c", ".S"))}
    names = {f for f in names if re.match(TOP, f)}
    table, missed, noise = Counter(), [], []
    for f in sorted(names):
        where = kbuild.locate(f, objs, dirs)
        said = where is None or any(v != check.ABSENT for v in check.judge_places(sorted(where), facts, spans))
        table[(f in real, said)] += 1
        if f in real and not said:
            missed.append(f)
        if said and f not in real:
            noise.append(f)
    print(f"kernel {facts['release']}: {len(facts['on_disk'])} modules on disk")
    print(f"{len(elfs)} debug files, {len(real)} source files compiled in; {len(names)} source files named in kernel CVEs")
    print(f"in the kernel, judged present   {table[(True, True)]}")
    print(f"in the kernel, judged ABSENT    {table[(True, False)]}   {missed[:40]}")
    print(f"not in the kernel, judged absent  {table[(False, False)]}")
    print(f"not in the kernel, judged present {table[(False, True)]}   {Counter('/'.join(f.split('/')[:2]) for f in noise).most_common(12)}")
    if len(missed) > 0.001 * table[(True, True)]:
        sys.exit("too many missed: these would hide bugs")


if __name__ == "__main__":
    main()
