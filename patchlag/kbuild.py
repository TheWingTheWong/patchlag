"""Which kernel module does a source file end up in, and which options build it?

The kernel CNA's records name the source files a bug is in. The kernel's own
Makefiles say what those files are compiled into:

    obj-$(CONFIG_EXT4_FS) += ext4.o          # fs/ext4/Makefile
    ext4-y := balloc.o bitmap.o inode.o
    ext4-$(CONFIG_FS_VERITY) += verity.o

so fs/ext4/verity.c is part of module `ext4` and is compiled only when both
CONFIG_EXT4_FS and CONFIG_FS_VERITY are set. Directories are followed the same
way, from the top. A machine's /boot/config and module list then decide whether
the code exists there at all, and whether it is loaded.

This reads Makefiles as text. It does not run make, so conditionals (ifeq) are
read as if every branch applied: the result can claim a file is built when it is
not, never the other way round.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import PurePosixPath

ASSIGN = re.compile(r"^\s*([A-Za-z0-9_\-.]+?)-(\$\((CONFIG_\w+)\)|y|m|objs|objs-\$\((CONFIG_\w+)\)|\$\([^)]*\))\s*[:+?]?=\s*(.*)$")
# (module name, options that must all be set)
Place = tuple[str, tuple[str, ...]]


def _lines(text: str) -> list[str]:
    text = re.sub(r"\\\r?\n", " ", text)
    text = re.sub(r"\$\{(CONFIG_\w+)\}", r"$(\1)", text)
    text = re.sub(r"\$\(subst m,y,(\$\(CONFIG_\w+\))\)", r"\1", text)
    text = re.sub(r"\$\(addprefix\s+([^,()]+),([^()]*)\)",
                  lambda m: " ".join(m.group(1).strip() + w for w in m.group(2).split()), text)
    return [ln.split("#", 1)[0].rstrip() for ln in text.splitlines()]


def _parse(text: str) -> dict[str, list[tuple[str, str | None]]]:
    """{'obj' or a composite's name: [(word, option or None)]}"""
    out = defaultdict(list)
    for ln in _lines(text):
        m = ASSIGN.match(ln)
        if m:
            for w in m.group(5).split():
                out[m.group(1)].append((w, m.group(3) or m.group(4)))
    return out


def _join(*parts: str) -> str:
    out: list[str] = []
    for p in PurePosixPath(*parts).parts:
        if p == "..":
            if out:
                out.pop()
        elif p != ".":
            out.append(p)
    return "/".join(out)


def places(makefiles: dict[str, str]) -> dict[str, set[Place]]:
    """{object path without .o: places}.

    makefiles: {'fs/ext4/Makefile': text}. A Kbuild file wins over a Makefile
    in the same directory, as it does in make."""
    text: dict[str, str] = {}
    for path, t in sorted(makefiles.items(), reverse=True):  # Makefile first, then Kbuild overrides
        d, name = path.rsplit("/", 1) if "/" in path else ("", path)
        if name in ("Kbuild", "Makefile"):
            text[d] = t
        if name == "Makefile" and re.fullmatch(r"arch/\w+", d):
            text[d + "/.Makefile"] = t  # arch Makefiles add drivers-y next to their Kbuild
    parsed = {d: _parse(t) for d, t in text.items()}

    enter: dict[str, set[tuple[str, ...]]] = defaultdict(set)
    objs: dict[str, set[Place]] = defaultdict(set)

    def visit(d: str, conds: tuple[str, ...], depth: int = 0) -> None:
        if depth > 16 or conds in enter[d] or len(enter[d]) >= 64:
            return
        enter[d].add(conds)
        rules = parsed.get(d)
        if rules is None:
            return

        def expand(name: str, module: str, cs: tuple[str, ...], seen: frozenset) -> None:
            objs[_join(d, name)].add((module, cs))
            stem = name
            if stem in seen:
                return
            for w, opt in rules.get(stem, []):
                if w.endswith(".o"):
                    expand(w[:-2], module, _add(cs, opt), seen | {stem})

        for kind in ("obj", "lib", "core", "drivers", "libs", "net", "virt"):
            for w, opt in rules.get(kind, []):
                cs = _add(conds, opt)
                if w.endswith(".o"):
                    name = w[:-2]
                    expand(name, name.rsplit("/", 1)[-1].replace("-", "_"), cs, frozenset())
                elif w.endswith("/"):
                    target = w if kind in ("core", "drivers", "libs", "net", "virt") else _join(d, w)
                    visit(target.strip("/"), cs, depth + 1)

    visit("", ())
    for d in list(parsed):
        m = re.fullmatch(r"(arch/\w+)(/\.Makefile)?", d)
        if m:  # chosen by the machine's architecture, not by an option
            visit(d, ("ARCH_" + m.group(1).split("/")[1],))
    return dict(objs)


def _add(cs: tuple[str, ...], opt: str | None) -> tuple[str, ...]:
    return cs if not opt or opt in cs else cs + (opt,)


NOT_KERNEL = {"Documentation", "tools", "scripts", "samples"}


def by_directory(objs: dict[str, set[Place]]) -> dict[str, set[Place]]:
    """Everything built in each directory, subdirectories included."""
    out: dict[str, set[Place]] = defaultdict(set)
    for o, ps in objs.items():
        for d in list(PurePosixPath(o).parents)[:-1]:
            out[str(d)] |= ps
    return out


def locate(path: str, objs: dict[str, set[Place]], dirs: dict[str, set[Place]]) -> set[Place] | None:
    """Where a source file ends up: an empty set for files that are not part of
    the kernel, None when the Makefiles do not say.

    A driver's header, or a file whose rule is too clever to read, counts as
    everything in and below its directory (or the nearest one above it that
    builds something): present if any of that is. Shared headers (include/) and files
    in core directories stay None, which callers must treat as present."""
    p = PurePosixPath(path)
    if p.parts[0] in NOT_KERNEL:
        return set()
    if p.suffix in (".c", ".S", ".rs"):
        hit = objs.get(str(p.with_suffix("")))
        if hit:
            return hit
    if p.parts[:2] == ("virt", "kvm"):  # pulled in by each architecture's kvm Makefile
        return {("kvm", ("CONFIG_KVM",))}
    if p.parts[0] in ("drivers", "sound", "fs", "net", "arch"):
        shallow = 2 if p.parts[0] in ("fs", "net") else 3  # fs/ext4, but drivers/net/foo
        for d in p.parents:
            if len(d.parts) < shallow:
                break
            if dirs.get(str(d)):
                return dirs[str(d)]
    if p.parts[0] == "arch":  # core code of one architecture
        return {("", ("ARCH_" + p.parts[1],))}
    return None
