"""The public data feed: static JSON files, rebuilt daily, published next to the site.

  feed/v1/index.json                    what exists, and when it was built
  feed/v1/kernel.json                   every kernel CVE: title, score, where its code lives, who fixed it first
  feed/v1/ubuntu-24.04/linux-aws.json   per kernel package: the version each CVE is fixed in, or why it is open
  feed/v1/behind/ubuntu-24.04.json      open here, already fixed elsewhere, worst first
  feed/v1/behind/ubuntu-24.04.xml       the same as an RSS feed, severe ones only

`patchlag check` (check.py) is one reader of these files; anything else may use
them too. Fields are only ever added within v1. FEED.md documents the format.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from collections import defaultdict
from email.utils import format_datetime
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from . import cna, kbuild, sources, ubuntu_cve
from .check import debian_key
from .distros import RELEASE_BY_KEY, debian
from .model import Date, Observation

SITE = "https://thewingthewong.github.io/patchlag/"
OPEN = {"needed", "needs-triage", "deferred", "ignored", "in-progress", "pending"}
VERSION = re.compile(r"[\d.]+-[\d.]*\d(?:~[\d.]*\d)?")
GONE = re.compile(r"end of life|end of kernel support|end of support|(?:superseded|replaced) by (linux[\w.+-]*\w)")
SEVERE = 7.0
RSS_ITEMS = 100


def _dump(path: Path, doc) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False))


def ubuntu_kernels(root: Path, wanted: set[str]) -> dict[tuple[str, str], dict[str, str]]:
    """(release, source package) -> {CVE: '6.8.0-1021.25' if fixed there, '!needed' if open}.

    Every kernel package Canonical tracks, cloud and hardware variants included."""
    out: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
    for cve, version, pkg, state, note in ubuntu_cve.kernel_entries(root, OPEN | {"released"}):
        if cve not in wanted:
            continue
        words = note
        if note:
            note = m[0] if (m := VERSION.match(note)) else ""  # the notes are typed by hand
        if state == "released":
            out[(version, pkg)][cve] = sys.intern(note) if note else "!needed"
        elif state == "ignored" and (m := GONE.search(words)):
            out[(version, pkg)][cve] = "!end-of-life"
        else:
            built = f" {note}" if state == "pending" and note else ""
            out[(version, pkg)][cve] = sys.intern(f"!{state}{built}")
    # A few packages are listed under every CVE as DNE/ignored for releases that never had them.
    return {k: v for k, v in out.items() if any(not s.startswith("!") for s in v.values())}


def debian_kernels(root: Path, wanted: set[str]) -> dict[tuple[str, str], dict[str, str]]:
    out: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
    for (cve, rel, pkg), st in debian.tracker(root, wanted).items():
        if pkg == "linux" or re.fullmatch(r"linux-\d+\.\d+", pkg):
            fixed = st["status"] == "fixed" and st["fixed_version"]
            out[(rel.split(":")[1], pkg)][cve] = fixed or f"!{st['state'] or 'open'}"
    # A newer series offered to an older release (bookworm's linux-6.12) is built from the newer release's
    # `linux`. The tracker lists only its fixed CVEs, so what is open comes from that release.
    for (version, pkg), status in out.items():
        if pkg != "linux":
            parent = next((s for (_, p), s in out.items() if p == "linux" and series(s) == pkg[6:]), None)
            for cve, st in (parent or {}).items():
                # 6.12.123-1~ sorts just before 6.12.123-1~deb12u1, the rebuild that has the fix.
                status.setdefault(cve, st if st.startswith("!") else st + "~")
            if not parent:
                status.clear()  # better no list than one that calls open bugs fixed
    return {k: v for k, v in out.items() if v}


def series(status: dict[str, str]) -> str:
    """'6.8': the upstream series of a kernel package, from the newest version in its fix list."""
    newest = max((s for s in status.values() if not s.startswith("!")), key=debian_key, default="")
    return ".".join(newest.split(".")[:2])


def first_fixes(obs: list[Observation]) -> dict[str, list[list[str]]]:
    """CVE -> [[release, date], ...]: when each release we follow shipped a kernel fix, soonest first."""
    out: dict[str, list] = defaultdict(list)
    for o in obs:
        if o.package in ("linux", "kernel") and o.fixed and o.status in ("fixed", "pre"):
            out[o.cve].append([o.release, o.fixed.isoformat()])
    return {c: sorted(v, key=lambda x: (x[1], x[0])) for c, v in out.items()}


def code_map(root: Path) -> tuple[dict, dict, dict]:
    """(object -> places, directory -> places, option -> versions that have it), all kernel versions together."""
    trees = {f.stem.lstrip("v"): json.loads(f.read_text()) for f in (root / "makefiles").glob("*.json")}
    objs: dict[str, set] = defaultdict(set)
    for t in trees.values():
        for o, where in kbuild.places(t).items():
            objs[o] |= where
    return objs, kbuild.by_directory(objs), kbuild.option_spans(trees)


def kernel_table(root: Path, records: dict[str, dict], published: dict[str, Date], kev: dict,
                 fixes: dict) -> dict:
    """The part every machine needs: one entry per CVE, code locations as indexes into `places`."""
    objs, dirs, spans = code_map(root)
    index: dict = {}
    cves = {}
    for cve, r in sorted(records.items()):
        where, shared, header = set(), not r["files"], False
        for f in r["files"]:
            hit = kbuild.locate(f, objs, dirs)
            if hit is None and f.startswith("include/") and len(r["files"]) > 1:
                header = True
            elif hit is None:
                shared = True
            else:
                where |= hit
        e = {"t": r["title"]}
        if published.get(cve):
            e["p"] = published[cve].isoformat()
        if r["score"]:
            e["s"], e["v"] = r["score"], r["vector"]
        if shared or (header and not where):
            e["core"] = 1  # shared code: present on every machine
        else:
            e["w"] = sorted(index.setdefault(p, len(index)) for p in where)
            if header:
                e["h"] = 1  # the fix also touched a shared header, so "not here" is not certain
        if r["ranges"]:
            e["r"] = [[".".join(map(str, lo)), ".".join(map(str, hi)) if hi else ""] for lo, hi in r["ranges"]]
        if cve in kev:
            e["k"] = kev[cve]["added"].isoformat()
        if cve in fixes:
            e["f"] = fixes[cve]
        cves[cve] = e
    used = {o for _, c in index for o in c}
    return {"places": [[m, list(c)] for m, c in index], "options": {o: v for o, v in spans.items() if {o, "+" + o} & used}, "cves": cves}


def behind(release: str, status: dict[str, str], table: dict, fixes: dict, as_of: Date) -> list[dict]:
    """Open in `release`, already fixed by another release we follow, worst first."""
    rows = []
    for cve, st in status.items():
        elsewhere = [f for f in fixes.get(cve, []) if f[0] != release]
        e = table["cves"].get(cve)
        if not st.startswith("!") or not elsewhere or not e or st.startswith(("!ignored", "!end-of-life")):
            continue
        first = max(elsewhere[0][1], e.get("p", ""))  # the clock starts when the bug is public
        rows.append({"cve": cve, "title": e["t"], "score": e.get("s"), "vector": e.get("v", ""),
                     "published": e.get("p"), "exploited": e.get("k"), "state": st[1:], "fixed_elsewhere": elsewhere,
                     "days_behind": (as_of - Date.fromisoformat(first)).days})
    rows.sort(key=lambda r: (r["exploited"] is None, -(r["score"] or 0), -r["days_behind"], r["cve"]))
    return rows


def rss(release: str, rows: list[dict], as_of: Date) -> str:
    label = RELEASE_BY_KEY[release].label
    stamp = lambda d: format_datetime(datetime.fromisoformat(d).replace(tzinfo=timezone.utc))
    severe = [r for r in rows if r["exploited"] or (r["score"] or 0) >= SEVERE]
    severe.sort(key=lambda r: max(r["published"] or "", r["fixed_elsewhere"][0][1]), reverse=True)
    items = []
    for r in severe[:RSS_ITEMS]:
        who = ", ".join(f"{RELEASE_BY_KEY[k].label} on {d}" for k, d in r["fixed_elsewhere"][:3])
        text = f"Rated {r['score']} ({r['vector']}). Fixed in {who}. {label}: {r['state']}."
        items.append(f"<item><title>{escape(r['cve'] + ': ' + r['title'])}</title>"
                     f"<link>https://www.cve.org/CVERecord?id={r['cve']}</link>"
                     f"<guid isPermaLink=\"false\">{release}/{r['cve']}</guid>"
                     f"<pubDate>{stamp(max(r['published'] or '', r['fixed_elsewhere'][0][1]))}</pubDate>"
                     f"<description>{escape(text)}</description></item>")
    return ('<?xml version="1.0" encoding="utf-8"?>\n<rss version="2.0"><channel>'
            f"<title>patchlag: severe kernel bugs open in {label}, fixed elsewhere</title><link>{SITE}</link>"
            f"<description>Kernel CVEs rated {SEVERE:.0f} or higher that another distribution has already fixed.</description>"
            f"<lastBuildDate>{stamp(as_of.isoformat())}</lastBuildDate>{''.join(items)}</channel></rss>\n")


def ship_pending(systems: dict, obs: list[Observation]) -> None:
    """Ubuntu fixes that reached users while the tracker still says "pending" (ubuntu_cve.shipped_pending):
    record them as fixed, in the version Launchpad published, which is not always how the tracker spells it."""
    for o in obs:
        if o.package == "linux" and o.release.startswith("ubuntu:") and o.status != "open" and o.fixed_version:
            status = systems.get(("ubuntu", o.release.split(":")[1], "linux"), {})
            if status.get(o.cve, "").startswith("!pending"):
                status[o.cve] = o.fixed_version


def write(root: Path, out: Path, obs: list[Observation], published: dict[str, Date], as_of: Date,
          log=print) -> dict:
    """Write feed/v1 into `out`; returns the headline of the `behind` lists for the site."""
    kev, _ = sources.load_kev(root)
    records = cna.records(root)
    fixes = first_fixes(obs)
    table = kernel_table(root, records, published, kev, fixes)
    systems = {("ubuntu", *k): v for k, v in ubuntu_kernels(root, set(records)).items()}
    systems.update({("debian", *k): v for k, v in debian_kernels(root, set(records)).items()})

    ship_pending(systems, obs)

    v1 = out / "feed" / "v1"
    shutil.rmtree(v1, ignore_errors=True)
    head = {"as_of": as_of.isoformat(), "source": SITE}
    labels = {k: r.label for k, r in RELEASE_BY_KEY.items()}
    _dump(v1 / "kernel.json", {**head, "labels": labels, **table})
    index: dict = defaultdict(dict)
    sizes = {}
    for (distro, version, pkg), status in sorted(systems.items()):
        _dump(v1 / f"{distro}-{version}" / f"{pkg}.json",
              {**head, "release": f"{distro}:{version}", "package": pkg, "cves": dict(sorted(status.items()))})
        index[f"{distro}-{version}"][pkg] = series(status)
        sizes[f"{distro}-{version}/{pkg}"] = [len(status), sum(s.startswith("!") for s in status.values())]
    summary = {}
    for (distro, version, pkg), status in sorted(systems.items()):
        rel = f"{distro}:{version}"
        if pkg != "linux" or rel not in RELEASE_BY_KEY:
            continue
        # What users already have, tracker or not (see ubuntu_cve.shipped_pending).
        shipped = {o.cve for o in obs if o.release == rel and o.package == "linux" and o.status != "open"}
        rows = behind(rel, {c: s for c, s in status.items() if c not in shipped}, table, fixes, as_of)
        _dump(v1 / "behind" / f"{distro}-{version}.json", {**head, "release": rel, "cves": rows})
        (v1 / "behind" / f"{distro}-{version}.xml").write_text(rss(rel, rows, as_of))
        severe = [r for r in rows if r["exploited"] or (r["score"] or 0) >= SEVERE]
        summary[rel] = {"open": sum(s.startswith("!") and c not in shipped for c, s in status.items()),
                        "behind": len(rows), "severe": len(severe), "top": severe[:8]}
    _dump(v1 / "index.json", {**head, "systems": index, "behind": sorted(summary)})
    size = sum(f.stat().st_size for f in v1.rglob("*") if f.is_file())
    log(f"feed: {len(table['cves'])} CVEs, {len(systems)} kernel packages, {size / 1e6:.0f} MB")
    return {"behind": summary, "feed_sizes": sizes}
