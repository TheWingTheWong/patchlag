#!/usr/bin/env python3
"""Which open kernel bugs matter on this machine?

    curl -sSfL https://thewingthewong.github.io/patchlag/check.py | python3 -

Thousands of kernel CVEs are published every month. This lists the ones that are
unfixed in the kernel you are running AND sit in code that kernel has built in or
loaded, worst first, and says who has already shipped the fix.

It needs no root and no packages. It downloads the public lists for your kernel
package and compares them with this machine locally: your modules, options and
results stay here. For a server without internet access:

    python3 check.py --collect > facts.json     # on the server
    python3 check.py --facts facts.json         # anywhere else

What it can and cannot say: see "What check does" in the patchlag README.
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import http.client
import json
import os
import re
import subprocess
import sys
import textwrap
import urllib.error
import urllib.request
from glob import glob

FEED = "https://thewingthewong.github.io/patchlag/feed/v1/"
RUNNING, DORMANT, ABSENT = "running", "dormant", "absent"
SEVERE = 7.0


# ------------------------------------------------------------ this machine

def _read(path: str) -> str:
    try:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _module(path: str) -> str:
    """'kernel/fs/ext4/ext4.ko.zst' -> 'ext4'"""
    return re.sub(r"\.ko(\.\w+)?$", "", path.strip().rsplit("/", 1)[-1]).replace("-", "_")


def _drivers() -> dict:
    """{module: is any device using one of its drivers}, built-in ones included."""
    out: dict = {}
    for d in glob("/sys/bus/*/drivers/*"):
        try:
            mod = os.path.basename(os.readlink(d + "/module")).replace("-", "_")
            bound = any(os.path.islink(d + "/" + e) and "/devices/" in os.path.realpath(d + "/" + e)
                        for e in os.listdir(d) if e != "module")
        except OSError:
            continue
        out[mod] = out.get(mod, False) or bound
    return out


def _container() -> bool:
    if any(map(os.path.exists, ("/.dockerenv", "/run/.containerenv", "/run/systemd/container", "/dev/lxd"))):
        return True
    root = [ln.split()[2] for ln in _read("/proc/mounts").splitlines() if len(ln.split()) > 2 and ln.split()[1] == "/"]
    return bool(os.environ.get("container") or os.environ.get("KUBERNETES_SERVICE_HOST")) or (
        "overlay" in root and not os.path.exists("/lib/modules/" + os.uname().release))


def collect() -> dict:
    """Everything the check looks at. No host name, addresses, users or serial numbers."""
    u = os.uname()
    rel = u.release
    osr = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', _read("/etc/os-release"), re.M))
    config = _read("/boot/config-" + rel) or _read("/lib/modules/" + rel + "/config") or _read("/proc/config.gz")
    package = ""
    try:
        package = subprocess.run(["dpkg-query", "-W", "-f", "${source:Package}", "linux-modules-" + rel],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True).stdout.strip()
    except OSError:
        pass
    return {
        "system": u.sysname, "release": rel, "version": u.version, "machine": u.machine,
        "os": {k: osr.get(k, "") for k in ("ID", "ID_LIKE", "VERSION_ID", "PRETTY_NAME")},
        "signature": _read("/proc/version_signature").strip(),
        "package": package,
        "config": dict(re.findall(r"^(CONFIG_\w+)=([ym])$", config, re.M)),
        "loaded": sorted(ln.split()[0] for ln in _read("/proc/modules").splitlines()),
        "builtin": sorted({_module(ln) for ln in _read("/lib/modules/" + rel + "/modules.builtin").splitlines()}),
        "on_disk": sorted({_module(ln.split(":")[0]) for ln in _read("/lib/modules/" + rel + "/modules.dep").splitlines()}),
        "drivers": _drivers(),
        "filesystems": sorted({ln.split()[2].split(".")[0] for ln in _read("/proc/mounts").splitlines() if len(ln.split()) > 2}),
        "known_filesystems": sorted(ln.split()[-1] for ln in _read("/proc/filesystems").splitlines() if ln.split()),
        "container": _container(),
    }


# --------------------------------------------------------- version ordering

def debian_key(v: str) -> tuple:
    """Sort key with dpkg's ordering: '6.8.0-9.9' < '6.8.0-10.10', '1.0~rc1' < '1.0'."""
    epoch, _, rest = v.rpartition(":")

    def part(s: str) -> tuple:
        out = []
        for text, num in re.findall(r"(\D*)(\d*)", s):
            out.append((tuple(-1 if c == "~" else ord(c) + (0 if c.isalpha() else 256) for c in text) + (0,), int(num or 0)))
        return tuple(out)
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch or 0), part(upstream), part(revision)


def upstream_key(v: str) -> tuple:
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", v)
    if not m:
        return 0, 0, 0
    patch = -1 if "-rc" in v else int(m.group(3) or 0)  # 7.1-rc3 comes before 7.1
    return int(m.group(1)), int(m.group(2)), patch


# ------------------------------------------------------------- which kernel

class Unsupported(Exception):
    pass


# Kernels that carry fixes their version number does not show, and that patchlag has no fix list for.
BACKPORTS = re.compile(r"\.el\d|\.amzn\d|\.cm\d|\.azl\d|uek|-pve$|-tegra$|\.oe\d|-default$|lve")
BACKPORT_IDS = {"rhel", "centos", "rocky", "almalinux", "ol", "amzn", "sles", "sled", "sl-micro", "opensuse-leap", "openEuler"}
# Kernels that are upstream's, give or take a few patches.
UPSTREAM = re.compile(r"\.fc\d+\.|-arch\d+-\d+$|-microsoft-standard-WSL2|-\d+-(lts|virt|stable)$|-gentoo|-MANJARO$|^\d+\.\d+(\.\d+)?$")


def series(v: str) -> str:
    return ".".join(v.split(":")[-1].split(".")[:2])


def _fix_list(index: dict, distro: str, own: str, only: str, names: list, version: str) -> dict | None:
    """The fix list for this kernel. Its series must match: comparing a 6.17 kernel with the 6.8 list
    would call every bug fixed. In a container the kernel is the host's, so other releases count too."""
    systems = [distro + "-" + only] if only else sorted((s for s in index["systems"] if s.startswith(distro + "-")),
                                                        key=lambda s: s != own)
    for s in systems:
        for n in names:
            if index["systems"].get(s, {}).get(n) == series(version):
                return {"kind": "list", "system": s, "package": n, "version": version}
    return None


def identify(facts: dict, index: dict) -> dict:
    """How to judge this kernel: against a distribution's fix list, or by upstream version."""
    if facts["system"] != "Linux":
        raise Unsupported("this checks Linux kernels; run it on the Linux machine itself")
    ident, ver, rel, label = facts["os"]["ID"], facts["os"]["VERSION_ID"], facts["release"], facts["os"]["PRETTY_NAME"]
    own = ident + "-" + ver
    sig = re.match(r"Ubuntu (\d\S*?)-([a-z][\w-]*)( |$)", facts["signature"])
    if sig:  # an Ubuntu kernel says so itself, even seen from inside a container
        version, flavour = sig.group(1), sig.group(2)
        host = re.search(r"~(\d\d\.\d\d)", version)
        base = "linux" if flavour.startswith(("generic", "virtual")) else "linux-" + flavour.split("-")[0]
        names = [facts["package"]] if facts["package"] else [base] + (
            # Kernels brought back to an older release carry its number (~22.04.1); only OEM ones do not.
            [("linux-hwe" if base == "linux" else base) + "-" + series(version)] if host or base == "linux-oem" else [])
        t = _fix_list(index, "ubuntu", own, host.group(1) if host else "", names, version)
        if not t:
            raise Unsupported("no fix list for this Ubuntu kernel (%s, package %s)" % (rel, facts["package"] or "unknown"))
        return dict(t, label=label)
    if "-Ubuntu" in facts["version"]:
        raise Unsupported("this Ubuntu kernel (%s) does not say which build it is: /proc/version_signature is missing" % rel)
    deb = re.search(r"Debian (?:\d+:)?(\d\S*)", facts["version"])
    if deb and re.search(r"Debian \d+\.\d+\.\d+-\d+(\+deb\d+u\d+)?(~deb\d+u\d+)?( |$)", facts["version"]):
        version = deb.group(1)
        rebuilt = re.search(r"~deb(\d+)u", version)
        t = _fix_list(index, "debian", own, rebuilt.group(1) if rebuilt else "",
                      ["linux-" + series(version)] if rebuilt else ["linux"], version)
        if t:
            return dict(t, label=label)
    tumbleweed = ident == "opensuse-tumbleweed"
    if not tumbleweed and (BACKPORTS.search(rel) or (ident in BACKPORT_IDS and not deb)):
        raise Unsupported("this kernel (%s) gets fixes without its version number showing it, and patchlag has no fix list "
                          "for it yet. You can add one: https://github.com/TheWingTheWong/patchlag/blob/main/CONTRIBUTING.md" % rel)
    base = re.match(r"\d+\.\d+(\.\d+)?", deb.group(1) if deb else rel)
    if not base:
        raise Unsupported("cannot read the kernel version %r" % rel)
    rc = re.search(r"-(?:0\.)?(rc\d+)", rel)
    exact = tumbleweed or bool(UPSTREAM.search(rel)) or (deb is not None and "+rpt" not in facts["version"])
    return {"kind": "upstream", "system": "", "package": "", "version": base.group(0) + ("-" + rc.group(1) if rc else ""),
            "label": label, "estimate": not exact}


# ------------------------------------------------------------------ judging

ARCH = {"x86_64": "x86", "i686": "x86", "aarch64": "arm64", "armv7l": "arm", "ppc64le": "powerpc", "s390x": "s390",
        "riscv64": "riscv", "loongarch64": "loongarch"}


# File systems served by a module of another name.
FILESYSTEM = {"ext2": "ext4", "ext3": "ext4", "fuseblk": "fuse", "virtiofs": "fuse", "nfs4": "nfs", "smb3": "cifs"}
# Debian and Ubuntu patch these files into a module of another name.
RENAMED = {"binder": "binder_linux", "binder_alloc": "binder_linux", "binderfs": "binder_linux"}


def judge_places(places: list, facts: dict, spans: dict | None = None) -> list:
    """For every (module, options) pair: is that code running, dormant or absent here?

    spans: {option: [first, last] kernel version that has it}. An option this kernel's
    version never had was renamed, so its absence from the config means nothing."""
    version, spans = upstream_key(facts["release"]), spans or {}
    config, arch = facts["config"], "ARCH_" + ARCH.get(facts["machine"], facts["machine"])
    loaded, builtin, disk = set(facts["loaded"]), set(facts["builtin"]), set(facts["on_disk"])
    drivers = facts["drivers"]
    mounted = {FILESYSTEM.get(f, f) for f in facts["filesystems"]}
    idle_fs = set(facts["known_filesystems"]) - mounted

    def one(module: str, options: list) -> str:
        module = RENAMED.get(module, module)
        values, unknown = [], False
        for o in options:
            if o.startswith("ARCH_"):
                if o != arch:
                    return ABSENT
            elif config:
                name = o.lstrip("+")  # "+": goes into the kernel itself even when the option says module
                first, last = spans.get(name, ("", ""))
                if name in config:
                    values.append("y" if o != name else config[name])
                elif (first and version < upstream_key(first)) or (last and version[:2] > upstream_key(last)[:2]):
                    unknown = True
                else:
                    return ABSENT
        if module in loaded:
            return RUNNING
        if module in builtin or (config and "m" not in values and not (unknown and module in disk)):
            # Built in. A driver no device uses, or a filesystem nothing has mounted, is not in use.
            if drivers.get(module) is False or (module in idle_fs and module in builtin):
                return DORMANT
            return RUNNING
        if module in disk:
            return DORMANT
        # Configured as a module but not installed (Ubuntu's linux-modules-extra, for example).
        return ABSENT if config and disk else RUNNING
    return [one(m, o) for m, o in places]


def location(entry: dict, judged: list) -> str:
    if entry.get("core"):
        return RUNNING
    states = {judged[i] for i in entry.get("w", [])}
    if RUNNING in states:
        return RUNNING
    # "h": a shared header changed too, so other code might be affected. Say dormant, not absent.
    return DORMANT if DORMANT in states or entry.get("h") else ABSENT


def affected(version: tuple, ranges: list) -> str | None:
    """None if this upstream version is fine, else the version that fixes it ('' if none yet)."""
    for lo, hi in ranges:
        if upstream_key(lo) <= version and (not hi or version < upstream_key(hi)):
            return hi
    return None


def assess(facts: dict, target: dict, kernel: dict, status: dict | None) -> dict:
    judged = judge_places(kernel["places"], facts, kernel.get("options"))
    rows, total = [], {"open": 0, RUNNING: 0, DORMANT: 0, ABSENT: 0}
    if target["kind"] == "list":
        have = debian_key(target["version"])
        items = []
        for cve, st in status["cves"].items():
            if st.startswith("!"):
                state, _, built = st[1:].partition(" ")
                if not built or debian_key(built) > have:
                    items.append((cve, "", state))
            elif debian_key(st) > have:
                items.append((cve, st, "released"))
    else:
        have = upstream_key(target["version"])
        items = [(c, hi, "released" if hi else "open") for c, e in kernel["cves"].items()
                 for hi in [affected(have, e.get("r", []))] if hi is not None]
    for cve, fix, state in items:
        e = kernel["cves"].get(cve)
        if not e:
            continue
        where = location(e, judged)
        total["open"] += 1
        total[where] += 1
        rows.append({"cve": cve, "title": e["t"], "score": e.get("s"), "vector": e.get("v", ""), "where": where,
                     "modules": sorted({kernel["places"][i][0] for i in e.get("w", []) if judged[i] == where} - {""})[:4],
                     "published": e.get("p"), "exploited": e.get("k"), "fixed_in": fix, "state": state,
                     "fixed_elsewhere": [f for f in e.get("f", []) if f[0].replace(":", "-") != target["system"]]})
    rows.sort(key=lambda r: (r["exploited"] is None, -(r["score"] or 0), not remote(r), r["cve"]))
    return {"as_of": kernel["as_of"], "notes": notes(facts, target, kernel["as_of"], rows), "labels": kernel.get("labels", {}), "kernel": facts["release"], "target": target, "counts": total, "cves": rows}


def notes(facts: dict, target: dict, as_of: str, rows: list) -> list:
    """What the reader has to know before trusting the numbers."""
    out = []
    gone = sum(r["state"] == "end-of-life" for r in rows)
    if gone * 2 > len(rows):
        out.append("This kernel series no longer gets fixes. Move to a newer one: updating this one will not help.")
    if target.get("estimate"):
        out.append("This looks like a vendor or custom kernel. It is judged by its upstream version alone, so bugs its "
                   "makers fixed themselves are still counted as open.")
    if facts.get("container"):
        out.append("This is a container: the kernel belongs to the host. Run this on the host for an exact answer.")
    if not facts["config"]:
        out.append("The kernel's build options are not readable here, so more code was assumed to be running.")
    age = (datetime.date.today() - datetime.date(*map(int, as_of.split("-")))).days
    if age > 3:
        out.append("The data is %d days old, so newer bugs and fixes are missing." % age)
    return out


def remote(r: dict) -> bool:
    return "AV:N" in r["vector"] and "PR:N" in r["vector"]


def severe(r: dict) -> bool:
    return bool(r["exploited"]) or (r["score"] or 0) >= SEVERE


# ------------------------------------------------------------------- output

def reach(r: dict) -> str:
    v = r["vector"]
    if not v:
        return ""
    if "AV:N" in v:
        return "over the network, no login" if "PR:N" in v else "over the network, with a login"
    if "AV:A" in v:
        return "from the local network or radio range"
    if "AV:P" in v:
        return "with physical access"
    return "by a local user" if "PR:N" not in v else "by a local program or guest"


def text(res: dict, show: int, color: bool) -> str:
    b = (lambda s: "\033[1m%s\033[0m" % s) if color else (lambda s: s)
    dim = (lambda s: "\033[2m%s\033[0m" % s) if color else (lambda s: s)
    c, t = res["counts"], res["target"]
    run = [r for r in res["cves"] if r["where"] == RUNNING]
    bad = [r for r in run if severe(r)]
    fixable = [r for r in run if r["fixed_in"]]
    waiting = [r for r in run if not r["fixed_in"]]
    n = lambda x: format(x, ",")
    out = ["", b("%s, kernel %s" % (t["label"] or "Linux", res["kernel"])),
           dim("judged %s, data from %s" % ("against %s's own fix list (%s)" % (t["system"].split("-")[0].title(), t["package"])
                                              if t["kind"] == "list" else "by upstream version " + t["version"], res["as_of"])), ""]
    for note in res["notes"]:
        out += textwrap.wrap("Note: " + note, 100, subsequent_indent="      ") + [""]
    if not c["open"]:
        return "\n".join(out + ["No known kernel CVE is open in this version.", ""])
    out += ["%7s  known kernel CVEs are open in this version" % n(c["open"]),
            "%7s  are in code this machine does not have" % n(c[ABSENT]),
            "%7s  are in drivers or modules that are not in use right now" % n(c[DORMANT]),
            b("%7s  are in code that is running" % n(c[RUNNING])),
            b("%7s  of those are severe (rated %.0f or higher, or known to be exploited)" % (n(len(bad)), SEVERE)), ""]
    known = [r for r in res["cves"] if r["exploited"] and r["where"] != ABSENT]
    if known:
        out += [b("%d known to be exploited in the wild: %s" % (len(known), ", ".join(r["cve"] for r in known[:6]))), ""]
    if fixable:
        k = sum(map(severe, fixable))
        newest = max((r["fixed_in"] for r in fixable), key=debian_key if t["kind"] == "list" else upstream_key)
        if t["kind"] == "list":
            out += [b("Update and reboot") + " fixes %s of the running ones, %s severe (needs kernel %s)." % (n(len(fixable)), n(k), newest)]
        else:
            out += [b("A newer kernel") + " fixes %s of the running ones, %s severe (kernel.org has them all fixed in %s)."
                    % (n(len(fixable)), n(k), newest)]
    elif t["kind"] == "list" and waiting:
        out += ["This kernel has every fix %s has shipped for it. The rest can only wait or be worked around."
                % t["system"].split("-")[0].title()]
    if waiting:
        else_ = [r for r in waiting if r["fixed_elsewhere"]]
        out += [b("No fix here yet") + " for %s, %s severe. Another distribution has already fixed %s of them."
                % (n(len(waiting)), n(sum(map(severe, waiting))), n(len(else_)))]
    order = sorted(bad, key=lambda r: (r["exploited"] is None, not remote(r), -(r["score"] or 0), r["cve"]))
    if order:
        out += ["", b("Look at these first") + dim("  (score and reach as rated by kernel.org; full list: --json)"), ""]
    for r in order[:show]:
        out.append("  %s  %s  %s" % (b(r["cve"]), r["score"] or "  -", r["title"][:92]))
        how = reach(r)
        fix = ("update to %s" if t["kind"] == "list" else "fixed in %s") % r["fixed_in"] if r["fixed_in"] else "no fix here yet (%s)" % r["state"]
        if not r["fixed_in"] and r["fixed_elsewhere"]:
            names = [res["labels"].get(k, k.replace(":", " ")) for k, _ in r["fixed_elsewhere"]]
            fix += ", already fixed by %s (first on %s)" % (", ".join(names), r["fixed_elsewhere"][0][1])
        mods = "in " + ", ".join(r["modules"][:2]) if r["modules"] else "in core kernel code"
        out += textwrap.wrap("; ".join(x for x in (("EXPLOITED" if r["exploited"] else ""), how, mods, fix) if x), 96,
                             initial_indent=" " * 6, subsequent_indent=" " * 6)
    if len(order) > show:
        out.append(dim("  ... and %d more severe ones (--top %d)" % (len(order) - show, len(order))))
    asleep = sum(1 for r in res["cves"] if r["where"] == DORMANT and severe(r))
    if asleep:
        out += ["", "%s more severe ones are in code that is not in use. A new device, a mount or a local program can load it." % n(asleep)]
    unrated = sum(1 for r in run if r["score"] is None)
    out += ["", dim("%s of the running ones have no rating yet." % n(unrated)),
            dim("Live patches (Livepatch, kpatch) are not detected."), ""]
    return "\n".join(out)


def prometheus(res: dict) -> str:
    run = [r for r in res["cves"] if r["where"] == RUNNING]
    rows = [("open", len(res["cves"])), ("running", len(run)), ("running_severe", sum(map(severe, run))),
            ("running_severe_fix_available", sum(1 for r in run if severe(r) and r["fixed_in"])),
            ("running_exploited", sum(1 for r in run if r["exploited"]))]
    return ("# HELP patchlag_kernel_cves Known kernel CVEs open in the running kernel.\n# TYPE patchlag_kernel_cves gauge\n"
            + "".join('patchlag_kernel_cves{set="%s"} %d\n' % r for r in rows))


def fetch(base: str, name: str) -> dict:
    if not base.startswith(("http://", "https://")):
        with open(os.path.join(base, name), encoding="utf-8") as f:
            return json.load(f)
    req = urllib.request.Request(base.rstrip("/") + "/" + name, headers={"Accept-Encoding": "gzip", "User-Agent": "patchlag-check/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
        return json.loads(gzip.decompress(data) if r.headers.get("Content-Encoding") == "gzip" else data)


def main(argv: list | None = None) -> int:
    p = argparse.ArgumentParser(prog="patchlag check", description=__doc__.split("\n\n")[0],
                                epilog="exit status: 0 ok, 1 could not check, 2 a --fail-on condition was met")
    p.add_argument("--json", action="store_true", help="every open CVE with its verdict, as JSON")
    p.add_argument("--prometheus", action="store_true", help="counts for node_exporter's textfile collector")
    p.add_argument("--top", type=int, default=10, metavar="N", help="how many severe CVEs to list (default 10)")
    p.add_argument("--fail-on", choices=["exploited", "fixable", "severe"],
                   help="exit 2 if running code has an exploited CVE, a severe one with a fix waiting, or any severe one")
    p.add_argument("--collect", action="store_true", help="print what would be examined on this machine, and stop")
    p.add_argument("--facts", metavar="FILE", help="judge a machine from its --collect output")
    p.add_argument("--feed", default=FEED, help="feed location, a URL or a directory")
    a = p.parse_args(argv)
    if a.facts:
        try:
            with open(a.facts, encoding="utf-8") as f:
                facts = json.load(f)
            missing = {"system", "release", "version", "machine", "os", "signature", "package", "config", "loaded", "builtin",
                       "on_disk", "drivers", "filesystems", "known_filesystems"} - set(facts)
        except (OSError, ValueError) as e:
            facts, missing = {}, {str(e)}
        if missing:
            print("patchlag: %s is not a complete --collect file: %s" % (a.facts, ", ".join(sorted(missing))), file=sys.stderr)
            return 1
    else:
        facts = collect() if hasattr(os, "uname") else {"system": sys.platform}
    if a.collect:
        print(json.dumps(facts, indent=1))
        return 0
    try:
        index = fetch(a.feed, "index.json")
        target = identify(facts, index)
        status = fetch(a.feed, "%s/%s.json" % (target["system"], target["package"])) if target["kind"] == "list" else None
        res = assess(facts, target, fetch(a.feed, "kernel.json"), status)
    except Unsupported as e:
        print("patchlag: " + str(e), file=sys.stderr)
        return 1
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
        print("patchlag: could not read the feed at %s: %s" % (a.feed, e), file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(res, indent=1))
    elif a.prometheus:
        print(prometheus(res), end="")
    else:
        print(text(res, a.top, sys.stdout.isatty() and "NO_COLOR" not in os.environ))
    run = [r for r in res["cves"] if r["where"] == RUNNING]
    hit = {"exploited": any(r["exploited"] for r in run), "severe": any(map(severe, run)),
           "fixable": any(severe(r) and r["fixed_in"] for r in run)}
    return 2 if a.fail_on and hit[a.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
