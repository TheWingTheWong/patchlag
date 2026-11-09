"""Package version comparison for dpkg and rpm, written from the specs.

`patchlag check` needs to answer "is the installed version older than the
fixed version?" on a machine that may not have python-apt or rpm bindings.

dpkg: deb-version(7). epoch:upstream-revision; each part is compared as
alternating non-digit / digit runs; in non-digit runs '~' sorts before
everything (even the end of the string), letters sort before non-letters.

rpm: rpmvercmp() from rpmio/rpmvercmp.c. Segments of digits or letters are
compared, separators are ignored, '~' sorts before everything, '^' sorts
after the end of the string but before any other segment, numeric segments
beat alphabetic ones.
"""

from __future__ import annotations

import re


# ------------------------------------------------------------------- dpkg

def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) else 0
            bc = _dpkg_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def split_dpkg(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e else 0
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, ""
    return epoch, upstream, revision


def dpkg_compare(a: str, b: str) -> int:
    """-1, 0 or 1, like `dpkg --compare-versions a lt|eq|gt b`."""
    ea, ua, ra = split_dpkg(a)
    eb, ub, rb = split_dpkg(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


# -------------------------------------------------------------------- rpm

_RPM_SEG = re.compile(r"(\d+|[A-Za-z]+|~|\^)")


def rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    while True:
        # skip separators (anything that is not alnum, ~ or ^)
        while i < len(a) and not (a[i].isalnum() or a[i] in "~^"):
            i += 1
        while j < len(b) and not (b[j].isalnum() or b[j] in "~^"):
            j += 1
        # tilde: sorts before everything, including end of string
        if (i < len(a) and a[i] == "~") or (j < len(b) and b[j] == "~"):
            if not (i < len(a) and a[i] == "~"):
                return 1
            if not (j < len(b) and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue
        # caret: after end of string, before anything else
        if (i < len(a) and a[i] == "^") or (j < len(b) and b[j] == "^"):
            if i >= len(a):
                return -1
            if j >= len(b):
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if i >= len(a) or j >= len(b):
            break
        if a[i].isdigit():
            m = re.match(r"\d+", a[i:])
            n = re.match(r"\d+", b[j:])
            if not n:
                return 1  # numeric beats alpha
            sa, sb = m.group(0).lstrip("0"), n.group(0).lstrip("0")
            if len(sa) != len(sb):
                return -1 if len(sa) < len(sb) else 1
            if sa != sb:
                return -1 if sa < sb else 1
            i += len(m.group(0))
            j += len(n.group(0))
        else:
            m = re.match(r"[A-Za-z]+", a[i:])
            n = re.match(r"[A-Za-z]+", b[j:])
            if not n:
                return -1  # alpha loses to numeric
            if m.group(0) != n.group(0):
                return -1 if m.group(0) < n.group(0) else 1
            i += len(m.group(0))
            j += len(n.group(0))
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def split_evr(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e else 0
    ver, _, rel = v.partition("-")
    return epoch, ver, rel


def rpm_compare(a: str, b: str) -> int:
    """Compare [epoch:]version[-release] strings the way rpm does."""
    ea, va, ra = split_evr(a)
    eb, vb, rb = split_evr(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = rpmvercmp(va, vb)
    if c or not (ra and rb):
        return c
    return rpmvercmp(ra, rb)
