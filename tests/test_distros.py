"""The contract every module in patchlag/distros/ has to keep. New modules are picked up on their own.

Runs each one on the synthetic snapshot in synthetic.py, with the network blocked.
"""

import re
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from patchlag import build as B
from patchlag import chart, distros, report
from patchlag.model import Date, Release
from patchlag.sources import CVE_RE

from .synthetic import write_raw

TODAY = Date.today()


def is_date(d) -> bool:
    return isinstance(d, Date) and Date(2000, 1, 1) <= d <= TODAY


def release_problems(releases: list[Release]) -> list[str]:
    out = []
    keys = [r.key for r in releases]
    colors = [r.color for r in releases if r.track == "main"]
    out += [f"release key used twice: {k}" for k in sorted({k for k in keys if keys.count(k) > 1})]
    out += [f"colour used twice: {c}" for c in sorted({c for c in colors if colors.count(c) > 1})]
    for r in releases:
        if not is_date(r.released):
            out.append(f"{r.key}: release date {r.released} is not a past date")
        if not re.fullmatch(r"[a-z][a-z0-9]*:[a-z0-9.]+(:[a-z]+)?", r.key):
            out.append(f"malformed release key {r.key!r}")
        if r.track == "main" and not re.fullmatch(r"#[0-9a-f]{6}", r.color):
            out.append(f"{r.key}: needs a colour like #2a78d6")
    return out


def table_problems(keys: set[str], status: dict, advisories: dict, archive: dict) -> list[str]:
    """What is wrong with the three tables a read() returned; keys: the module's release keys."""
    out = []

    def check_key(key):
        ok = (isinstance(key, tuple) and len(key) == 3 and all(isinstance(x, str) and x for x in key)
              and CVE_RE.match(key[0]) and key[1] in keys)
        if not ok:
            out.append(f"malformed key {key!r}")

    for key, st in status.items():
        check_key(key)
        if st.get("status") not in ("fixed", "open"):
            out.append(f"{key}: status {st.get('status')!r}")
        if not isinstance(st.get("fixed_version", ""), str) or not isinstance(st.get("state", ""), str):
            out.append(f"{key}: fixed_version and state must be strings")
    for key, rows in advisories.items():
        check_key(key)
        if not all(len(r) == 3 and is_date(r[0]) and isinstance(r[1], str) and isinstance(r[2], str) for r in rows):
            out.append(f"{key}: advisories must be (past date, id, fixed version), got {rows}")
        elif rows != sorted(rows):
            out.append(f"{key}: advisories must be oldest first")
    for key, hit in archive.items():
        if not (isinstance(key, tuple) and len(key) == 2 and all(isinstance(x, str) for x in key)):
            out.append(f"malformed archive key {key!r}")
        if hit is not None and not (len(hit) == 2 and is_date(hit[0]) and isinstance(hit[1], str)):
            out.append(f"archive {key}: must be None or (past date, kind), got {hit}")
    seen = {st.get("status") for st in status.values()}
    if "open" not in seen:
        out.append("no open row: a distro without a still-affected state cannot be measured")
    if "fixed" not in seen:
        out.append("no fixed row")
    elif not any(advisories.get(k) or archive.get((k[2], st.get("fixed_version")))
                 for k, st in status.items() if st.get("status") == "fixed"):
        out.append("no fixed row has a date")
    return out


class TestContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        write_raw(root)
        cls.tables = {}

        def spy(adapter):
            def read(ctx):
                cls.tables[adapter.NAME] = adapter.read(ctx)
                return cls.tables[adapter.NAME]
            return SimpleNamespace(NAME=adapter.NAME, LABEL=adapter.LABEL, FILES=adapter.FILES, read=read)

        def no_network(*a, **k):
            raise AssertionError("a distro module used the network although ctx.network is False")
        missing = [f"{a.NAME}: {f}" for a in distros.ADAPTERS for f in a.FILES if not (root / f).exists()]
        if missing:
            raise AssertionError(f"add a small sample to tests/synthetic.py for {', '.join(missing)}")
        with mock.patch.object(distros, "ADAPTERS", [spy(a) for a in distros.ADAPTERS]), \
                mock.patch.object(socket, "getaddrinfo", no_network), \
                mock.patch.object(socket.socket, "connect", no_network):
            cls.obs, cls.as_of, _ = B.build(root, network=False, log=lambda m: None)

    def test_modules(self):
        self.assertEqual(release_problems(distros.RELEASES), [])
        for a in distros.ADAPTERS:
            with self.subTest(a.NAME):
                self.assertEqual(a.__name__, f"patchlag.distros.{a.NAME}")
                self.assertTrue(a.LABEL and a.KERNEL and a.__doc__)
                self.assertTrue(a.RELEASES)
                self.assertEqual({r.distro for r in a.RELEASES}, {a.NAME})
                self.assertTrue(all(u.startswith("https://") for u in a.FILES.values()))

    def test_tables(self):
        for a in distros.ADAPTERS:
            with self.subTest(a.NAME):
                self.assertEqual(table_problems({r.key for r in a.RELEASES}, *self.tables[a.NAME]), [])

    def test_every_distro_reaches_the_results(self):
        s = report.summarize(self.obs, self.as_of)
        for a in distros.ADAPTERS:
            with self.subTest(a.NAME):
                mine = [o for o in self.obs if o.release.split(":")[0] == a.NAME]
                self.assertTrue(mine)
                for o in mine:
                    self.assertIn(o.status, ("fixed", "open", "pre"))
                    self.assertEqual(o.fixed is not None, o.status != "open")
                    self.assertEqual(bool(o.date_source), o.status != "open")
        self.assertEqual([r["key"] for r in s["releases"]], report.MAIN_RELEASES)
        self.assertEqual({r["key"]: r["color"] for r in s["releases"]},
                         {k: v for k, v in chart.COLOR.items() if v})
        self.assertLessEqual(set(report.MAIN_RELEASES), set(s["labels"]))


class TestTheChecksThemselves(unittest.TestCase):
    """A check that never fails proves nothing: feed each one something wrong."""

    KEY = ("CVE-2026-0001", "toy:1", "linux")
    DAY = Date(2026, 1, 2)

    def problems(self, status=None, advisories=None, archive=None):
        good = {self.KEY: {"status": "fixed", "fixed_version": "1"},
                ("CVE-2026-0002", "toy:1", "linux"): {"status": "open"}}
        return table_problems({"toy:1"}, good if status is None else status,
                              {self.KEY: [(self.DAY, "A-1", "1")]} if advisories is None else advisories, archive or {})

    def test_tables(self):
        self.assertEqual(self.problems(), [])
        self.assertEqual(self.problems(advisories={}, archive={("linux", "1"): (self.DAY, "published")}), [])
        fixed, still_open = {"status": "fixed", "fixed_version": "1"}, {"status": "open"}
        for want, args in {
            "no open row": {"status": {self.KEY: fixed}},
            "no fixed row": {"status": {self.KEY: still_open}},
            "no fixed row has a date": {"advisories": {}},
            "status 'needed'": {"status": {self.KEY: {"status": "needed"}}},
            "malformed key ('cve-1'": {"status": {("cve-1", "toy:1", "linux"): still_open}},
            "malformed key ('CVE-2026-0001', 'toy:2'": {"status": {("CVE-2026-0001", "toy:2", "linux"): still_open}},
            "past date, id": {"advisories": {self.KEY: [(Date(2999, 1, 1), "A-1", "1")]}},
            "oldest first": {"advisories": {self.KEY: [(self.DAY, "A-1", "1"), (Date(2026, 1, 1), "A-0", "1")]}},
            "None or (past date": {"archive": {("linux", "1"): ("2026-01-02", "published")}},
        }.items():
            with self.subTest(want):
                self.assertTrue(any(want in p for p in self.problems(**args)), self.problems(**args))

    def test_releases(self):
        ok = Release("toy", "1", self.DAY, color="#000001")
        self.assertEqual(release_problems([ok]), [])
        self.assertIn("twice: toy:1", release_problems([ok, ok])[0])
        self.assertIn("needs a colour", release_problems([Release("toy", "1", self.DAY)])[0])
        self.assertIn("not a past date", release_problems([Release("toy", "1", Date(2999, 1, 1), color="#000001")])[0])


if __name__ == "__main__":
    unittest.main()
