"""The data feed, from tiny copies of the git repositories it reads."""

import json
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from patchlag import cna, feed, ubuntu_cve
from patchlag.check import debian_key
from patchlag.model import Date, Observation

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def repo(path: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text)
    git = ["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    for cmd in (["git", "init", "-q", str(path)], [*git, "add", "."], [*git, "commit", "-qm", "x"]):
        subprocess.run(cmd, check=True)


def record(title, files, score=None):
    c = {"title": title, "affected": [{"programFiles": files}, {"programFiles": files}]}
    if score:
        c["affected"][1].update(defaultStatus="affected", versions=[
            {"version": "6.2", "status": "affected"}, {"version": "0", "lessThan": "6.2", "status": "unaffected", "versionType": "semver"},
            {"version": "6.12.9", "lessThanOrEqual": "*", "status": "unaffected", "versionType": "original_commit_for_fix"}])
    if score:
        c["metrics"] = [{"cvssV3_1": {"baseScore": score, "vectorString": NET}}]
    return json.dumps({"containers": {"cna": c}})


class TestFeed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = cls.root = Path(cls.tmp.name)
        repo(root / "vulns", {
            "cve/published/2026/CVE-2026-1.json": record("tcp: a <bad> & big hole", ["net/ipv4/tcp.c"], 9.8),
            "cve/published/2026/CVE-2026-2.json": record("small", ["net/ipv4/tcp.c", "include/net/tcp.h"]),
            "cve/published/2026/CVE-2026-3.json": record("shared", ["include/net/tcp.h"]),
            "cve/published/2026/CVE-2026-1.sha1": "abc",
            "cve/rejected/2026/CVE-2026-9.json": record("rejected", ["mm/x.c"])})
        repo(root / "uct", {
            "active/CVE-2026-1": "noble_linux: needed\nnoble_linux-aws: released (6.8.0-1021.25)\nnoble_curl: needed\n"
                                 "noble_linux-never: DNE\nnoble_linux-gone: ignored (end of life)\n",
            "active/CVE-2026-2": "noble_linux: pending (6.8.0-164.164)\nnoble_linux-aws: needs-triage\nnoble_linux-gcp: pending (6.8.0-1.1i1)\njammy_linux: not-affected\n",
            "retired/CVE-2026-3": "noble_linux-gcp: released (6.8.0-1.1~22.04.1 typed by hand)\nnoble_linux: released (6.8.0-150.150)\n",
            "active/CVE-2020-1": "noble_linux: released (6.8.0-1.1)\n"})
        (root / "makefiles").mkdir()
        (root / "makefiles" / "v1.json").write_text(json.dumps(
            {"Kbuild": "obj-$(CONFIG_NET) += net/\n", "net/Makefile": "obj-$(CONFIG_INET) += ipv4/\n", "net/ipv4/Makefile": "obj-y := tcp.o\n"}))
        import zipfile
        with zipfile.ZipFile(root / "Linux.zip", "w") as z:
            z.writestr("CVE-2026-1.json", json.dumps({"id": "CVE-2026-1", "affected": [{"ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "6.2.0"}, {"fixed": "6.12.9"}]}]}]}))
        cls.records = cna.records(root)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_records(self):
        self.assertEqual(set(self.records), {"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"})
        self.assertEqual(self.records["CVE-2026-1"], {"title": "tcp: a <bad> & big hole", "files": ["net/ipv4/tcp.c"],
                                                      "ranges": [((6, 2, 0), (6, 12, 9))], "score": 9.8, "vector": NET.split("/", 1)[1]})

    def test_ubuntu_packages(self):
        got = feed.ubuntu_kernels(self.root, set(self.records))
        self.assertEqual(got, {
            ("24.04", "linux"): {"CVE-2026-1": "!needed", "CVE-2026-2": "!pending 6.8.0-164.164", "CVE-2026-3": "6.8.0-150.150"},
            ("24.04", "linux-aws"): {"CVE-2026-1": "6.8.0-1021.25", "CVE-2026-2": "!needs-triage"},
            ("24.04", "linux-gcp"): {"CVE-2026-2": "!pending 6.8.0-1.1", "CVE-2026-3": "6.8.0-1.1~22.04.1"}})

    def test_tracker_reader_raises_when_the_clone_is_missing(self):
        with self.assertRaises(RuntimeError):
            list(ubuntu_cve.kernel_entries(self.root / "nowhere", {"needed"}))

    def test_table_behind_and_rss(self):
        pub = {c: Date(2026, 12, 1) for c in self.records}
        fixes = {"CVE-2026-1": [["fedora:44", "2026-11-28"], ["debian:13", "2026-12-04"]], "CVE-2026-2": [["ubuntu:24.04", "2026-12-02"]]}
        t = feed.kernel_table(self.root, self.records, pub, {"CVE-2026-3": {"added": Date(2026, 12, 20)}}, fixes)
        one = t["cves"]["CVE-2026-1"]
        self.assertEqual(t["places"][one["w"][0]], ["tcp", ["CONFIG_NET", "CONFIG_INET"]])
        self.assertEqual((one["r"], one["s"]), ([["6.2.0", "6.12.9"]], 9.8))
        self.assertEqual((t["cves"]["CVE-2026-2"]["h"], "core" in t["cves"]["CVE-2026-2"]), (1, False))
        self.assertEqual((t["cves"]["CVE-2026-3"]["core"], t["cves"]["CVE-2026-3"]["k"]), (1, "2026-12-20"))
        status = feed.ubuntu_kernels(self.root, set(self.records))[("24.04", "linux")]
        rows = feed.behind("ubuntu:24.04", status, t, fixes, Date(2026, 12, 24))
        self.assertEqual([(r["cve"], r["days_behind"], r["state"]) for r in rows], [("CVE-2026-1", 23, "needed")])
        doc = ET.fromstring(feed.rss("ubuntu:24.04", rows, Date(2026, 12, 24)))
        self.assertEqual(doc.find("channel/item/title").text, "CVE-2026-1: tcp: a <bad> & big hole")
        self.assertIn("Fixed in Fedora 44 on 2026-11-28", doc.find("channel/item/description").text)

    def test_version_ranges(self):
        sem = lambda v, st, **k: {"version": v, "status": st, "versionType": "semver", **k}
        block = {"defaultStatus": "affected", "versions": [
            {"version": "abc", "lessThan": "def", "status": "affected", "versionType": "git"}, {"version": "5.10", "status": "affected"},
            sem("0", "unaffected", lessThan="5.10"), sem("5.15.9", "unaffected", lessThanOrEqual="5.15.*"),
            sem("6.12.5", "unaffected", lessThanOrEqual="6.12.*")]}
        fixed = {"version": "6.13", "status": "unaffected", "lessThanOrEqual": "*", "versionType": "original_commit_for_fix"}
        listed = {"defaultStatus": "unaffected", "versions": [sem("5.4.7", "affected", lessThan="5.4.20")]}
        early = [((5, 10, 0), (5, 15, 9)), ((5, 16, 0), (6, 12, 5))]
        self.assertEqual(cna.version_ranges([block]), early + [((6, 13, 0), None)])  # mainline not fixed yet
        block["versions"].append(fixed)
        self.assertEqual(cna.version_ranges([block, listed]), [((5, 4, 7), (5, 4, 20))] + early)
        # A fix in a series older than the bug's mainline version must not hide the mainline range.
        block["versions"] = [sem("0", "unaffected", lessThan="6.19"), sem("6.12.122", "unaffected", lessThanOrEqual="6.12.*"),
                             {**fixed, "version": "7.1"}]
        self.assertEqual(cna.version_ranges([block]), [((6, 19, 0), (7, 1, 0))])

    def test_newer_series_on_an_older_debian(self):
        doc = {"linux": {}, "linux-6.12": {}}
        st = lambda fixed: {"status": "resolved", "fixed_version": fixed} if fixed else {"status": "open"}
        doc["linux"]["CVE-2026-1"] = {"releases": {"bookworm": st("6.1.9-1"), "trixie": st("6.12.5-1")}}
        doc["linux"]["CVE-2026-2"] = {"releases": {"bookworm": st("6.1.9-1"), "trixie": st("")}}
        doc["linux"]["CVE-2026-3"] = {"releases": {"bookworm": st(""), "trixie": st("6.12.7-1")}}
        doc["linux-6.12"]["CVE-2026-1"] = {"releases": {"bookworm": st("6.12.5-1~deb12u1")}}
        (self.root / "debian_tracker.json").write_text(json.dumps(doc))
        got = feed.debian_kernels(self.root, set(self.records))[("12", "linux-6.12")]
        self.assertEqual(got, {"CVE-2026-1": "6.12.5-1~deb12u1", "CVE-2026-2": "!open", "CVE-2026-3": "6.12.7-1~"})
        self.assertLess(debian_key("6.12.7-1~"), debian_key("6.12.7-1~deb12u1"))
        self.assertGreater(debian_key("6.12.7-1~"), debian_key("6.12.5-1~deb12u1"))

    def test_a_shipped_pending_fix_gets_the_published_version(self):
        systems = {("ubuntu", "22.04", "linux"): {"CVE-1": "!pending 5.15.0-217.227", "CVE-2": "!needed", "CVE-3": "!pending 5.15.0-218.228"}}
        o = lambda cve, st, v: Observation("kernel", cve, "ubuntu:22.04", "linux", Date(2026, 12, 1), st, fixed_version=v)
        feed.ship_pending(systems, [o("CVE-1", "fixed", "5.15.0-217.227"), o("CVE-2", "open", ""), o("CVE-3", "open", "")])
        self.assertEqual(systems["ubuntu", "22.04", "linux"],
                         {"CVE-1": "5.15.0-217.227", "CVE-2": "!needed", "CVE-3": "!pending 5.15.0-218.228"})

    def test_first_fixes(self):
        o = lambda rel, d, st: Observation("kernel", "CVE-2026-1", rel, "linux", Date(2026, 12, 1), st, fixed=d)
        self.assertEqual(feed.first_fixes([o("debian:13", Date(2026, 12, 4), "fixed"), o("fedora:44", Date(2026, 11, 28), "pre"),
                                           o("ubuntu:24.04", None, "open")]),
                         {"CVE-2026-1": [["fedora:44", "2026-11-28"], ["debian:13", "2026-12-04"]]})


if __name__ == "__main__":
    unittest.main()
