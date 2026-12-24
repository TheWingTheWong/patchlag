"""patchlag check: one invented machine against a small invented feed."""

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from patchlag import check as C

FACTS = {
    "system": "Linux", "release": "6.8.0-155-generic", "version": "#155-Ubuntu SMP", "machine": "x86_64",
    "os": {"ID": "ubuntu", "ID_LIKE": "debian", "VERSION_ID": "24.04", "PRETTY_NAME": "Ubuntu 24.04 LTS"},
    "signature": "Ubuntu 6.8.0-155.155-generic 6.8.12", "package": "linux",
    "config": {"CONFIG_NET": "y", "CONFIG_EXT4_FS": "y", "CONFIG_BTRFS_FS": "y", "CONFIG_ICE": "m", "CONFIG_IGB": "m",
               "CONFIG_USB_NET": "m", "CONFIG_AHCI": "y", "CONFIG_NVME": "y"},
    "loaded": ["ice"], "builtin": ["ext4", "btrfs", "ahci", "nvme"], "on_disk": ["ice", "igb"],
    "drivers": {"ahci": False, "nvme": True, "ice": True},
    "filesystems": ["ext4", "proc"], "known_filesystems": ["btrfs", "ext4", "proc"], "container": False,
}
PLACES = [["ice", ["CONFIG_NET", "CONFIG_ICE"]], ["igb", ["CONFIG_NET", "CONFIG_IGB"]], ["tcp", ["CONFIG_NET"]],
          ["ext4", ["CONFIG_EXT4_FS"]], ["btrfs", ["CONFIG_BTRFS_FS"]], ["ahci", ["CONFIG_AHCI"]], ["nvme", ["CONFIG_NVME"]],
          ["usbnet", ["CONFIG_USB_NET"]], ["wifi", ["CONFIG_WLAN"]], ["svm", ["ARCH_arm64"]]]
WANT = [C.RUNNING, C.DORMANT, C.RUNNING, C.RUNNING, C.DORMANT, C.DORMANT, C.RUNNING, C.ABSENT, C.ABSENT, C.ABSENT]
NET = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
KERNEL = {"as_of": "2026-12-24", "labels": {"fedora:44": "Fedora 44"}, "places": PLACES, "cves": {
    "CVE-1": {"t": "tcp hole", "s": 9.8, "v": NET, "w": [2], "f": [["fedora:44", "2026-12-01"]], "r": [["6.1.0", "6.8.20"]]},
    "CVE-2": {"t": "igb hole", "s": 7.8, "v": "AV:L/PR:L", "w": [1], "r": [["6.8.13", ""]]},
    "CVE-3": {"t": "shared", "core": 1},
    "CVE-4": {"t": "already fixed", "s": 9.9, "v": NET, "w": [2], "r": [["6.8.0", "6.8.12"]]},
    "CVE-5": {"t": "wifi", "s": 8.0, "v": "AV:A/PR:N", "w": [8]},
    "CVE-6": {"t": "wifi and a header", "s": 8.0, "v": "AV:A/PR:N", "w": [8], "h": 1},
    "CVE-7": {"t": "exploited", "k": "2026-12-20", "w": [0, 8]},
    "CVE-8": {"t": "in this build already", "w": [2]}}}
STATUS = {"cves": {"CVE-1": "!needed", "CVE-2": "!pending 6.8.0-170.170", "CVE-3": "6.8.0-163.163", "CVE-4": "6.8.0-155.155",
                   "CVE-5": "!needed", "CVE-6": "!needed", "CVE-7": "6.8.0-160.160", "CVE-8": "!pending 6.8.0-150.150",
                   "CVE-999": "!needed"}}
INDEX = {"as_of": "2026-12-24", "systems": {"ubuntu-24.04": ["linux", "linux-aws", "linux-hwe-7.0"],
                                            "debian-12": ["linux", "linux-6.12"], "debian-13": ["linux"]}}


def facts(**kw):
    f = copy.deepcopy(FACTS)
    osr = kw.pop("os", None)
    f.update(kw)
    if osr:
        f["os"] = dict(zip(("ID", "VERSION_ID", "PRETTY_NAME"), osr), ID_LIKE="")
    return f


class TestVersions(unittest.TestCase):
    def test_dpkg_order(self):
        for lo, hi in (("6.8.0-9.9", "6.8.0-10.10"), ("6.8.0-155.155", "6.8.0-163.163"), ("6.1.0~rc1-1", "6.1.0-1"),
                       ("6.12.9-1", "6.12.41-1"), ("6.12.41-1", "6.12.41-1+deb13u1"), ("6.8.0-60.63~22.04.1", "6.8.0-60.63")):
            self.assertLess(C.debian_key(lo), C.debian_key(hi), (lo, hi))
        self.assertEqual(C.debian_key("6.1.195-1"), C.debian_key("6.1.195-1"))


class TestIdentify(unittest.TestCase):
    def test_ubuntu_main_cloud_and_hwe(self):
        t = C.identify(facts(), INDEX)
        self.assertEqual((t["kind"], t["system"], t["package"], t["version"]), ("list", "ubuntu-24.04", "linux", "6.8.0-155.155"))
        t = C.identify(facts(signature="Ubuntu 6.8.0-1021.25-aws 6.8.12", package="linux-aws"), INDEX)
        self.assertEqual((t["package"], t["version"]), ("linux-aws", "6.8.0-1021.25"))
        t = C.identify(facts(signature="Ubuntu 6.8.0-1021.25-aws 6.8.12", package=""), INDEX)  # no dpkg: go by the flavour
        self.assertEqual(t["package"], "linux-aws")
        t = C.identify(facts(signature="Ubuntu 7.0.0-41.41~24.04.1-generic 7.0.9", package="linux-hwe-7.0"), INDEX)
        self.assertEqual((t["package"], t["version"]), ("linux-hwe-7.0", "7.0.0-41.41~24.04.1"))

    def test_unknown_ubuntu_kernel_is_refused_not_guessed(self):
        with self.assertRaises(C.Unsupported):
            C.identify(facts(signature="Ubuntu 6.8.0-1.1-custom 6.8.12", package="linux-custom"), INDEX)

    def test_debian(self):
        deb = facts(signature="", package="", os=("debian", "13", "Debian 13"), release="6.12.122+deb13-amd64",
                    version="#1 SMP PREEMPT_DYNAMIC Debian 6.12.122-1 (2026-12-15)")
        t = C.identify(deb, INDEX)
        self.assertEqual((t["system"], t["package"], t["version"]), ("debian-13", "linux", "6.12.122-1"))
        deb["version"] = "#1 SMP Debian 7.2.9-1~bpo13+1 (2026-10-20)"  # backports: judged by version
        deb["release"] = "7.2.9+deb13-amd64"
        self.assertEqual(C.identify(deb, INDEX)["kind"], "upstream")

    def test_upstream_kernels(self):
        t = C.identify(facts(signature="", os=("fedora", "44", "Fedora 44"), release="7.3.10-200.fc44.x86_64"), INDEX)
        self.assertEqual((t["kind"], t["version"]), ("upstream", "7.3.10"))

    def test_backporting_distros_are_refused(self):
        for ident, rel in (("almalinux", "5.14.0-611.5.1.el9_7.x86_64"), ("amzn", "6.1.150-174.273.amzn2023.x86_64"),
                           ("sles", "6.4.0-150600.23.25-default")):
            with self.assertRaises(C.Unsupported):
                C.identify(facts(signature="", os=(ident, "9", ident), release=rel), INDEX)
        with self.assertRaises(C.Unsupported):
            C.identify({"system": "Darwin"}, INDEX)


class TestAssess(unittest.TestCase):
    def test_where_code_is(self):
        self.assertEqual(C.judge_places(PLACES, FACTS), WANT)

    def test_always_built_code_is_running(self):
        self.assertEqual(C.judge_places([["filemap", []]], FACTS), [C.RUNNING])  # mm/filemap.c has no option

    def test_module_option_that_builds_into_the_kernel(self):
        f = facts(config={**FACTS["config"], "CONFIG_HYPERV": "m"})  # hv_common.o is built in even so
        self.assertEqual(C.judge_places([["hv_common", ["+CONFIG_HYPERV"]], ["hv_vmbus", ["CONFIG_HYPERV"]]], f), [C.RUNNING, C.ABSENT])

    def test_renamed_option_is_not_read_as_off(self):
        new = [["ras", ["CONFIG_NET", "CONFIG_NEW_NAME"]], ["igb", ["CONFIG_NET", "CONFIG_NEW_NAME"]]]
        self.assertEqual(C.judge_places(new, FACTS), [C.ABSENT, C.ABSENT])
        self.assertEqual(C.judge_places(new, FACTS, {"CONFIG_NEW_NAME": ["6.12", ""]}), [C.RUNNING, C.DORMANT])
        self.assertEqual(C.judge_places(new, FACTS, {"CONFIG_NEW_NAME": ["6.6", ""]}), [C.ABSENT, C.ABSENT])
        self.assertEqual(C.judge_places(new, FACTS, {"CONFIG_NEW_NAME": ["", "6.6"]}), [C.RUNNING, C.DORMANT])

    def test_without_build_options_nothing_is_called_absent_for_lack_of_one(self):
        got = C.judge_places(PLACES, facts(config={}))
        self.assertEqual(got[2], C.RUNNING)
        self.assertNotEqual(got[7], C.ABSENT)

    def test_list_mode(self):
        res = C.assess(FACTS, C.identify(FACTS, INDEX), KERNEL, STATUS)
        got = {r["cve"]: (r["where"], r["fixed_in"]) for r in res["cves"]}
        self.assertEqual(got, {"CVE-1": (C.RUNNING, ""), "CVE-2": (C.DORMANT, ""), "CVE-3": (C.RUNNING, "6.8.0-163.163"),
                               "CVE-5": (C.ABSENT, ""), "CVE-6": (C.DORMANT, ""), "CVE-7": (C.RUNNING, "6.8.0-160.160")})
        self.assertEqual(res["counts"], {"open": 6, "running": 3, "dormant": 2, "absent": 1})
        self.assertEqual(res["cves"][0]["cve"], "CVE-7")  # exploited comes first

    def test_upstream_mode(self):
        f = facts(signature="", os=("arch", "", "Arch Linux"), release="6.8.12-arch1-1")
        res = C.assess(f, C.identify(f, INDEX), KERNEL, None)
        self.assertEqual({r["cve"]: r["fixed_in"] for r in res["cves"]}, {"CVE-1": "6.8.20"})

    def test_command(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "ubuntu-24.04").mkdir()
            for name, doc in (("index.json", INDEX), ("kernel.json", KERNEL), ("ubuntu-24.04/linux.json", STATUS), ("facts.json", FACTS)):
                (d / name).write_text(json.dumps(doc))

            def run(*args):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    code = C.main(["--feed", str(d), "--facts", str(d / "facts.json"), *args])
                return code, " ".join(out.getvalue().split()) if "--json" not in args and "--prometheus" not in args else out.getvalue()
            code, out = run()
            self.assertEqual(code, 0)
            self.assertIn("Update and reboot fixes 2 of the running ones, 1 severe (needs kernel 6.8.0-163.163)", out)
            self.assertIn("over the network, no login", out)
            self.assertIn("already fixed by Fedora 44 (first on 2026-12-01)", out)
            self.assertEqual(run("--fail-on", "exploited")[0], 2)
            self.assertIn('patchlag_kernel_cves{set="running_severe"} 2', run("--prometheus")[1])
            self.assertEqual(json.loads(run("--json")[1])["counts"]["open"], 6)
            (d / "index.json").unlink()
            self.assertEqual(run()[0], 1)


if __name__ == "__main__":
    unittest.main()
