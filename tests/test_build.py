"""End-to-end join on a tiny synthetic snapshot of every source (no network)."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from patchlag import build as B
from patchlag import launchpad, report, snapshot
from patchlag.model import Date

from .synthetic import write_raw


class TestBuild(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.root = Path(self.tmp.name)
        write_raw(root)
        # Upload-date lookups the real build would make over the network.
        seen = {("linux", "6.1.120-1"): (Date(2024, 12, 1), "security")}
        p1 = mock.patch.object(snapshot, "first_seen", lambda want, network=True: {w: seen.get(w) for w in want})
        lp = {("openssl", "3.0.13-0ubuntu3.4"): (Date(2025, 1, 18), "published")}
        p2 = mock.patch.object(launchpad, "published", lambda want, network=True: {w: lp.get(w) for w in want})
        for p in (p1, p2):
            p.start()
            self.addCleanup(p.stop)
        self.obs, self.as_of, self.diag = B.build(root, network=False, log=lambda m: None)
        self.by = {(o.cve, o.release, o.package): o for o in self.obs}

    def tearDown(self):
        self.tmp.cleanup()

    def test_dsa_before_nvd_counts_as_day_zero(self):
        # DSA one day before the NVD timestamp: an embargoed, coordinated fix.
        o = self.by[("CVE-2025-1000", "debian:12", "openssl")]
        self.assertEqual((o.status, o.advisory), ("fixed", "DSA-5900-1"))
        self.assertEqual(o.duration(self.as_of), (0, True))

    def test_archive_date_beats_later_usn(self):
        # The package reached -security on the 18th; the USN came out on the 21st.
        o = self.by[("CVE-2025-1000", "ubuntu:24.04", "openssl")]
        self.assertEqual((o.status, o.fixed, o.advisory, o.date_source), ("fixed", Date(2025, 1, 18), "USN-7200-1", "archive"))
        self.assertEqual(o.duration(self.as_of), (11, True))

    def test_rhel_main_stream_only(self):
        o = self.by[("CVE-2025-1000", "rhel:9", "openssl")]
        self.assertEqual((o.fixed, o.advisory, o.fixed_version), (Date(2025, 1, 15), "RHSA-2025:100", "1:3.0.7-29.el9_5"))
        self.assertEqual(self.by[("CVE-2025-1000", "rhel:8", "openssl")].status, "open")

    def test_not_affected_and_too_old_are_dropped(self):
        self.assertNotIn(("CVE-2025-1000", "debian:13", "openssl"), self.by)
        self.assertFalse(any(o.cve == "CVE-2020-9999" for o in self.obs))

    def test_open_is_censored_at_snapshot(self):
        o = self.by[("CVE-2025-2000", "debian:12", "roundcube")]
        self.assertEqual(o.status, "open")
        self.assertEqual(o.duration(self.as_of), ((self.as_of - Date(2025, 2, 1)).days, False))

    def test_untriaged_ubuntu_entries_are_dropped(self):
        self.assertEqual(self.by[("CVE-2025-1000", "ubuntu:22.04", "openssl")].status, "open")
        self.assertNotIn(("CVE-2025-1000", "ubuntu:22.04", "openssl3-compat"), self.by)
        self.assertEqual(self.by[("CVE-2025-1000", "ubuntu:22.04", "openssl")].state, "needed")
        # A CVE Canonical's tracker has no file for is untriaged, not "open".
        self.assertFalse(any(o.cve == "CVE-2025-4000" for o in self.obs))
        self.assertEqual(self.diag["ubuntu_untriaged_or_not_affected"], 2)

    def test_withdrawn_records_are_ignored(self):
        self.assertFalse(any(o.cve == "CVE-2025-5000" for o in self.obs))

    def test_pro_track_is_separate(self):
        o = self.by[("CVE-2025-2000", "ubuntu:24.04:pro", "roundcube")]
        self.assertEqual((o.status, o.advisory), ("fixed", "USN-7300-1"))
        self.assertNotIn(("CVE-2025-2000", "ubuntu:24.04", "roundcube"), self.by)

    def test_kernel_cohort(self):
        pre = self.by[("CVE-2025-3001", "debian:12", "linux")]
        self.assertEqual(pre.status, "pre")                      # uploaded two months before the CVE
        self.assertNotIn(("CVE-2025-3000", "debian:13", "linux"), self.by)  # published before trixie existed
        dsa = self.by[("CVE-2025-3000", "debian:12", "linux")]
        self.assertEqual((dsa.status, dsa.duration(self.as_of)), ("fixed", (10, True)))
        ub = self.by[("CVE-2025-3000", "ubuntu:24.04", "linux")]
        self.assertEqual(ub.status, "open")
        self.assertNotIn(("CVE-2025-3000", "ubuntu:24.04", "linux-aws"), self.by)  # flavours not followed

    def test_summary(self):
        s = report.summarize(self.obs, self.as_of)
        self.assertEqual(s["kev"]["ubuntu:24.04"]["n"], 1)
        self.assertEqual(s["kev"]["ubuntu:24.04"]["median"], 11)  # one exposure, fully observed
        self.assertEqual(s["kernel"]["debian:12"]["pre_disclosure"], 1)
        self.assertEqual(s["kernel"]["debian:12"]["n"], 1)
        self.assertEqual(s["kev_listing_gap"]["ubuntu:24.04"], {"n": 1, "unfixed_at_listing": 1})
        rows = {(r["cve"], r["release"]) for r in s["still_open_kev"]}
        self.assertEqual(rows, {("CVE-2025-2000", "debian:12"), ("CVE-2025-1000", "rhel:8"),
                                ("CVE-2025-1000", "ubuntu:22.04")})


if __name__ == "__main__":
    unittest.main()
