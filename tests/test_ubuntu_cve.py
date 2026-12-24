"""Reading Canonical's tracker from a git clone, and fixes it has not caught up with."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from patchlag import ubuntu_cve as U
from patchlag.model import Date

KERNELS = [(Date(2026, 10, 12), "6.8.0-147.147"), (Date(2026, 11, 6), "6.8.0-149.149"),
           (Date(2026, 11, 19), "6.8.0-151.151")]


class TestTracker(unittest.TestCase):
    def test_pending_fix_that_already_shipped(self):
        # Real case: on 2026-11-09 the tracker still said pending for a kernel out since the 6th. The
        # version it named was never published itself; the next one up carried the fix.
        self.assertEqual(U.shipped_pending(["pending", "6.8.0-148.148"], KERNELS), (Date(2026, 11, 6), "6.8.0-149.149"))
        self.assertEqual(U.shipped_pending(["pending", "6.8.0-149.149"], KERNELS), (Date(2026, 11, 6), "6.8.0-149.149"))

    def test_typo_in_the_tracker_version(self):
        k = [(Date(2026, 12, 22), "5.15.0-217.227")]
        self.assertEqual(U.shipped_pending(["pending", "5.15.0-217.227i1"], k), k[0])

    def test_not_shipped_yet(self):
        for entry in (["pending", "6.8.0-164.164"], ["pending", ""], ["needed", ""], ["needed", "6.8.0-147.147"], None):
            self.assertIsNone(U.shipped_pending(entry, KERNELS), entry)

    def test_reads_files_from_the_clone(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d) / "uct"
            (repo / "active").mkdir(parents=True)
            (repo / "retired").mkdir()
            (repo / "active" / "CVE-2026-1").write_text("Candidate: CVE-2026-1\nnoble_linux: pending (6.8.0-1.1)\nnoble_curl: DNE\n")
            (repo / "retired" / "CVE-2026-2").write_text("jammy_linux: released (5.15.0-1.1)\n")
            git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com"]
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run([*git, "add", "."], check=True)
            subprocess.run([*git, "commit", "-qm", "x"], check=True)
            got = U.statuses({"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"}, Path(d))
        self.assertEqual(got["CVE-2026-1"], {"24.04": {"linux": ["pending", "6.8.0-1.1"], "curl": ["DNE", ""]}})
        self.assertEqual(got["CVE-2026-2"], {"22.04": {"linux": ["released", "5.15.0-1.1"]}})
        self.assertEqual(got["CVE-2026-3"], {})


if __name__ == "__main__":
    unittest.main()
