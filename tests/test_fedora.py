"""Fedora: exposure worked out from shipped kernel versions and CVE version ranges."""

import unittest
from unittest import mock

from patchlag import distros, fedora as F, upstream_kernel as K
from patchlag.context import Context
from patchlag.distros import fedora as adapter
from patchlag.model import Date

BUILDS = {
    "7.0.1-300.fc44": ["2026-04-01", "FEDORA-A"],   # superseded before release day
    "7.0.4-300.fc44": ["2026-04-20", "FEDORA-B"],   # what release day shipped
    "7.0.6-200.fc44": ["2026-05-10", "FEDORA-C"],
    "7.0.5-200.fc44": ["2026-05-12", "FEDORA-LATE"],  # older kernel pushed later: nobody downgrades
    "7.1.2-200.fc44": ["2026-06-01", "FEDORA-D"],
    "7.1.3-200.fc44": ["2026-06-20", "FEDORA-E"],
}
GA, AS_OF = Date(2026, 4, 28), Date(2026, 7, 1)


class TestFedora(unittest.TestCase):
    def setUp(self):
        self.tl = K.timeline(BUILDS, GA, AS_OF)

    def exposure(self, day, ranges):
        st, k = K.exposure(self.tl, day, ranges)
        return st, k and k[3]

    def test_version_order_is_numeric(self):
        self.assertEqual(K.parse_version("7.2.10-200.fc44"), (7, 2, 10))
        self.assertLess(K.parse_version("7.2.9-200.fc44"), K.parse_version("7.2.10-200.fc44"))
        self.assertEqual(K.parse_version("6.19"), (6, 19, 0))
        self.assertEqual(K.parse_version("0"), (0, 0, 0))

    def test_timeline_starts_at_release_and_never_goes_back(self):
        self.assertEqual([k[3] for k in self.tl], ["FEDORA-B", "FEDORA-C", "FEDORA-D", "FEDORA-E"])

    def test_timeline_stops_at_the_snapshot_date(self):
        self.assertEqual(K.timeline(BUILDS, GA, Date(2026, 6, 10))[-1][3], "FEDORA-D")

    def test_fixed_by_the_first_unaffected_kernel(self):
        self.assertEqual(self.exposure(Date(2026, 5, 1), [((6, 0, 0), (7, 0, 5))]), ("fixed", "FEDORA-C"))

    def test_fix_on_another_branch_does_not_count(self):
        # Fixed in 7.0.5 but the 7.1 series only got it in 7.1.3: moving to 7.1.2 reopens it.
        rg = [((6, 0, 0), (7, 0, 5)), ((7, 1, 0), (7, 1, 3))]
        self.assertEqual(self.exposure(Date(2026, 6, 5), rg), ("fixed", "FEDORA-E"))

    def test_open_when_no_shipped_kernel_has_it(self):
        self.assertEqual(self.exposure(Date(2026, 6, 25), [((6, 0, 0), (7, 1, 4))]), ("open", None))
        self.assertEqual(self.exposure(Date(2026, 6, 25), [((6, 0, 0), None)]), ("open", None))

    def test_fixed_before_disclosure_names_the_earlier_kernel(self):
        self.assertEqual(self.exposure(Date(2026, 6, 25), [((6, 0, 0), (7, 0, 5))]), ("fixed", "FEDORA-C"))

    def test_never_affected(self):
        self.assertEqual(self.exposure(Date(2026, 6, 25), [((7, 2, 0), (7, 2, 1))]), ("never", None))
        self.assertEqual(self.exposure(Date(2026, 6, 25), []), ("never", None))

    def test_status_tables(self):
        rg = {"CVE-1": [((6, 0, 0), (7, 0, 5))], "CVE-2": [((6, 0, 0), None)],
              "CVE-3": [((9, 0, 0), None)], "CVE-4": [((6, 0, 0), None)]}
        pub = {"CVE-1": Date(2026, 5, 1), "CVE-2": Date(2026, 5, 1), "CVE-3": Date(2026, 5, 1),
               "CVE-4": Date(2026, 1, 1)}  # CVE-4 predates the release
        ctx = Context(None, {}, pub, distros.RELEASE_BY_KEY, distros.KERNEL_PACKAGES, AS_OF, published=pub)
        ctx.ranges = rg
        with mock.patch.object(F, "kernels", lambda rels, network=True: {"44": BUILDS}):
            table, adv, archive = adapter.read(ctx)
        self.assertEqual(set(table), {("CVE-1", "fedora:44", "kernel"), ("CVE-2", "fedora:44", "kernel")})
        self.assertEqual(adv[("CVE-1", "fedora:44", "kernel")], [(Date(2026, 5, 10), "FEDORA-C", "7.0.6-200.fc44")])
        self.assertEqual(table[("CVE-2", "fedora:44", "kernel")]["status"], "open")
        self.assertEqual(archive, {})  # Bodhi gives every kernel an update id

    def test_cache_only_needs_the_newest_page(self):
        def doc(*names, pages=3):
            return {"pages": pages, "updates": [{"alias": "FEDORA-" + n, "date_stable": "2026-06-20 01:00:00",
                                                 "builds": [{"nvr": f"kernel-{n}"}, {"nvr": "kernel-headers-7.1.3-1.fc44"}]}
                                                for n in names]}
        calls = []

        def page(rel, n, rows=F.PAGE):
            calls.append(n)
            return doc(f"7.1.{4 - n}-200.fc44", "7.2.0-0.rc1.fc44")
        with mock.patch.object(F, "_page", page):
            got = F._update("44", {"7.1.3-200.fc44": ["2026-06-20", "x"]})
            self.assertEqual(calls, [1])
            self.assertEqual(set(got), {"7.1.3-200.fc44"})      # no headers, no rc snapshots
            calls.clear()
            self.assertEqual(len(F._update("44", {})), 3)       # empty cache: whole history
            self.assertEqual(sorted(calls), [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
