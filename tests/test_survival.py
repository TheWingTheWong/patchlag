import random
import unittest

from patchlag.survival import kaplan_meier, logrank

# Freireich et al. (1963) 6-MP leukaemia remission data, the textbook KM example
# (Kleinbaum & Klein, "Survival Analysis", ch. 2). False = censored.
MP6 = [(6, True), (6, True), (6, True), (6, False), (7, True), (9, False), (10, True), (10, False),
       (11, False), (13, True), (16, True), (17, False), (19, False), (20, False), (22, True),
       (23, True), (25, False), (32, False), (32, False), (34, False), (35, False)]
PLACEBO = [(t, True) for t in [1, 1, 2, 2, 3, 4, 4, 5, 5, 8, 8, 8, 8, 11, 11, 12, 12, 15, 17, 22, 23]]


class TestKaplanMeier(unittest.TestCase):
    def test_textbook_values(self):
        km = kaplan_meier([t for t, _ in MP6], [e for _, e in MP6])
        want = {6: 0.857, 7: 0.807, 10: 0.753, 13: 0.690, 16: 0.627, 22: 0.538, 23: 0.448}
        for t, s in want.items():
            self.assertAlmostEqual(km.at(t), s, places=3)
        self.assertEqual(km.quantile(0.5), 23)
        self.assertEqual(km.events, 9)
        self.assertEqual(km.n, 21)

    def test_greenwood_band_contains_estimate(self):
        km = kaplan_meier([t for t, _ in MP6], [e for _, e in MP6])
        for s, lo, hi in zip(km.surv, km.lo, km.hi):
            self.assertLessEqual(lo, s)
            self.assertLessEqual(s, hi)
        # log-log 95% band at t=6 from Kleinbaum & Klein: (0.620, 0.952)
        self.assertAlmostEqual(km.lo[0], 0.620, places=2)
        self.assertAlmostEqual(km.hi[0], 0.952, places=2)

    def test_no_censoring_is_empirical_survival(self):
        rng = random.Random(42)
        for _ in range(50):
            xs = [rng.randint(0, 60) for _ in range(rng.randint(1, 80))]
            km = kaplan_meier(xs, [True] * len(xs))
            for t in range(-1, 62):
                emp = sum(1 for x in xs if x > t) / len(xs)
                self.assertAlmostEqual(km.at(t), emp, places=12)

    def test_censoring_never_counts_as_fix(self):
        # Censored-only data: survival stays at 1, no median.
        km = kaplan_meier([5, 10, 400], [False, False, False])
        self.assertEqual(km.at(1000), 1.0)
        self.assertIsNone(km.quantile(0.5))

    def test_dropping_censored_is_biased_fast(self):
        # Half fixed at day 10, half still open at day 100: the honest median
        # is undefined-or-late, the naive one is 10.
        km = kaplan_meier([10] * 10 + [100] * 10, [True] * 10 + [False] * 10)
        self.assertAlmostEqual(km.at(50), 0.5)
        self.assertEqual(km.quantile(0.5), 10)   # exactly half fixed by day 10
        self.assertIsNone(km.quantile(0.6))      # nobody knows when the rest land


class TestLogRank(unittest.TestCase):
    def test_textbook_statistic(self):
        # Kleinbaum & Klein report chi-square = 16.79 for 6-MP vs placebo.
        chi2, p = logrank([t for t, _ in MP6], [e for _, e in MP6],
                          [t for t, _ in PLACEBO], [e for _, e in PLACEBO])
        self.assertAlmostEqual(chi2, 16.79, places=1)
        self.assertLess(p, 1e-4)

    def test_identical_groups(self):
        d = [1, 2, 3, 4, 5]
        chi2, p = logrank(d, [True] * 5, d, [True] * 5)
        self.assertAlmostEqual(chi2, 0.0)
        self.assertAlmostEqual(p, 1.0)


if __name__ == "__main__":
    unittest.main()
