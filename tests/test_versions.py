import random
import unittest

from patchlag.versions import dpkg_compare, rpm_compare, rpmvercmp

# Cases from rpm's own test suite (tests/rpmvercmp.at).
RPM_CASES = [
    ("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0", "1.0", 1), ("2.0.1", "2.0.1", 0),
    ("2.0", "2.0.1", -1), ("2.0.1", "2.0", 1), ("2.0.1a", "2.0.1a", 0), ("2.0.1a", "2.0.1", 1),
    ("2.0.1", "2.0.1a", -1), ("5.5p1", "5.5p1", 0), ("5.5p1", "5.5p2", -1), ("5.5p2", "5.5p1", 1),
    ("5.5p10", "5.5p10", 0), ("5.5p1", "5.5p10", -1), ("5.5p10", "5.5p1", 1), ("10xyz", "10.1xyz", -1),
    ("10.1xyz", "10xyz", 1), ("xyz10", "xyz10", 0), ("xyz10", "xyz10.1", -1), ("xyz10.1", "xyz10", 1),
    ("xyz.4", "xyz.4", 0), ("xyz.4", "8", -1), ("8", "xyz.4", 1), ("xyz.4", "2", -1), ("2", "xyz.4", 1),
    ("5.5p2", "5.6p1", -1), ("5.6p1", "5.5p2", 1), ("5.6p1", "6.5p1", -1), ("6.5p1", "5.6p1", 1),
    ("6.0.rc1", "6.0", 1), ("6.0", "6.0.rc1", -1), ("10b2", "10a1", 1), ("10a2", "10b2", -1),
    ("1.0aa", "1.0aa", 0), ("1.0a", "1.0aa", -1), ("1.0aa", "1.0a", 1), ("10.0001", "10.0001", 0),
    ("10.0001", "10.1", 0), ("10.1", "10.0001", 0), ("10.0001", "10.0039", -1), ("10.0039", "10.0001", 1),
    ("4.999.9", "5.0", -1), ("5.0", "4.999.9", 1), ("20101121", "20101121", 0), ("20101121", "20101122", -1),
    ("20101122", "20101121", 1), ("2_0", "2_0", 0), ("2.0", "2_0", 0), ("2_0", "2.0", 0), ("a", "a", 0),
    ("a+", "a+", 0), ("a+", "a_", 0), ("a_", "a+", 0), ("+a", "+a", 0), ("+a", "_a", 0), ("_a", "+a", 0),
    ("+_", "+_", 0), ("_+", "+_", 0), ("_+", "_+", 0), ("+", "_", 0), ("_", "+", 0),
    ("1.0~rc1", "1.0~rc1", 0), ("1.0~rc1", "1.0", -1), ("1.0", "1.0~rc1", 1), ("1.0~rc1", "1.0~rc2", -1),
    ("1.0~rc2", "1.0~rc1", 1), ("1.0~rc1~git123", "1.0~rc1~git123", 0), ("1.0~rc1~git123", "1.0~rc1", -1),
    ("1.0~rc1", "1.0~rc1~git123", 1), ("1.0^", "1.0^", 0), ("1.0^", "1.0", 1), ("1.0", "1.0^", -1),
    ("1.0^git1", "1.0^git1", 0), ("1.0^git1", "1.0", 1), ("1.0", "1.0^git1", -1), ("1.0^git1", "1.0^git2", -1),
    ("1.0^git2", "1.0^git1", 1), ("1.0^git1", "1.01", -1), ("1.01", "1.0^git1", 1),
    ("1.0^20160101", "1.0^20160101", 0), ("1.0^20160101", "1.0.1", -1), ("1.0.1", "1.0^20160101", 1),
    ("1.0^20160101^git1", "1.0^20160101^git1", 0), ("1.0^20160102", "1.0^20160101^git1", 1),
    ("1.0^20160101^git1", "1.0^20160102", -1), ("1.0~rc1^git1", "1.0~rc1^git1", 0),
    ("1.0~rc1^git1", "1.0~rc1", 1), ("1.0~rc1", "1.0~rc1^git1", -1), ("1.0^git1~pre", "1.0^git1~pre", 0),
    ("1.0^git1", "1.0^git1~pre", 1), ("1.0^git1~pre", "1.0^git1", -1),
]

# Cases in the spirit of dpkg's t/dpkg_version.t and deb-version(7).
DPKG_CASES = [
    ("1.0", "1.0", 0), ("1.0", "2.0", -1), ("1.0-1", "1.0-2", -1), ("1.0~rc1", "1.0", -1),
    ("1.0~~", "1.0~", -1), ("1.0~~a", "1.0~~", 1), ("1.0~", "1.0", -1), ("1.0", "1.0+", -1),
    ("1:1.0", "2.0", 1), ("1.0a", "1.0", 1), ("1.0", "1.0.1", -1), ("2.30-4", "2.30-14", -1),
    ("1.2.3-1ubuntu0.1", "1.2.3-1", 1), ("0:1.0", "1.0", 0), ("1.0-0", "1.0", 0),
    ("6.1.190-1", "6.1.76-1", 1), ("1.0~rc1-1", "1.0-1", -1), ("2:1.0", "10:0.1", -1),
    ("1.0+dfsg-1", "1.0-1", 1), ("1.0a", "1.0+", -1), ("1.0.0", "1.0", 1), ("1.001", "1.1", 0),
    ("3.0.13-0+deb12u1", "3.0.11-1~deb12u2", 1), ("2.38-1ubuntu6.3", "2.38-1ubuntu6", 1),
    ("1:102.15.1+build1-0ubuntu0.22.04.1", "1:102.15.0+build1-0ubuntu0.22.04.1", 1),
]

ALPHABET = "0123456789.~+-ab"


def rand_version(rng):
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(1, 8)))


class TestRpm(unittest.TestCase):
    def test_upstream_cases(self):
        for a, b, want in RPM_CASES:
            with self.subTest(a=a, b=b):
                self.assertEqual(rpmvercmp(a, b), want)

    def test_evr(self):
        self.assertEqual(rpm_compare("1:1.0-1", "2.0-1"), 1)
        self.assertEqual(rpm_compare("1.2.0-7.el9_2", "1.2.0-6.el9_0"), 1)
        self.assertEqual(rpm_compare("0:20.20.2-2.module+el9.6.0", "20.20.2-2.module+el9.6.0"), 0)


class TestDpkg(unittest.TestCase):
    def test_cases(self):
        for a, b, want in DPKG_CASES:
            with self.subTest(a=a, b=b):
                self.assertEqual(dpkg_compare(a, b), want)
                self.assertEqual(dpkg_compare(b, a), -want)


class TestOrderProperties(unittest.TestCase):
    """Randomized: both comparators must be total orders."""

    def check_order(self, cmp, gen):
        rng = random.Random(1234)
        vals = [gen(rng) for _ in range(300)]
        for _ in range(4000):
            a, b, c = rng.choice(vals), rng.choice(vals), rng.choice(vals)
            self.assertEqual(cmp(a, a), 0)
            self.assertEqual(cmp(a, b), -cmp(b, a), (a, b))
            if cmp(a, b) <= 0 and cmp(b, c) <= 0:
                self.assertLessEqual(cmp(a, c), 0, (a, b, c))
        # sorting with the comparator must be consistent with pairwise order
        from functools import cmp_to_key
        s = sorted(vals, key=cmp_to_key(cmp))
        for x, y in zip(s, s[1:]):
            self.assertLessEqual(cmp(x, y), 0)

    def test_dpkg_total_order(self):
        self.check_order(dpkg_compare, lambda r: f"{r.randint(0, 2)}:{rand_version(r)}-{rand_version(r).replace('-', '')}")

    def test_rpm_total_order(self):
        self.check_order(rpmvercmp, lambda r: rand_version(r).replace("-", "") + r.choice(["", "~rc1", "^git2"]))

    def test_tilde_sorts_first(self):
        rng = random.Random(7)
        for _ in range(500):
            v = str(rng.randint(0, 99)) + "." + str(rng.randint(0, 99))
            suffix = rand_version(rng).replace("-", "").replace("~", "")
            self.assertEqual(dpkg_compare(v + "~" + suffix, v), -1)
            self.assertEqual(rpmvercmp(v + "~" + suffix, v), -1)


if __name__ == "__main__":
    unittest.main()
