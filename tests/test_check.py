import unittest

from patchlag.check import evaluate, parse_dpkg, parse_os_release, parse_rpm
from patchlag.model import Date, Observation

UBUNTU = 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\n'
DEBIAN = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nVERSION_ID="12"\nID=debian\n'
ALMA = 'NAME="AlmaLinux"\nVERSION_ID="9.4"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n'


def obs(**kw):
    base = dict(cohort="kev", cve="CVE-2024-0001", release="ubuntu:24.04", package="openssl",
                published=Date(2024, 5, 1), status="fixed", fixed=Date(2024, 5, 3),
                fixed_version="3.0.13-0ubuntu3.1", kev_added=Date(2024, 5, 2))
    base.update(kw)
    return Observation(**base)


class TestCheck(unittest.TestCase):
    def test_os_release(self):
        self.assertEqual(parse_os_release(UBUNTU), "ubuntu:24.04")
        self.assertEqual(parse_os_release(DEBIAN), "debian:12")
        self.assertEqual(parse_os_release(ALMA), "rhel:9")
        self.assertIsNone(parse_os_release("ID=arch\n"))

    def test_dpkg_keeps_oldest_binary(self):
        txt = ("openssl 3.0.13-0ubuntu3.1 installed\nopenssl 3.0.13-0ubuntu3 installed\n"
               "curl 8.5.0-2ubuntu10.1 installed\nvim 2:9.1 config-files\n")
        self.assertEqual(parse_dpkg(txt), {"openssl": "3.0.13-0ubuntu3", "curl": "8.5.0-2ubuntu10.1"})

    def test_rpm(self):
        txt = "openssl-3.0.7-27.el9.src.rpm 1\nkernel-5.14.0-427.13.1.el9_4.src.rpm 0\n(none) 0\n"
        self.assertEqual(parse_rpm(txt), {"openssl": "1:3.0.7-27.el9", "kernel": "0:5.14.0-427.13.1.el9_4"})

    def test_evaluate(self):
        as_of = Date(2024, 6, 1)
        o = [obs(), obs(cve="CVE-2024-0002", status="open", fixed=None, fixed_version=""),
             obs(cve="CVE-2024-0003", package="curl", fixed_version="8.5.0-2ubuntu10.1"),
             obs(cve="CVE-2024-0004", kev_added=None),                       # not exploited: ignored
             obs(cve="CVE-2024-0005", release="debian:12")]                  # other release: ignored
        found = evaluate("ubuntu:24.04", {"openssl": "3.0.13-0ubuntu3", "curl": "8.5.0-2ubuntu10.1"}, o, as_of)
        got = {(f.cve, f.state) for f in found}
        self.assertEqual(got, {("CVE-2024-0001", "not-installed"), ("CVE-2024-0002", "no-fix-yet")})

    def test_evaluate_rpm_epoch(self):
        o = [obs(release="rhel:9", fixed_version="1:3.0.7-28.el9")]
        found = evaluate("rhel:9", {"openssl": "1:3.0.7-27.el9"}, o, Date(2024, 6, 1))
        self.assertEqual(len(found), 1)
        self.assertEqual(evaluate("rhel:9", {"openssl": "1:3.0.7-28.el9"}, o, Date(2024, 6, 1)), [])


if __name__ == "__main__":
    unittest.main()
