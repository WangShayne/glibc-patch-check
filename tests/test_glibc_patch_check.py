import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from glibc_patch_check import (compare_versions, evaluate, exit_code,
                               parse_ldd_version, parse_os_release,
                               render_markdown)

ADVISORY = {"cve": "CVE-EXAMPLE", "fixed": {"debian-12": "2.36-9+deb12u7"}}

class TestVersions(unittest.TestCase):
    def test_equal_padded(self): self.assertEqual(compare_versions("2.36", "2.36.0"), 0)
    def test_debian_suffix(self):
        self.assertLess(compare_versions("2.36-9+deb12u4", "2.36-9+deb12u7"), 0)
        self.assertGreater(compare_versions("2.36-9+deb12u8", "2.36-9+deb12u7"), 0)
    def test_newer_major(self): self.assertGreater(compare_versions("2.39", "2.36"), 0)

class TestParse(unittest.TestCase):
    def test_os_release(self):
        d = parse_os_release('ID=debian\nVERSION_ID="12"\n# comment\n')
        self.assertEqual((d["ID"], d["VERSION_ID"]), ("debian", "12"))
    def test_ldd(self):
        self.assertEqual(parse_ldd_version("ldd (Debian GLIBC 2.36-9+deb12u7) 2.36"), "2.36")
        self.assertIsNone(parse_ldd_version(""))

class TestEvaluate(unittest.TestCase):
    def test_statuses_and_exit(self):
        inv = [
            {"host": "a", "distro": "debian", "release": "12", "glibc_version": "2.36-9+deb12u7"},
            {"host": "b", "distro": "debian", "release": "12", "glibc_version": "2.36-9+deb12u4"},
            {"host": "c", "distro": "centos", "release": "7", "glibc_version": "2.17"},
            {"host": "d", "distro": "debian", "release": "12", "glibc_version": None},
        ]
        r = evaluate(inv, ADVISORY)
        self.assertEqual(r["summary"], {"patched": 1, "vulnerable": 1, "unknown": 2})
        self.assertEqual(exit_code(r), 2)
        self.assertIn("does **not** mean safe", render_markdown(r))
    def test_unknown_exit_3(self):
        r = evaluate([{"host": "c", "distro": "centos", "release": "7",
                       "glibc_version": "2.17"}], ADVISORY)
        self.assertEqual(exit_code(r), 3)
    def test_all_patched_exit_0(self):
        r = evaluate([{"host": "a", "distro": "debian", "release": "12",
                       "glibc_version": "2.36-9+deb12u9"}], ADVISORY)
        self.assertEqual(exit_code(r), 0)
    def test_bare_distro_fallback(self):
        r = evaluate([{"host": "a", "distro": "debian", "release": "11",
                       "glibc_version": "2.31"}],
                     {"cve": "X", "fixed": {"debian": "2.31"}})
        self.assertEqual(r["hosts"][0]["status"], "patched")

if __name__ == "__main__":
    unittest.main()
