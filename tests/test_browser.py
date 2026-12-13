import os
import unittest

from pack_fixture import ROOT, SEMGREP, assert_neutral, assert_recon_loads, score_scanner

FIXTURE = "browser-app"


class BrowserPackTest(unittest.TestCase):
    def test_fixture_is_neutral(self):
        assert_neutral(self, os.path.join(ROOT, "tests", "fixtures", FIXTURE))

    def test_recon_loads_pack(self):
        assert_recon_loads(self, FIXTURE, "browser")

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_scanner_matches_answer_key(self):
        score_scanner(self, FIXTURE, ["core", "browser"])


if __name__ == "__main__":
    unittest.main()
