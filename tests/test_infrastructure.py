import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from pack_fixture import ROOT, SEMGREP, assert_neutral, score_scanner

FIXTURE = "infrastructure-app"


class InfrastructurePackTest(unittest.TestCase):
    def test_fixture_is_neutral(self):
        assert_neutral(self, os.path.join(ROOT, "tests", "fixtures", FIXTURE))

    def test_recon_loads_pack_from_fixture_signals(self):
        with tempfile.TemporaryDirectory() as temp:
            project = os.path.join(temp, FIXTURE)
            shutil.copytree(os.path.join(ROOT, "tests", "fixtures", FIXTURE), project)
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "scripts", "recon.py"), project],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + "\n" + proc.stdout)
            with open(os.path.join(project, ".security-audit", "recon.json"), encoding="utf-8") as fh:
                recon = json.load(fh)
        self.assertIn("infrastructure", {pack["name"] for pack in recon["packs"]})

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_scanner_matches_answer_key(self):
        score_scanner(self, FIXTURE, ["core", "infrastructure"])


if __name__ == "__main__":
    unittest.main()
