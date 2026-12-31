"""PoC tests: who may ask for them, and how their outcome reaches the report."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PocTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.p = tmp.name
        self.write("a.js", "x\n")

    def write(self, rel, text):
        path = os.path.join(self.p, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def read(self, rel):
        with open(os.path.join(self.p, ".security-audit", *rel.split("/")), encoding="utf-8") as fh:
            return fh.read()

    def run_script(self, script, *args):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", script), self.p] + list(args),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return proc.stdout + proc.stderr

    def findings(self, *titles):
        """Triage one finding per title; return their fingerprints in order."""
        self.write(".security-audit/candidates/agent.json", json.dumps([{
            "rule_id": "core.authz.idor", "title": t, "severity": "high", "confidence": "confirmed", "area": "access-control",
            "source": "agent", "description": "No owner check.", "locations": [{"path": "f%d.js" % i, "start_line": 1}]}
            for i, t in enumerate(titles)]))
        self.run_script("triage.py")
        by_title = {f["title"]: f["fingerprint"] for f in json.loads(self.read("findings.json"))["findings"]}
        return [by_title[t] for t in titles]

    def test_off_by_default_and_the_project_config_can_only_offer(self):
        self.assertNotIn("PoC", self.run_script("recon.py"))
        self.write("audit.config.yml", "poc: true\n")
        self.assertIn("ask the user before running any project code", self.run_script("recon.py"))
        self.assertEqual(json.loads(self.read("recon.json"))["poc"], "offered")
        self.assertIn("PoC tests: requested", self.run_script("recon.py", "--poc"))

    def test_outcomes_reach_the_report_and_bad_entries_do_not(self):
        real, doubtful, skipped = self.findings("Real bug", "Doubtful bug", "Skipped bug")
        self.write(".security-audit/poc/real.test.js", "test\n")
        self.write(".security-audit/poc/doubt.test.js", "test\n")
        self.write(".security-audit/poc/results.json", json.dumps([
            {"fingerprint": real, "test": "real.test.js", "outcome": "failed-as-expected", "reason": "got 200, wanted 404"},
            {"fingerprint": doubtful, "test": "doubt.test.js", "outcome": "passed"},
            {"fingerprint": skipped, "outcome": "not-run", "reason": "needs Postgres"},
            {"fingerprint": skipped, "test": "../../a.js", "outcome": "passed"},
            {"fingerprint": real, "test": "gone.test.js", "outcome": "passed"},
            {"fingerprint": "0" * 16, "outcome": "not-run"}, {"fingerprint": real, "outcome": "exploited"}, "x"]))
        out = self.run_script("report.py")
        report = self.read("security-report.md")
        self.assertIn("- PoC test: [`poc/real.test.js`](poc/real.test.js) fails as expected, so the bug is real. got 200", report)
        self.assertIn("**passes, so this finding is doubtful**", report)
        self.assertIn("- PoC test: not run. needs Postgres", report)
        self.assertEqual(report.count("PoC test:"), 3)
        self.assertEqual(out.count("POC IGNORED"), 5)

    def test_broken_results_do_not_stop_the_report_and_tests_are_kept_for_the_fix_check(self):
        self.findings("Real bug")
        self.write(".security-audit/poc/results.json", "[")
        self.assertIn("not valid JSON", self.run_script("report.py"))
        self.run_script("recon.py")
        self.assertTrue(os.path.isfile(os.path.join(self.p, ".security-audit", "previous", "poc", "results.json")))
        self.assertFalse(os.path.exists(os.path.join(self.p, ".security-audit", "poc")))


if __name__ == "__main__":
    unittest.main()
