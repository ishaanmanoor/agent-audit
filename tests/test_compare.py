"""Two audit runs over one project, before and after a fix commit: new, persisting and fixed findings."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import file_issues  # noqa: E402
import recon  # noqa: E402
import report  # noqa: E402
from lib.common import safe_which  # noqa: E402

TRIAGE = os.path.join(ROOT, "scripts", "triage.py")
BEFORE = ["import db", "from flask import request", "",
          "def invoices():",
          "    return db.execute('SELECT * FROM invoices WHERE id=' + request.args['id'])", "",
          "def reports():",
          "    return db.execute('SELECT * FROM reports WHERE id=' + request.args['id'])", "",
          "CORS_ORIGIN = '*'"]
AFTER = list(BEFORE)
AFTER[4] = "    return db.execute('SELECT * FROM invoices WHERE id = ?', [request.args['id']])"
AFTER[7] = "    return db.execute('SELECT * FROM reports WHERE id = ?', [request.args['id']])"
AFTER.append("DEBUG = True")


def cand(rule, line, title, area="injection", sev="high"):
    return {"rule_id": rule, "title": title, "severity": sev, "confidence": "likely", "area": area,
            "source": "agent", "tool": "agent", "locations": [{"path": "app.py", "start_line": line}],
            "description": "Planted for the two-run comparison test."}


SQL_INVOICES = cand("core.injection.sql", 5, "SQL built from the invoice id")
SQL_REPORTS = cand("core.injection.sql", 8, "SQL built from the report id")
CORS = cand("core.config.cors", 10, "Any origin allowed", area="config", sev="medium")
DEBUG = cand("core.config.debug", 11, "Debug on", area="config", sev="medium")


@unittest.skipUnless(safe_which("git"), "git not installed")
class CompareRunsTest(unittest.TestCase):
    def setUp(self):
        self.project = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.project, True)
        self.git("init", "-q")
        self.commit(BEFORE, "initial")

    def git(self, *args):
        subprocess.run(["git", "-C", self.project, "-c", "user.name=t", "-c", "user.email=t@example.com"] + list(args),
                       check=True, capture_output=True)

    def commit(self, lines, msg):
        with open(os.path.join(self.project, "app.py"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        self.git("add", "app.py")
        self.git("commit", "-q", "-m", msg)

    def run_audit(self, candidates, verdicts=None):
        od = os.path.join(self.project, ".security-audit")
        os.makedirs(os.path.join(od, "candidates"), exist_ok=True)
        with open(os.path.join(od, "candidates", "agent.json"), "w", encoding="utf-8") as fh:
            json.dump(candidates, fh)
        if verdicts is not None:
            with open(os.path.join(od, "verdicts.json"), "w", encoding="utf-8") as fh:
                json.dump(verdicts, fh)
        proc = subprocess.run([sys.executable, TRIAGE, self.project], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(od, "findings.json"), encoding="utf-8") as fh:
            return json.load(fh), proc.stdout

    def test_first_run_has_no_changes(self):
        doc, out = self.run_audit([SQL_INVOICES, CORS])
        self.assertNotIn("changes", doc)
        self.assertNotIn("Changes since last run", report.render(self.project, doc, {}, [], ""))

    def test_second_run_after_fix_commit(self):
        first, _ = self.run_audit([SQL_INVOICES, SQL_REPORTS, CORS])
        fp = {f["title"]: f["fingerprint"] for f in first["findings"]}
        self.commit(AFTER, "parameterise invoice and report queries")
        recon.fresh_run(self.project)  # archives run 1 to previous/, as recon does at the start of every run

        second, out = self.run_audit([CORS, DEBUG])
        ch = second["changes"]
        self.assertEqual(ch["previous_generated_at"], first["generated_at"])
        self.assertEqual(ch["persisting"], [fp["Any origin allowed"]])
        self.assertEqual(len(ch["new"]), 1)
        self.assertEqual({x["fingerprint"] for x in ch["fixed"]},
                         {fp["SQL built from the invoice id"], fp["SQL built from the report id"]})
        self.assertTrue(all(x["check"] is None for x in ch["fixed"]))
        self.assertIn("FIX CHECK needed: %s" % fp["SQL built from the invoice id"], out)

        # the agent reviews the fix and records what it found
        verdicts = [{"fingerprint": fp["SQL built from the invoice id"], "verdict": "fixed",
                     "reason": "bound parameter replaces concatenation"},
                    {"fingerprint": fp["SQL built from the report id"], "verdict": "partially-fixed",
                     "reason": "the export path still concatenates"}]
        second, out = self.run_audit([CORS, DEBUG], verdicts)
        checks = {x["fingerprint"]: x["check"] for x in second["changes"]["fixed"]}
        self.assertEqual(checks[fp["SQL built from the invoice id"]], "fixed")
        self.assertEqual(checks[fp["SQL built from the report id"]], "partially-fixed")
        self.assertNotIn("FIX CHECK needed", out)
        # fix verdicts never touch the current findings
        self.assertEqual(len(second["findings"]), 2)

        text = report.render(self.project, second, {}, [], "")
        self.assertIn("## Changes since last run", text)
        self.assertIn("1 new, 1 still present, 2 no longer found", text)
        self.assertIn("| verified fixed | bound parameter replaces concatenation |", text)
        self.assertIn("| partially fixed |", text)

        # file_issues closes the verified fix and leaves the partial one open
        issues = [{"number": n, "state": "OPEN", "title": t, "body": "<!-- agent-audit:fp=%s -->" % fp[t]}
                  for n, t in ((1, "SQL built from the invoice id"), (2, "SQL built from the report id"))]
        fix_checks = {x["fingerprint"]: x["check"] for x in second["changes"]["fixed"]}
        actions, _, _ = file_issues.plan_actions(second["findings"], "o/r", "private", {}, issues, [], {}, fix_checks)
        closes = [a for a in actions if a["action"] == "close-issue"]
        self.assertEqual([(a["number"], a.get("verified")) for a in closes], [(1, True)])


if __name__ == "__main__":
    unittest.main()
