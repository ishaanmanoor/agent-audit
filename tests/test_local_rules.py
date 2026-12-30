"""Semgrep rules written for one project's own bugs: checked by their own tests before they are used."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from pack_fixture import ROOT, SEMGREP

sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib import localrules  # noqa: E402

RULE = """rules:
  - id: %s
    languages: [javascript]
    severity: ERROR
    message: Order loaded by id without the customer
    metadata: {agent_audit: {area: access-control, severity: critical, confidence: confirmed}}
    pattern: %s
"""
TEST = "// ruleid: %s\nOrder.findById(id);\n// ok: %s\nOrder.findOne({ id, customer });\n"


class LocalRulesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.p = os.path.join(tmp.name, "app")
        self.dest = os.path.join(tmp.name, "dest")
        os.makedirs(self.dest)

    def write(self, rel, text):
        path = os.path.join(self.p, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def rule(self, name, pattern="Order.findById(...)", folder=localrules.FOLDERS[0]):
        self.write("%s/%s.yml" % (folder, name), RULE % (name, pattern))
        self.write("%s/%s.js" % (folder, name), TEST % (name, name))

    def load(self, name):
        with open(os.path.join(self.p, ".security-audit", *name.split("/")), encoding="utf-8") as fh:
            return json.load(fh)

    def run_script(self, script, *args):
        env = dict(os.environ, PATH=os.path.dirname(SEMGREP or "") + os.pathsep + os.environ.get("PATH", ""))
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", script), self.p] + list(args), env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_only_complete_rules_are_collected(self):
        self.rule("good")
        self.rule("good", "Kept.version()", localrules.FOLDERS[1])
        self.rule("kept", folder=localrules.FOLDERS[1])
        self.rule("no-test")
        os.remove(os.path.join(self.p, ".security-audit", "rules", "no-test.js"))
        self.rule("no-ok")
        self.write(".security-audit/rules/no-ok.js", "// ruleid: no-ok\nx();\n")
        self.rule("two")
        self.write(".security-audit/rules/two.yml", RULE % ("two", "a()") + "  - id: other\n")
        self.rule("Bad_Name")
        ids, bad = localrules.collect(self.p, self.dest)
        self.assertEqual((ids, sorted(bad)), (["good", "kept"], ["Bad_Name", "no-ok", "no-test", "two"]))
        with open(os.path.join(self.dest, "good.yml"), encoding="utf-8") as fh:
            self.assertIn("findById", fh.read())

    def test_a_link_out_of_the_project_is_refused(self):
        self.rule("good")
        self.rule("linked")
        outside = os.path.join(self.dest, "..", "outside.js")
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write(TEST % ("linked", "linked"))
        link = os.path.join(self.p, ".security-audit", "rules", "linked.js")
        os.remove(link)
        try:
            os.symlink(os.path.abspath(outside), link)
        except OSError:
            self.skipTest("links need a privilege here")
        ids, bad = localrules.collect(self.p, self.dest)
        self.assertEqual((ids, list(bad)), (["good"], ["linked"]))

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to run rules")
    def test_a_rule_finds_variants_and_broken_rules_are_reported(self):
        self.write("src/orders.js", "function a(id) {\n  return Order.findById(id);\n}\n")
        self.write("src/invoices.js", "function b(id) {\n  return Order.findById(id);\n}\n")
        self.rule("order-lookup")
        self.rule("wrong", "Order.findOne(...)")
        self.rule("broken", '"danger((("', localrules.FOLDERS[1])
        self.run_script("recon.py")
        self.write(".security-audit/candidates/scanners.json", "[]")
        self.write(".security-audit/tools.json", '[{"name": "earlier"}]')
        self.write(".security-audit/candidates/agent.json", json.dumps([{
            "rule_id": "core.authz.idor", "title": "Any customer's order", "severity": "critical", "confidence": "confirmed",
            "area": "access-control", "source": "agent", "description": "No customer check on the order.",
            "locations": [{"path": "src/orders.js", "start_line": 2}]}]))
        out = self.run_script("scan.py", "--only", "local-rules")
        for text in ("2 candidates", "2 rules not used", "wrong", "broken", "fails its own test"):
            self.assertIn(text, out)
        found = self.load("candidates/local-rules.json")
        self.assertEqual({(f["rule_id"], f["confidence"], f["severity"]) for f in found},
                         {("local.order-lookup", "suspected", "high")})
        self.assertEqual(self.load("tools.json"), [{"name": "earlier"}])
        self.run_script("triage.py", "--strict")
        final = {f["locations"][0]["path"]: f for f in self.load("findings.json")["findings"]}
        self.assertEqual(sorted(final), ["src/invoices.js", "src/orders.js"])
        self.assertEqual((final["src/orders.js"]["severity"], final["src/orders.js"]["confidence"]), ("critical", "confirmed"))


if __name__ == "__main__":
    unittest.main()
