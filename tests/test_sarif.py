import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import sarif  # noqa: E402


def finding(fid, rule, sev, path="app/db.py", line=10, **kw):
    f = {"id": fid, "fingerprint": "fp" + fid, "rule_id": rule, "title": "Problem " + fid, "severity": sev,
         "confidence": "likely", "area": "injection", "source": "agent", "cwe": ["CWE-89"],
         "locations": [{"path": path, "start_line": line, "snippet": "password = 'hunter2hunter2'"}],
         "description": "Something is wrong.", "evidence": "curl -d 'x' https://example.test", "reproduction": "steps"}
    f.update(kw)
    return f


DOC = {"findings": [
    finding("AA-001", "core.injection.sql", "critical"),
    finding("AA-002", "core.injection.sql", "medium", line=40),
    finding("AA-003", "core.secrets.hardcoded", "high", path="app/config.py", line=3,
            description="Key sk_live_ABCDEFGHIJKLMNOP1234 committed."),
    finding("AA-004", "live.authz.idor", "high", path="url:/api/notes/2", line=None),
    finding("AA-005", "core.config.cors", "low", path="app/main.py", line=5),
]}


class SarifTest(unittest.TestCase):
    def setUp(self):
        self.doc, self.skipped = sarif.build(json.loads(json.dumps(DOC)))
        self.run = self.doc["runs"][0]

    def test_shape(self):
        self.assertEqual(self.doc["version"], "2.1.0")
        rules = self.run["tool"]["driver"]["rules"]
        self.assertEqual([r["id"] for r in rules], ["core.injection.sql", "core.secrets.hardcoded", "core.config.cors"])
        for r in self.run["results"]:
            self.assertEqual(rules[r["ruleIndex"]]["id"], r["ruleId"])
            self.assertIn("agentAuditFingerprint/v1", r["partialFingerprints"])
            loc = r["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uriBaseId"], "%SRCROOT%")
        self.assertEqual([r["level"] for r in self.run["results"]], ["error", "warning", "error", "note"])

    def test_rule_takes_worst_severity(self):
        rule = self.run["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["properties"]["security-severity"], "9.5")
        self.assertIn("external/cwe/cwe-89", rule["properties"]["tags"])

    def test_url_findings_left_out(self):
        self.assertEqual(self.skipped["no_file_location"], 1)
        self.assertNotIn("live.authz.idor", [r["ruleId"] for r in self.run["results"]])

    def test_no_secrets_snippets_or_exploit_steps(self):
        text = json.dumps(self.doc)
        self.assertNotIn("ABCDEFGHIJKLMNOP1234", text)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("curl", text)
        self.assertNotIn("snippet", text)

    def test_max_severity(self):
        doc, skipped = sarif.build(json.loads(json.dumps(DOC)), "medium")
        self.assertEqual([r["properties"]["id"] for r in doc["runs"][0]["results"]], ["AA-002", "AA-005"])
        self.assertEqual(skipped["above_max_severity"], 3)

    def test_official_schema_when_available(self):
        # set AGENT_AUDIT_SARIF_SCHEMA to a local copy of sarif-schema-2.1.0.json to run this
        path = os.environ.get("AGENT_AUDIT_SARIF_SCHEMA")
        try:
            import jsonschema
        except ImportError:
            jsonschema = None
        if not path or not jsonschema:
            self.skipTest("set AGENT_AUDIT_SARIF_SCHEMA and install jsonschema")
        with open(path, encoding="utf-8") as fh:
            schema = json.load(fh)
        self.assertEqual(list(jsonschema.Draft4Validator(schema).iter_errors(self.doc)), [])


if __name__ == "__main__":
    unittest.main()
