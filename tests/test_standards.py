import glob
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import report  # noqa: E402
import sarif  # noqa: E402
from lib import miniyaml, standards  # noqa: E402
from test_sarif import finding  # noqa: E402


class LookupTest(unittest.TestCase):
    def test_list_sizes_match_sources(self):
        # Category sizes published by OWASP; a mismatch means a table was mistyped or a source changed.
        sizes = [len(v) for v in standards.OWASP_TOP10_2021.values()]
        self.assertEqual(sizes, [34, 30, 33, 40, 20, 3, 22, 10, 4, 1])
        self.assertEqual(len(standards.CWE_TOP25_2025), 25)
        self.assertEqual(len(set(standards.CWE_TOP25_2025)), 25)
        self.assertEqual(len(standards.OWASP_API_2023), 10)

    def test_lookup(self):
        got = standards.lookup(["CWE-89", "cwe-918", "not a cwe", "CWE-89"])
        self.assertEqual(got["owasp_top10"], ["A03:2021 Injection", "A10:2021 Server-Side Request Forgery"])
        self.assertEqual(got["owasp_api"], ["API7:2023 Server Side Request Forgery"])
        self.assertEqual(got["cwe_top25"], ["CWE-89 (#2)", "CWE-918 (#22)"])
        self.assertNotIn("owasp_llm", got)
        self.assertEqual(standards.lookup(["CWE-1427"])["owasp_llm"], ["LLM01:2025 Prompt Injection"])

    def test_unmapped(self):
        self.assertEqual(standards.lookup([]), {})
        self.assertEqual(standards.lookup(None), {})
        self.assertEqual(standards.lookup(["CWE-999999"]), {})

    def test_every_rule_has_a_cwe(self):
        missing = []
        for path in glob.glob(os.path.join(ROOT, "packs", "*", "checks", "semgrep", "*.yml")):
            with open(path, encoding="utf-8") as fh:
                doc = miniyaml.loads(fh.read(), force_builtin=True)
            for rule in doc.get("rules", []):
                cwes = (rule.get("metadata") or {}).get("cwe") or []
                if not cwes or not all(str(c).startswith("CWE-") for c in cwes):
                    missing.append(rule["id"])
        self.assertEqual(missing, [])


class OutputTest(unittest.TestCase):
    DOC = {"findings": [finding("AA-001", "core.injection.sql", "high"),
                        finding("AA-002", "core.authz.idor", "high", cwe=["CWE-639"]),
                        finding("AA-003", "x.custom", "low", cwe=[])]}

    def test_sarif_tags(self):
        doc, _ = sarif.build(self.DOC)
        tags = {r["id"]: r["properties"]["tags"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("owasp-top10-2021/A03", tags["core.injection.sql"])
        self.assertIn("cwe-top25-2025", tags["core.injection.sql"])
        self.assertIn("owasp-api-2023/API1", tags["core.authz.idor"])
        self.assertEqual(tags["x.custom"], ["security", "injection"])

    def test_report_section(self):
        text = report.render("/p", self.DOC, {}, [], "")
        self.assertIn("## Standards", text)
        self.assertIn("| OWASP Top 10 2021 | A03:2021 Injection | 1 |", text)
        self.assertIn("| OWASP Top 10 2021 | A01:2021 Broken Access Control | 1 |", text)
        self.assertIn("| CWE Top 25 2025 | any listed weakness | 2 |", text)
        self.assertIn("1 finding has no CWE that maps", text)
        self.assertIn("- Standards: A03:2021; CWE Top 25 2025: CWE-89 (#2)", text)

    def test_report_without_cwes_has_no_section(self):
        text = report.render("/p", {"findings": [finding("AA-001", "x", "low", cwe=[])]}, {}, [], "")
        self.assertNotIn("## Standards", text)


if __name__ == "__main__":
    unittest.main()
