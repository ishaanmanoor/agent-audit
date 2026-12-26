import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE = os.path.join(ROOT, "ci", "agent-audit-scan.yml")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "packs", "github-actions", "checks"))
import report  # noqa: E402
import workflow_audit  # noqa: E402


class CiTemplateTest(unittest.TestCase):
    def setUp(self):
        with open(TEMPLATE, encoding="utf-8") as fh:
            self.text = fh.read()

    def test_passes_our_own_workflow_checks(self):
        found, _ = workflow_audit.audit(".github/workflows/agent-audit-scan.yml", self.text)
        self.assertEqual([f["rule_id"] for f in found], [])

    def test_actions_pinned_to_full_shas(self):
        uses = re.findall(r"uses:\s*(\S+)", self.text)
        self.assertTrue(uses)
        for u in uses:
            self.assertRegex(u, r"@[0-9a-f]{40}$", u)
        self.assertRegex(self.text, r"AGENT_AUDIT_REF: [0-9a-f]{40}\n")

    def test_read_only_and_no_privileged_trigger(self):
        self.assertIn("permissions:\n  contents: read\n", self.text)
        self.assertNotRegex(self.text, r"(?m)^\s*[a-z-]+:\s*write")
        self.assertNotRegex(self.text, r"(?m)^\s*pull_request_target:")
        self.assertNotIn("${{ secrets.", self.text)

    def test_downloads_are_checksum_verified(self):
        self.assertEqual(self.text.count("curl "), self.text.count("sha256sum -c"))

    def test_pull_requests_use_the_base_branch_config(self):
        step = self.text.split("Use the base branch's audit config", 1)[1].split("- name: Scan", 1)[0]
        self.assertIn("if: github.event_name == 'pull_request'", step)
        self.assertIn("BASE_REF: ${{ github.base_ref }}", step)
        self.assertNotIn("${{", step.split("run: |", 1)[1])  # the ref goes through env, never into the script
        self.assertIn('git show "origin/${BASE_REF}:audit.config.yml"', step)
        self.assertIn("rm -f audit.config.yml audit.config.yaml", step)
        self.assertIn("rm -rf .semgrep/agent-audit", step)
        self.assertIn('git archive "origin/${BASE_REF}" .semgrep/agent-audit', step)
        self.assertLess(self.text.index("Use the base branch's"), self.text.index("python agent-audit/scripts/recon.py"))

    def test_raw_scanner_output_not_uploaded(self):
        upload = self.text.split("actions/upload-artifact", 1)[1]
        self.assertNotIn("raw", upload.split("path:", 1)[1])
        self.assertNotIn(".security-audit/\n", upload)


class ScannerOnlyLabelTest(unittest.TestCase):
    def render(self, inputs):
        doc = {"generated_at": "t", "findings": [], "summary": {}}
        if inputs is not None:
            doc["inputs"] = inputs
        return report.render("/p", doc, {}, [], "")

    def test_scanner_inputs_only(self):
        self.assertIn("Scanner-only run", self.render(["scanners.json", "pack-node-web.json"]))
        self.assertIn("Scanner-only run", self.render([]))

    def test_agent_or_live_input(self):
        self.assertNotIn("Scanner-only run", self.render(["scanners.json", "agent.json"]))
        self.assertNotIn("Scanner-only run", self.render(["scanners.json", "live-supabase.json"]))

    def test_old_findings_without_inputs(self):
        self.assertNotIn("Scanner-only run", self.render(None))


if __name__ == "__main__":
    unittest.main()
