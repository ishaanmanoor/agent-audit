"""Audit depth is chosen, stated in the report, and e2e runs record what they cost."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import run_e2e  # noqa: E402


def run(script, project, *args):
    proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", script), project] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", timeout=120)
    return proc.stdout + proc.stderr


class DepthTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.p = tmp.name

    def write(self, rel, text):
        path = os.path.join(self.p, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def audit(self, *args):
        """recon, one critical finding, triage, report. Returns (recon output, triage output, report)."""
        recon = run("recon.py", self.p, *args)
        self.write(".security-audit/candidates/agent.json", json.dumps([{
            "rule_id": "core.authz.idor", "title": "Any note can be read", "severity": "critical",
            "confidence": "likely", "area": "access-control", "source": "agent",
            "description": "No owner check on the note.", "locations": [{"path": "a.js", "start_line": 1}]}]))
        triaged = run("triage.py", self.p)
        run("report.py", self.p)
        with open(os.path.join(self.p, ".security-audit", "security-report.md"), encoding="utf-8") as fh:
            return recon, triaged, fh.read()

    def test_quick_comes_from_the_config_and_never_reads_like_a_full_audit(self):
        self.write("a.js", "x\n")
        self.write("audit.config.yml", "depth: quick\n")
        recon, triaged, report = self.audit()
        self.assertIn("Depth: quick", recon)
        self.assertNotIn("VERIFY:", triaged)
        self.assertIn("Quick review, not a full audit.", report)
        self.assertIn("Skipped: the variant search", report)

    def test_the_request_wins_and_other_depths_keep_the_verification_pass(self):
        self.write("a.js", "x\n")
        self.write("audit.config.yml", "depth: quick\n")
        _, triaged, report = self.audit("--depth", "deep")
        self.assertIn("VERIFY:", triaged)
        self.assertIn("Deep review.", report)
        self.assertNotIn("Quick review", report)

    def test_an_unknown_depth_falls_back_to_standard(self):
        self.write("a.js", "x\n")
        self.write("audit.config.yml", "depth: fastest\n")
        recon, triaged, report = self.audit()
        self.assertIn("using standard", recon)
        self.assertIn("VERIFY:", triaged)
        self.assertIn("Standard review.", report)


class UsageTest(unittest.TestCase):
    def read(self, *events):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("warning: not JSON\n[1]\n" + "".join(json.dumps(e) + "\n" for e in events))
            return run_e2e.usage(path)

    def test_claude_counts_every_model(self):
        model = {"inputTokens": 10, "outputTokens": 20, "cacheReadInputTokens": 12345678, "cacheCreationInputTokens": 5,
                 "costUSD": 0.75}
        got = self.read({"type": "result", "total_cost_usd": 1.5, "usage": {"input_tokens": 10},
                         "modelUsage": {"big": model, "small": model}})
        self.assertIn("\n  small: Tokens: input 10, cache write 5, cache read 12345678, output 20; cost: $0.75",
                      run_e2e.usage_line(got))
        self.assertEqual(sorted(got.pop("models")), ["big", "small"])
        self.assertEqual(got, {"input": 20, "output": 40, "cache_read": 24691356, "cache_write": 10, "cost_usd": 1.5})
        self.assertIn("cache read 24691356, output 40; cost: $1.50", run_e2e.usage_line(got))

    def test_one_model_is_not_listed_twice(self):
        self.assertNotIn("\n", run_e2e.usage_line(self.read({"type": "result", "modelUsage": {"big": {"inputTokens": 1}}})))

    def test_codex_adds_turns_and_counts_cached_input_once(self):
        turn = {"type": "turn.completed", "usage": {"input_tokens": 100, "cached_input_tokens": 60, "output_tokens": 7}}
        got = self.read(turn, turn)
        self.assertEqual(got, {"input": 80, "cache_read": 120, "output": 14})
        self.assertIn("cost: not reported", run_e2e.usage_line(got))

    def test_no_usage_is_said_so(self):
        self.assertIn("not reported by this agent", run_e2e.usage_line(self.read({"type": "other"})))


if __name__ == "__main__":
    unittest.main()
