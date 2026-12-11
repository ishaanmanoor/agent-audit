import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import file_issues  # noqa: E402


class FakeGh:
    def __init__(self, visibility="private", issues=None, advisories=None):
        self.visibility = visibility
        self.store = {i["number"]: dict(i) for i in issues or []}
        self.advs = advisories or []
        self.calls = []

    def repo(self, name=None):
        return name or "me/app", self.visibility

    def issues(self, repo):
        return [dict(i) for i in self.store.values()]

    def advisories(self, repo):
        return self.advs

    def ensure_label(self, repo, name, color):
        self.calls.append(("label", name))

    def create_issue(self, repo, title, body, labels):
        n = max(self.store, default=0) + 1
        self.store[n] = {"number": n, "title": title, "state": "OPEN", "body": body}
        self.calls.append(("create", title))
        return "https://github.com/me/app/issues/%d" % n

    def edit_issue(self, repo, number, body, labels=()):
        self.store[number]["body"] = body
        self.calls.append(("edit", number))

    def comment(self, repo, number, text):
        self.calls.append(("comment", number))

    def set_state(self, repo, number, state):
        self.store[number]["state"] = "OPEN" if state == "reopen" else "CLOSED"
        self.calls.append((state, number))

    def create_advisory(self, repo, payload):
        self.calls.append(("advisory", payload["summary"], payload["severity"]))
        self.advs.append({"ghsa_id": "GHSA-x", "state": "draft", "description": payload["description"]})
        return "https://github.com/me/app/security/advisories/GHSA-x"

    def update_advisory(self, repo, ghsa, payload):
        self.calls.append(("advisory-update", ghsa))


def finding(n, sev, fp, title=None):
    return {"id": "AA-%03d" % n, "fingerprint": fp, "rule_id": "core.x", "title": title or "Finding %d" % n,
            "severity": sev, "confidence": "likely", "area": "access-control", "source": "agent",
            "locations": [{"path": "src/a.js", "start_line": n}], "description": "desc %d" % n}


class FileIssuesTest(unittest.TestCase):
    def setUp(self):
        self.project = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.project, ".security-audit"))

    def tearDown(self):
        shutil.rmtree(self.project, ignore_errors=True)

    def set_findings(self, findings):
        with open(os.path.join(self.project, ".security-audit", "findings.json"), "w") as fh:
            json.dump({"findings": findings}, fh)

    def run_tool(self, gh, apply=False):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = file_issues.main([self.project], gh=gh)
            if apply:
                with open(os.path.join(self.project, ".security-audit", "issues-plan.json"), encoding="utf-8") as fh:
                    pid = json.load(fh)["plan_id"]
                code = file_issues.main([self.project, "--apply", "--plan-id", pid], gh=gh)
        return code, out.getvalue()

    def test_dry_run_sends_nothing(self):
        self.set_findings([finding(1, "critical", "a" * 16), finding(2, "low", "b" * 16)])
        gh = FakeGh()
        code, out = self.run_tool(gh)
        self.assertEqual(code, 0)
        self.assertIn("Dry run", out)
        self.assertEqual(gh.calls, [])

    def test_apply_requires_matching_plan_id(self):
        self.set_findings([finding(1, "high", "a" * 16)])
        with self.assertRaises(SystemExit):
            with redirect_stdout(io.StringIO()):
                file_issues.main([self.project, "--apply", "--plan-id", "000000000000"], gh=FakeGh())

    def test_plan_id_changes_when_content_changes(self):
        f = finding(1, "high", "a" * 16)
        self.set_findings([f])
        self.run_tool(FakeGh())
        with open(os.path.join(self.project, ".security-audit", "issues-plan.json"), encoding="utf-8") as fh:
            pid = json.load(fh)["plan_id"]
        f["evidence"] = "something added after the user approved"
        self.set_findings([f])
        gh = FakeGh()
        with self.assertRaises(SystemExit):
            with redirect_stdout(io.StringIO()):
                file_issues.main([self.project, "--apply", "--plan-id", pid], gh=gh)
        self.assertEqual(gh.calls, [])

    def test_create_then_rerun_is_idempotent(self):
        fs = [finding(1, "critical", "a" * 16), finding(2, "high", "c" * 16),
              finding(3, "medium", "b" * 16), finding(4, "low", "d" * 16)]
        self.set_findings(fs)
        gh = FakeGh()
        self.assertEqual(self.run_tool(gh, apply=True)[0], 0)
        creates = [c for c in gh.calls if c[0] == "create"]
        self.assertEqual(len(creates), 3)  # two issues + one rollup
        self.assertIn(("label", "severity:critical"), gh.calls)
        rollup = [i for i in gh.store.values() if file_issues.ROLLUP_MARK in i["body"]][0]
        self.assertEqual(rollup["body"].count("- [ ]"), 2)
        gh.calls.clear()
        _, out = self.run_tool(gh)
        self.assertIn("Nothing to file", out)

    def test_fixed_closes_and_regression_reopens(self):
        self.set_findings([finding(1, "high", "a" * 16), finding(2, "high", "c" * 16), finding(3, "low", "b" * 16)])
        gh = FakeGh()
        self.run_tool(gh, apply=True)
        # run 2: one high fixed, the low fixed
        self.set_findings([finding(1, "high", "a" * 16)])
        gh.calls.clear()
        self.run_tool(gh, apply=True)
        self.assertIn(("close", 2), gh.calls)
        self.assertIn(("close", 3), gh.calls)  # rollup closed when empty
        # run 3: the fixed high comes back
        self.set_findings([finding(1, "high", "a" * 16), finding(2, "high", "c" * 16), finding(5, "medium", "e" * 16)])
        gh.calls.clear()
        self.run_tool(gh, apply=True)
        self.assertIn(("reopen", 2), gh.calls)
        self.assertIn(("reopen", 3), gh.calls)
        body = gh.store[3]["body"]
        self.assertIn("- [ ] **medium** Finding 5", body)
        self.assertIn("- [x] ~~", body)

    def test_public_repo_uses_advisories(self):
        self.set_findings([finding(1, "critical", "a" * 16), finding(2, "medium", "b" * 16)])
        gh = FakeGh(visibility="public")
        _, out = self.run_tool(gh, apply=True)
        self.assertIn("draft security advisories", out)
        self.assertIn(("advisory", "Finding 1", "critical"), gh.calls)
        titles = [i["title"] for i in gh.store.values()]
        self.assertEqual(titles, [file_issues.ROLLUP_TITLE])
        gh.calls.clear()
        self.run_tool(gh, apply=True)
        self.assertNotIn("advisory", [c[0] for c in gh.calls])

    def test_warns_when_config_points_elsewhere(self):
        self.set_findings([finding(1, "high", "a" * 16)])
        with open(os.path.join(self.project, "audit.config.yml"), "w") as fh:
            fh.write("github:\n  repo: someone/else\n")
        _, out = self.run_tool(FakeGh())
        self.assertIn("WARNING: github.repo", out)

    def test_bodies_redact_and_carry_marker(self):
        f = finding(1, "high", "a" * 16)
        f["evidence"] = "key = sk_live_" + "4" * 24
        body = file_issues.issue_body(f)
        self.assertIn("<!-- agent-audit:fp=aaaaaaaaaaaaaaaa -->", body)
        self.assertNotIn("4" * 24, body)


if __name__ == "__main__":
    unittest.main()
