import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "packs", "github-actions", "checks", "workflow_audit.py")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.dirname(SCRIPT))
import workflow_audit  # noqa: E402


def audit(src):
    found, _ = workflow_audit.audit(".github/workflows/w.yml", textwrap.dedent(src))
    return [(f["rule_id"].split(".")[-1], f["severity"]) for f in found]


class WorkflowAuditTest(unittest.TestCase):
    def test_fixture_scores_with_scripts_alone(self):
        import eval_fixture
        import triage
        with tempfile.TemporaryDirectory() as d:
            proj = os.path.join(d, "app")
            shutil.copytree(os.path.join(ROOT, "tests", "fixtures", "github-actions-app"), proj)
            out = os.path.join(d, "f.json")
            subprocess.run([sys.executable, SCRIPT, proj, "--out", out], check=True, capture_output=True)
            with open(out, encoding="utf-8") as fh:
                final, _ = triage.triage(proj, json.load(fh), [], [])
        with open(os.path.join(ROOT, "tests", "expected", "github-actions-app.json"), encoding="utf-8") as fh:
            res = eval_fixture.evaluate(final, json.load(fh))
        self.assertTrue(res["score"]["passed_strict"], res)

    def test_env_indirection_is_safe(self):
        self.assertEqual(audit("""\
            on: issue_comment
            permissions: {issues: write}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - env:
                      BODY: ${{ github.event.comment.body }}
                    run: echo "$BODY"
            """), [])

    def test_github_script_and_severity_by_trigger(self):
        self.assertEqual(audit("""\
            on: issue_comment
            permissions: {contents: read}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/github-script@v7
                    with:
                      script: console.log("${{ github.event.comment.body }}")
            """), [("expression", "high")])
        self.assertEqual(audit("""\
            on: push
            permissions: {contents: read}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - run: echo "${{ github.event.head_commit.message }}"
            """), [("expression", "low")])

    def test_workflow_run_checkout_and_pinning(self):
        got = audit("""\
            on:
              workflow_run:
                workflows: [ci]
                types: [completed]
            permissions: {contents: read}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                    with:
                      ref: ${{ github.event.workflow_run.head_sha }}
                  - uses: some-org/tool@0123456789abcdef0123456789abcdef01234567
                  - run: make
            """)
        self.assertEqual(got, [("untrusted-checkout", "high")])

    def test_base_checkout_in_pull_request_target_is_fine(self):
        self.assertEqual(audit("""\
            on: pull_request_target
            permissions: {pull-requests: write}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                  - run: ./scripts/label.sh "${{ github.event.pull_request.number }}"
            """), [])

    AGENT = """\
        on: issue_comment
        permissions: %s
        jobs:
          a:
            %s
            runs-on: ubuntu-latest
            steps:
              - uses: anthropics/claude-code-action@9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b
                with:
                  allowed_non_write_users: "*"
                  claude_args: %s
        """

    def agent(self, perms="{contents: read}", gate="", tools='--allowedTools "Read"'):
        return audit(self.AGENT % (perms, gate or "name: a", tools))

    def test_agent_severity_follows_its_powers(self):
        self.assertEqual(self.agent(), [("untrusted-trigger", "medium")])
        self.assertEqual(self.agent(perms="{contents: write}"), [("untrusted-trigger", "high")])
        self.assertEqual(self.agent(perms="{contents: write}", tools="--dangerously-skip-permissions"),
                         [("untrusted-trigger", "critical")])
        self.assertEqual(self.agent(tools='--allowedTools "Bash(gh pr merge:*)"'),
                         [("untrusted-trigger", "medium"), ("can-merge", "high")])

    def test_agent_gates_are_mitigations(self):
        self.assertEqual(self.agent(perms="{contents: write}",
                                    gate="if: github.event.comment.author_association == 'MEMBER'"), [])
        self.assertEqual(self.agent(gate="if: contains(github.event.issue.labels.*.name, 'ai')"), [])
        # claude-code-action checks the actor's write access unless allowed_non_write_users is set
        self.assertEqual(audit(self.AGENT.replace('allowed_non_write_users: "*"', 'prompt: hi')
                               % ("{contents: write}", "name: a", '"Read"')), [])

    def test_agent_action_name_case_and_workflow_run(self):
        # GitHub resolves owner/repo case-insensitively, so a re-cased name is the same action
        recased = self.AGENT.replace("anthropics/claude-code-action", "Anthropics/Claude-Code-Action")
        self.assertEqual(audit(recased % ("{contents: write}", "name: a", '"Read"')),
                         [("untrusted-trigger", "high")])
        self.assertEqual(audit(self.AGENT.replace("on: issue_comment", "on: workflow_run")
                               % ("{contents: read}", "name: a", '"Read"')), [("untrusted-trigger", "medium")])

    def test_agent_cli_and_prompt_interpolation(self):
        self.assertEqual(audit("""\
            on: pull_request_target
            permissions: {contents: read}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - uses: openai/codex-action@0b1d2c3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c
                    with:
                      prompt: "Summarise: ${{ github.event.pull_request.title }}"
            """), [("untrusted-trigger", "medium"), ("prompt-interpolation", "high")])
        self.assertEqual(audit("""\
            on: push
            permissions: {contents: read}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - run: claude -p "summarise the changelog"
            """), [])

    def test_self_hosted_pr_and_parse_error(self):
        self.assertIn(("self-hosted-pr", "medium"), audit("""\
            on: pull_request
            permissions: {contents: read}
            jobs:
              a:
                runs-on: [self-hosted, linux]
                steps:
                  - run: make test
            """))
        found, inv = workflow_audit.audit("w.yml", "jobs: [unclosed\n  - x: {")
        self.assertEqual(found, [])
        self.assertIn("error", inv)


    def test_agent_audit_under_privileged_trigger(self):
        job = """\
            on: %s
            permissions: {contents: read}
            jobs:
              audit:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                    with: {repository: ishaanmanoor/agent-audit, path: aa}
                  - run: python aa/scripts/recon.py .
            %s"""
        self.assertEqual(audit(job % ("pull_request_target", "")), [("privileged-trigger", "medium")])
        self.assertEqual(audit(job % ("pull_request", "")), [])
        secret = "    env:\n                  T: ${{ secrets.TOKEN }}\n"
        self.assertEqual(audit(job % ("pull_request_target", secret)), [("privileged-trigger", "high")])


if __name__ == "__main__":
    unittest.main()
