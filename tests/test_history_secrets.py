"""Secrets in git history: one finding each, with its commit, where it is reachable from, and no value shown."""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import scan  # noqa: E402
import triage  # noqa: E402
from lib.findings import jwt_summary  # noqa: E402


def pat(seed):  # built at run time so no token-shaped text is committed to this repo
    return "ghp_" + hashlib.sha256(seed.encode()).hexdigest()[:36]


def jwt(**claims):
    part = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return ".".join([part({"alg": "HS256", "typ": "JWT"}), part(claims), hashlib.sha256(b"sig").hexdigest()])


class HistoryTest(unittest.TestCase):
    """app.py line 3 holds one key, then a rotated one, then the file is deleted. .env.old holds a JWT."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True) if sys.version_info >= (3, 10) else tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.p = os.path.join(tmp.name, "app")
        os.mkdir(self.p)
        self.raw = tmp.name
        self.git("init", "-q", "-b", "main")
        self.first = self.commit({"app.py": "# caf\u00e9\nif x:\n    token = \"%s\"\n" % pat("one"),
                                  "old.txt": "KEY=%s\n" % jwt(role="service_role", exp=1900000000)})
        self.git("tag", "v1")
        self.second = self.commit({"app.py": "# caf\u00e9\nif x:\n    token = \"%s\"\n" % pat("two")})
        self.git("branch", "release")
        self.commit({"app.py": None, "old.txt": None, "kept.py": "\n\nk = \"%s\"\n" % pat("three")})
        self.commit({"kept.py": "k = \"%s\"\n" % pat("three")})  # moved to line 1

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false",
                               "-C", self.p] + list(args), check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            path = os.path.join(self.p, name)
            if text is None:
                os.remove(path)
            else:
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)
        self.git("add", "-A")
        self.git("commit", "-qm", "change")
        return self.git("rev-parse", "HEAD")

    def hit(self, rule, path, line, col, length, commit, date):
        return {"RuleID": rule, "Description": rule, "File": path, "StartLine": line, "EndLine": line, "StartColumn": col,
                "EndColumn": col + length - 1, "Match": "REDACTED", "Commit": commit, "Date": date}

    def check(self, found):
        by_title = {f["title"].split(":")[0]: f for f in found}
        final, dropped = triage.triage(self.p, [dict(f) for f in found], [])
        self.assertEqual(len(final), 4, [f["title"] for f in final])  # triage keeps the rotated pair apart
        self.assertEqual(dropped, [])
        one = next(f for f in found if self.first[:10] in f["title"] and "jwt" not in f["rule_id"])
        two = by_title["Secret in git history, commit %s" % self.second[:10]]
        token = next(f for f in found if "jwt" in f["rule_id"])
        kept = by_title["Secret in source"]
        self.assertIn("tag v1", one["evidence"])
        self.assertTrue(one["evidence"].startswith("commit %s on " % self.first[:10]))
        self.assertIn("branch release", two["evidence"])
        self.assertNotIn("tag v1", two["evidence"])
        self.assertIn("role service_role; expires 2030-03-17", token["evidence"])
        self.assertEqual((kept["locations"][0]["path"], kept["locations"][0]["start_line"]), ("kept.py", 1))
        self.assertIn("still in the current files", kept["evidence"])
        for f in found:
            self.assertTrue(f["fix"].startswith("Revoke"))
            for secret in (pat("one"), pat("two"), pat("three"), jwt(role="service_role", exp=1900000000)):
                self.assertNotIn(secret[4:9], json.dumps(f))

    def test_recorded_report(self):
        third = self.git("rev-parse", "HEAD~1")
        report = [  # columns as Gitleaks 8.30 gives them: one too high below the first line of a hunk
            self.hit("github-pat", "app.py", 3, 15, 40, self.first, "2026-01-01T00:00:00Z"),
            self.hit("github-pat", "app.py", 3, 14, 40, self.second, "2026-01-02T00:00:00Z"),
            self.hit("jwt", "old.txt", 1, 5, len(jwt(role="service_role", exp=1900000000)), self.first, "2026-01-01T00:00:00Z"),
            self.hit("github-pat", "kept.py", 3, 7, 40, third, "2026-01-03T00:00:00Z"),
            self.hit("github-pat", "kept.py", 1, 6, 40, self.git("rev-parse", "HEAD"), "2026-01-04T00:00:00Z"),
        ]

        def fake(cmd, cwd, timeout, env=None):
            self.assertIn("--redact=100", cmd)
            with open(cmd[cmd.index("--report-path") + 1], "w", encoding="utf-8") as fh:
                json.dump(report, fh)
            return 0, "", ""

        with mock.patch.object(scan, "which", return_value="gitleaks"), mock.patch.object(scan, "run_cmd", fake):
            self.check(scan.gitleaks(self.p, {}, self.raw, {"is_toplevel": True})[1])

    @unittest.skipUnless(shutil.which("gitleaks"), "Gitleaks is needed")
    def test_real_gitleaks(self):
        with mock.patch.object(scan, "which", return_value=shutil.which("gitleaks")):
            self.check(scan.gitleaks(self.p, {}, self.raw, {"is_toplevel": True})[1])
        with open(os.path.join(self.raw, "gitleaks.json"), encoding="utf-8") as fh:
            self.assertIsNone(re.search(r"ghp_|eyJ", fh.read()))


class JwtSummaryTest(unittest.TestCase):
    def test_summary(self):
        self.assertEqual(jwt_summary(jwt(role="anon", exp=1000000000)), "role anon; expired 2001-09-09")
        self.assertEqual(jwt_summary(jwt(scope="read write")), "scope read write; never expires")
        self.assertEqual(jwt_summary(jwt(sub="u", exp="soon")), "no role or scope claim; unreadable expiry")
        self.assertEqual(jwt_summary("not a token"), "")


if __name__ == "__main__":
    unittest.main()
