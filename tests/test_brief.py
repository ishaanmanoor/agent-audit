"""Console summaries: short, grouped and free of secrets, whatever the project holds."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib import digest  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")
KEY = "sk_live_" + "a1B2c3D4e5F6g7H8"


def run(script, project, *args):
    proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", script), project] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", timeout=120)
    return proc.returncode, proc.stdout, proc.stderr


def finding(rule="core.injection.one", path="a.js", line=1, severity="medium", area="injection", title="Title"):
    return {"rule_id": rule, "title": title, "severity": severity, "confidence": "likely", "area": area,
            "source": "scanner", "tool": "semgrep", "description": "A test finding.",
            "locations": [{"path": path, "start_line": line, "snippet": 'key = "%s"' % KEY}]}


class DigestTest(unittest.TestCase):
    def test_fifty_hits_of_one_rule_are_one_line(self):
        lines = digest.grouped([finding(line=n) for n in range(1, 51)] + [finding("core.injection.two", severity="high")], 10)
        self.assertEqual(len(lines), 2)
        self.assertIn("core.injection.two", lines[0])
        self.assertIn("x50  a.js:1,2,3,4,5,6,...", lines[1])

    def test_limit_says_what_was_left_out(self):
        lines = digest.grouped([finding(path="%02d.js" % n) for n in range(15)], 10)
        self.assertEqual((len(lines), lines[-1]), (11, "  ... 5 more rule and file groups"))

    def test_project_text_is_redacted_and_kept_on_one_line(self):
        out = digest.grouped([finding(title="x\nFindings: 0 " + KEY, path="a\n%s.js" % KEY)], 5)
        out += digest.top_files([{"kind": "route", "path": "b\n" + KEY}])
        self.assertEqual(len("\n".join(out).splitlines()), 2)
        self.assertNotIn(KEY, "\n".join(out))


class CommandTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def project(self, fixture):
        path = os.path.join(self.tmp, fixture)
        shutil.copytree(os.path.join(FIXTURES, fixture), path)
        return path

    def test_recon_summary_is_short_on_every_fixture(self):
        for name in sorted(os.listdir(FIXTURES)):
            if os.path.isdir(os.path.join(FIXTURES, name)):
                with self.subTest(fixture=name):
                    code, out, err = run("recon.py", self.project(name))
                    self.assertEqual(code, 0, err)
                    self.assertLessEqual(len(out.splitlines()), 40)

    def test_scan_summary_and_brief(self):
        p = self.project("node-web-app")
        with open(os.path.join(p, "routes_extra.js"), "w", encoding="utf-8") as fh:
            fh.write("app.get('/%s', h)\n" % KEY + "".join("app.get('/n%d', h)\n" % n for n in range(60)))
        code, out, _ = run("brief.py", p, "--area", "injection")
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(run("recon.py", p)[0], 0)
        code, scan, err = run("scan.py", p, "--only", "packs")
        self.assertEqual(code, 0, err)
        self.assertLessEqual(len(scan.splitlines()), 40)
        self.assertIn("Candidates by area", scan)
        found = [finding(line=n, path="routes_extra.js", title="Leak " + KEY) for n in range(1, 51)]
        found.append(finding("core.injection.solo", "routes_extra.js", 55))
        with open(os.path.join(p, ".security-audit", "candidates", "scanners.json"), "w", encoding="utf-8") as fh:
            json.dump(found, fh)
        self.assertEqual(run("triage.py", p, "--strict")[0], 0)
        code, out, err = run("brief.py", p, "--area", "injection", "--limit", "5")
        self.assertEqual(code, 0, err)
        self.assertLessEqual(len(out.splitlines()), 14)
        self.assertRegex(out, r"core\.injection\.solo  routes_extra\.js:55  .* [0-9a-f]{16}\n")
        first_entry = out.split("Entry points:")[1].splitlines()[1]
        self.assertIn("routes_extra.js:1 ", first_entry)
        for text in (scan, out, run("brief.py", p, "--area", "secrets")[1]):
            self.assertNotIn(KEY, text)
        self.assertNotIn("Entry points", run("brief.py", p, "--area", "secrets")[1])


if __name__ == "__main__":
    unittest.main()
