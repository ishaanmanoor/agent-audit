import json
import os
import shutil
import subprocess
import sysconfig
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "ruby-rails-app")
EXPECTED = os.path.join(ROOT, "tests", "expected", "ruby-rails-app.json")
RULES = os.path.join(ROOT, "packs", "ruby-rails", "checks", "semgrep", "ruby-rails.yml")
SEMGREP = shutil.which("semgrep")
if not SEMGREP:
    script_dirs = [sysconfig.get_path("scripts")]
    if os.name == "nt":
        script_dirs.append(sysconfig.get_path("scripts", scheme="nt_user"))
    for script_dir in script_dirs:
        names = ("pysemgrep.exe", "semgrep.exe") if os.name == "nt" else ("semgrep",)
        for name in names:
            candidate = os.path.join(script_dir, name)
            if os.path.isfile(candidate):
                SEMGREP = candidate
                break
        if SEMGREP:
            break


class RailsSemgrepTest(unittest.TestCase):
    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_rules_find_planted_bugs_and_skip_safe_twins(self):
        import eval_fixture

        with tempfile.TemporaryDirectory() as temp:
            project = os.path.join(temp, "ruby-rails-app")
            shutil.copytree(FIXTURE, project)
            proc = subprocess.run(
                [SEMGREP, "scan", "--json", "--metrics=off", "--quiet",
                 "--disable-version-check", "--config", RULES, "ruby-rails-app"],
                cwd=temp, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", timeout=120,
            )
            self.assertIn(proc.returncode, (0, 1), proc.stderr + "\n" + proc.stdout)
            data = json.loads(proc.stdout)

        findings = []
        for result in data.get("results", []):
            extra = result.get("extra", {})
            metadata = (extra.get("metadata") or {}).get("agent_audit") or {}
            path = result.get("path", "").replace("\\", "/")
            if "ruby-rails-app/" in path:
                path = path.rsplit("ruby-rails-app/", 1)[-1]
            findings.append({
                "id": result.get("check_id", "unknown"),
                "title": extra.get("message", ""),
                "area": metadata.get("area", "config"),
                "severity": metadata.get("severity", "medium"),
                "confidence": metadata.get("confidence", "suspected"),
                "locations": [{
                    "path": path,
                    "start_line": result.get("start", {}).get("line"),
                    "end_line": result.get("end", {}).get("line"),
                }],
            })

        with open(EXPECTED, encoding="utf-8") as fh:
            expected = json.load(fh)
        result = eval_fixture.evaluate(findings, expected)
        self.assertEqual(result["missed"], [], result)
        self.assertEqual(result["decoys_flagged"], [], result)
        self.assertEqual(len(findings), len(expected["must_find"]), findings)


if __name__ == "__main__":
    unittest.main()
