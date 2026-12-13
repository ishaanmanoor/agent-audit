import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest

import fixture_checks

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "laravel-app")
EXPECTED = os.path.join(ROOT, "tests", "expected", "laravel-app.json")
RULES = os.path.join(ROOT, "packs", "laravel", "checks", "semgrep", "laravel.yml")
RECON = os.path.join(ROOT, "scripts", "recon.py")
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


class LaravelPackTest(unittest.TestCase):
    def test_fixture_text_is_unannotated(self):
        fixture_checks.assert_fixture_unannotated(self, FIXTURE)

    def test_recon_loads_pack_from_fixture(self):
        with tempfile.TemporaryDirectory() as temp:
            project = os.path.join(temp, "laravel-app")
            output = os.path.join(temp, "recon.json")
            shutil.copytree(FIXTURE, project)
            proc = subprocess.run(
                [sys.executable, RECON, project, "--out", output],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(output, encoding="utf-8") as fh:
                recon = json.load(fh)
        self.assertIn("laravel", {pack["name"] for pack in recon["packs"]})

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_scanner_matches_keyed_regions(self):
        import eval_fixture

        with tempfile.TemporaryDirectory() as temp:
            project = os.path.join(temp, "laravel-app")
            shutil.copytree(FIXTURE, project)
            proc = subprocess.run(
                [SEMGREP, "scan", "--json", "--metrics=off", "--quiet",
                 "--disable-version-check", "--config", RULES, "laravel-app"],
                cwd=temp, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", timeout=120,
            )
            self.assertIn(proc.returncode, (0, 1), proc.stderr + "\n" + proc.stdout)
            data = json.loads(proc.stdout)
        self.assertEqual(data.get("errors", []), [], data)

        findings = []
        for result in data.get("results", []):
            extra = result.get("extra", {})
            metadata = (extra.get("metadata") or {}).get("agent_audit") or {}
            path = result.get("path", "").replace("\\", "/")
            if "laravel-app/" in path:
                path = path.rsplit("laravel-app/", 1)[-1]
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
        scanner_expected = dict(expected)
        scanner_expected["must_find"] = [item for item in expected["must_find"] if item.get("semgrep", True)]
        result = eval_fixture.evaluate(findings, scanner_expected)
        self.assertEqual(result["missed"], [], result)
        self.assertEqual(result["decoys_flagged"], [], result)
        self.assertEqual(len(findings), len(scanner_expected["must_find"]), findings)
        manual = [item for item in expected["must_find"] if not item.get("semgrep", True)]
        self.assertGreaterEqual(len(manual), 2)


if __name__ == "__main__":
    unittest.main()
