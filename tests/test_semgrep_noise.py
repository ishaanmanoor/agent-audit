"""Patterns that look like bugs to Semgrep and are not, next to ones that are."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from pack_fixture import ROOT, SEMGREP

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import scan  # noqa: E402
import triage  # noqa: E402

RUNS_SHELL = {
    "require.js": "const { exec, spawn } = require('child_process');\nexec(cmd, done);\n",
    "import.mjs": "import { exec } from 'node:child_process';\nexec(`ls ${dir}`);\n",
    "alias.mjs": "import { exec as run } from 'child_process';\nrun(cmd);\n",
    "module.js": "const cp = require('node:child_process');\nfunction f(c) { cp.exec(c); }\n",
    "star.ts": "import * as cp from 'child_process';\ncp.execSync(cmd);\n",
    "inline.js": "require('child_process').exec(cmd);\n",
    "promise.js": "const { exec } = require('child_process');\nconst run = require('util').promisify(exec);\nrun(cmd);\n",
}
NO_SHELL = {
    "regex.js": "const RE = /a(b)/g;\nmodule.exports = name => RE.exec(name);\n",
    "regex-arg.js": "const cp = require('child_process');\nfunction f(re, s) { return re.exec(s); }\ncp.exec('ls');\n",
    "db.js": "const db = new Database(file);\ndb.exec(schema);\ndb.execSync(schema);\n",
    "own.js": "const { exec } = require('./db');\nexec(sql);\n",
}


class CommandInjectionRuleTest(unittest.TestCase):
    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_only_child_process_exec(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in dict(RUNS_SHELL, **NO_SHELL).items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
            p = subprocess.run([SEMGREP, "scan", "--json", "--metrics=off", "--quiet", "--disable-version-check", "--config",
                                os.path.join(ROOT, "packs", "core", "checks", "semgrep", "core.yml"), "."],
                               cwd=d, capture_output=True, text=True, encoding="utf-8", timeout=300)
        data = json.loads(p.stdout)
        self.assertEqual(data["errors"], [])
        hits = {os.path.basename(r["path"]) for r in data["results"] if r["check_id"].endswith("js-command-injection")}
        self.assertEqual(hits, set(RUNS_SHELL))


class RegistryNoiseTest(unittest.TestCase):
    ACTION = "yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag"
    INTEGRITY = "html.security.audit.missing-integrity.missing-integrity"

    def triaged(self, files, hits, scripts=()):
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
            out = json.dumps({"results": [
                {"check_id": rule, "path": path, "start": {"line": line}, "end": {"line": line},
                 "extra": {"message": "m", "severity": "WARNING", "lines": "requires login", "metadata": {}}}
                for rule, path, line in hits]})
            with mock.patch.object(scan, "which", return_value="semgrep"), \
                    mock.patch.object(scan, "run_cmd", return_value=(0, out, "")):
                found = scan.semgrep(d, ["core"], {}, d, False)[1]
            for script in scripts:
                path = os.path.join(d, "out.json")
                subprocess.run([sys.executable, os.path.join(ROOT, *script.split("/")), d, "--out", path],
                               check=True, capture_output=True)
                with open(path, encoding="utf-8") as fh:
                    found += json.load(fh)
            return triage.triage(d, found, [])

    def test_canonical_link_is_dropped_and_a_stylesheet_is_kept(self):
        page = ('<link rel="canonical" href="https://a.example/">\n<link href="https://cdn.example/a.css" rel="stylesheet">\n'
                '<script src="https://cdn.example/a.js"></script>\n')
        final, dropped = self.triaged({"public/a.html": page}, [(self.INTEGRITY, "public/a.html", n) for n in (1, 2, 3)])
        self.assertEqual([f["locations"][0]["start_line"] for f in final], [2, 3])
        self.assertEqual([(d["line"], d["reason"]) for d in dropped], [(1, "suspected low")])

    def test_one_unpinned_action_is_one_finding(self):
        path = ".github/workflows/ci.yml"
        flow = ("on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@v4\n      - uses: someone/tool@v1\n")
        final, dropped = self.triaged({path: flow}, [(self.ACTION, path, 8), (self.ACTION, path, 9)],
                                      ["packs/github-actions/checks/workflow_audit.py"])
        self.assertEqual([f["locations"][0]["start_line"] for f in final], [9], final)
        self.assertEqual([(d["line"], d["reason"]) for d in dropped], [(8, "suspected low")])


if __name__ == "__main__":
    unittest.main()
