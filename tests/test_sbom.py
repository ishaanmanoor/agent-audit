"""CycloneDX SBOM from lockfiles, with OSV vulnerabilities linked to components."""
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib import sbom  # noqa: E402

FILES = {
    "web/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "web"},
        "node_modules/express": {"version": "4.17.1"},
        "node_modules/@types/node": {"version": "20.1.0", "dev": True},
        "node_modules/express/node_modules/debug": {"version": "2.6.9"},
        "node_modules/local-lib": {"link": True, "resolved": "../lib"}}}),
    "web/node_modules/left-pad/package-lock.json": json.dumps({"packages": {"node_modules/x": {"version": "1.0.0"}}}),
    "ui/yarn.lock": '# yarn lockfile v1\n\n"lodash@^4.17.0":\n  version "4.17.20"\n  resolved "https://x"\n\n'
                    '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.22.5"\n',
    "api/poetry.lock": '[[package]]\nname = "Django"\nversion = "4.2.1"\ncategory = "main"\n\n'
                       '[[package]]\nname = "pytest"\nversion = "7.4.0"\ncategory = "dev"\n\n[metadata]\nlock-version = "2.0"\n',
    "api/requirements.txt": "requests==2.31.0\nflask>=2.0\n# comment\nuvicorn[standard]==0.23.1 ; python_version > '3.8'\n",
    "rails/Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.7)\n    nokogiri (1.15.4-x86_64-linux)\n"
                          "      racc (~> 1.4)\n\nPLATFORMS\n  ruby\n",
    "php/composer.lock": json.dumps({"packages": [{"name": "guzzlehttp/guzzle", "version": "7.5.0"}],
                                     "packages-dev": [{"name": "phpunit/phpunit", "version": "v10.2.0"}]}),
    "svc/go.mod": "module example.com/svc\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n"
                  "\tgolang.org/x/net v0.10.0 // indirect\n)\n",
    "cli/Cargo.lock": 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.188"\n',
}


class SbomTest(unittest.TestCase):
    def setUp(self):
        self.project = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.project, True)
        for rel, text in FILES.items():
            path = os.path.join(self.project, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)

    def osv(self):
        return {"results": [{"source": {"path": os.path.join(self.project, "web", "package-lock.json")},
                             "packages": [{"package": {"name": "express", "version": "4.17.1", "ecosystem": "npm"},
                                           "vulnerabilities": [{"id": "GHSA-rv95-896h-c2vc", "summary": "Open redirect",
                                                                "aliases": ["CVE-2024-29041"]}],
                                           "groups": [{"ids": ["GHSA-rv95-896h-c2vc"], "max_severity": "6.1"}]},
                                          {"package": {"name": "jinja2", "version": "2.10", "ecosystem": "PyPI"},
                                           "vulnerabilities": [{"id": "PYSEC-2019-217"}],
                                           "groups": [{"ids": ["PYSEC-2019-217"], "max_severity": "9.8"}]}]}]}

    def test_components_from_every_lockfile(self):
        bom, errors = sbom.build(self.project, self.osv(), tool_version="1.2.3", timestamp="2026-12-13T00:00:00+00:00")
        self.assertEqual(errors, [])
        self.assertEqual(sbom.check(bom), [])
        by = {c["purl"]: c for c in bom["components"]}
        for p in ["pkg:npm/express@4.17.1", "pkg:npm/%40types/node@20.1.0", "pkg:npm/debug@2.6.9",
                  "pkg:npm/lodash@4.17.20", "pkg:npm/%40babel/core@7.22.5", "pkg:pypi/django@4.2.1",
                  "pkg:pypi/pytest@7.4.0", "pkg:pypi/requests@2.31.0", "pkg:pypi/uvicorn@0.23.1",
                  "pkg:gem/rack@2.2.7", "pkg:gem/nokogiri@1.15.4", "pkg:composer/guzzlehttp/guzzle@7.5.0",
                  "pkg:composer/phpunit/phpunit@10.2.0", "pkg:golang/github.com/gin-gonic/gin@v1.9.0",
                  "pkg:golang/golang.org/x/net@v0.10.0", "pkg:cargo/serde@1.0.188"]:
            self.assertIn(p, by)
        self.assertNotIn("pkg:npm/x@1.0.0", by)  # node_modules is never read
        self.assertFalse(any(c["name"] == "flask" or c["name"] == "local-lib" for c in by.values()))
        self.assertEqual(by["pkg:npm/%40types/node@20.1.0"]["scope"], "optional")
        self.assertEqual(by["pkg:pypi/pytest@7.4.0"]["scope"], "optional")
        self.assertEqual(by["pkg:npm/express@4.17.1"]["scope"], "required")
        props = {p["name"]: p["value"] for p in by["pkg:pypi/django@4.2.1"]["properties"]}
        self.assertEqual(props, {"agent-audit:ecosystem": "pypi", "agent-audit:source": "api/poetry.lock"})
        self.assertEqual(bom["metadata"]["tools"]["components"][0]["version"], "1.2.3")

    def test_osv_results_link_to_components(self):
        bom, _ = sbom.build(self.project, self.osv())
        vulns = {v["id"]: v for v in bom["vulnerabilities"]}
        express = vulns["GHSA-rv95-896h-c2vc"]
        self.assertEqual(express["affects"], [{"ref": "pkg:npm/express@4.17.1"}])
        self.assertEqual((express["ratings"][0]["score"], express["ratings"][0]["severity"]), (6.1, "medium"))
        self.assertEqual(express["references"][0]["id"], "CVE-2024-29041")
        # a package only OSV knows about is added so the link resolves
        self.assertEqual(vulns["PYSEC-2019-217"]["affects"], [{"ref": "pkg:pypi/jinja2@2.10"}])
        self.assertEqual(sbom.check(bom), [])

    def test_check_catches_broken_documents(self):
        bom, _ = sbom.build(self.project)
        self.assertNotIn("vulnerabilities", bom)
        bom["specVersion"] = "1.4"
        bom["components"][0]["type"] = "gadget"
        bom["vulnerabilities"] = [{"id": "X", "affects": [{"ref": "pkg:npm/nope@1"}]}]
        problems = " ".join(sbom.check(bom))
        for word in ("specVersion", "type", "unknown ref"):
            self.assertIn(word, problems)

    def test_unreadable_lockfile_is_reported(self):
        with open(os.path.join(self.project, "php", "composer.lock"), "w", encoding="utf-8") as fh:
            fh.write("{not json")
        bom, errors = sbom.build(self.project)
        self.assertEqual(len(errors), 1)
        self.assertIn("php/composer.lock", errors[0])
        self.assertTrue(bom["components"])

    def test_pnpm_json_lockfile_lists_the_project_not_just_pnpm(self):
        text = ("---\nlockfileVersion: '9.0'\n\npackages:\n\n  '@pnpm/exe@12.0.0':\n    resolution: {integrity: x}\n"
                '\n---\n{\n\t"packages": {\n\t\t"@a/b@1.2.3": {},\n\t\t"c@2.0.0": {},\n\t},\n}\n')
        self.assertEqual(sbom._pnpm_lock(text), [("@a/b", "1.2.3", False), ("c", "2.0.0", False)])


if __name__ == "__main__":
    unittest.main()
