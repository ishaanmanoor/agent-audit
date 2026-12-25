"""Supply-chain pack script: planted risks in npm and pip manifests, each beside a safe twin."""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "packs", "core", "checks"))
import scan  # noqa: E402
import supply_chain  # noqa: E402
import triage  # noqa: E402
from lib.findings import validate  # noqa: E402

SHA = "a" * 40
DEPS = {
    "expres": "^4.0.0",                                  # one edit from express
    "preact": "10.0.0",                                  # a real package one edit from react
    "forked": "github:someone/forked",
    "pinned": "git+https://example.com/pinned.git#" + SHA,
    "acme-internal-utils": "1.0.0",
    "@acme/private-ui": "1.0.0",                         # its scope is pinned in .npmrc
    "sharp": "^0.33.0",
    "esbuild": "0.20.0",                                 # install script, but an exact version
}


class SupplyChainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p = self.tmp.name

    def write(self, path, content):
        full = os.path.join(self.p, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(content if isinstance(content, str) else json.dumps(content, indent=2))

    def found(self):
        findings = supply_chain.audit(self.p)
        for f in findings:
            self.assertEqual(validate(f), [], f)
        return findings

    def hits(self):
        return sorted((f["rule_id"].split(".")[-1], f["locations"][0]["path"], f["title"]) for f in self.found())

    def test_npm_manifest_and_lockfile(self):
        self.write(".npmrc", "@acme:registry=https://npm.acme.example/\n")
        self.write("package.json", {"dependencies": DEPS})
        locked = dict(DEPS, sharp="^0.32.0")  # package.json moved on
        self.write("package-lock.json", {"lockfileVersion": 3, "packages": {
            "": {"dependencies": locked},
            "node_modules/sharp": {"version": "0.33.0", "hasInstallScript": True,
                                   "resolved": "https://registry.npmjs.org/sharp/-/sharp-0.33.0.tgz"},
            "node_modules/esbuild": {"version": "0.20.0", "hasInstallScript": True},
            "node_modules/@acme/private-ui": {"version": "1.0.0", "resolved": "https://npm.acme.example/ui.tgz"},
            "node_modules/@other/lib": {"version": "1.0.0", "resolved": "https://npm.other.example/lib.tgz"},
        }})
        got = {(rule, title) for rule, _, title in self.hits()}
        self.assertEqual({rule for rule, _ in got},
                         {"lookalike-name", "unpinned-source", "confusion", "lockfile", "install-script"})
        titles = " | ".join(t for _, t in got)
        for bad in ("expres", "forked", "acme-internal-utils", "sharp", "@other", "out of date"):
            self.assertIn(bad, titles)
        for fine in ("preact", "Dependency pinned ", "@acme", "esbuild"):
            self.assertNotIn(fine, titles)
        self.assertEqual(len(got), 6, got)

    def test_missing_lockfile_and_workspace_lockfile(self):
        self.write("a/package.json", {"dependencies": {"lodash": "4.17.21"}})
        self.assertEqual([h[:2] for h in self.hits()], [("lockfile", "a/package.json")])
        self.write("yarn.lock", "")  # a workspace root lockfile covers the member
        self.assertEqual(self.hits(), [])

    def test_a_malformed_lockfile_does_not_hide_other_findings(self):
        self.write("package.json", {"dependencies": {"expres": "^4.0.0"}})
        for packages in ({"": {"dependencies": ["abc"]}}, {"node_modules/expres": {"resolved": 5}}):
            self.write("package-lock.json", {"packages": packages})
            self.assertIn("lookalike-name", [h[0] for h in self.hits()])

    def test_an_advisory_on_the_next_line_stays_a_separate_finding(self):
        self.write("package.json", {"dependencies": {"expres": "4.0.0", "lodash": "4.0.0"}})
        self.write("yarn.lock", "")
        lodash = scan.dep_finding("osv-scanner", "npm", "lodash", "4.0.0", "high", ["GHSA-1"], [], "package.json")
        lodash["locations"][0]["start_line"] = 4
        final, _ = triage.triage(self.p, self.found() + [lodash], [])
        self.assertEqual(sorted(f["locations"][0]["symbol"] for f in final), ["expres", "npm:lodash"])

    def test_a_token_in_a_dependency_url_never_reaches_the_findings(self):
        url = "git+https://s3cr3ttoken@github.com/acme/tool.git"
        self.write("package.json", {"dependencies": {"tool": url}})
        self.write("package-lock.json", {"packages": {"": {"dependencies": {"tool": "1.0.0"}},
                                                      "node_modules/tool": {"hasInstallScript": True}}})
        self.write("requirements.txt", url + "\n")
        found = self.found()
        self.assertIn("core.deps.install-script", [f["rule_id"] for f in found])
        self.assertNotIn("s3cr3t", json.dumps(found))

    def test_python_requirements(self):
        self.write("requirements.txt", "\n".join([
            "--extra-index-url https://user:hunter2@pypi.acme.example/simple",
            "reqeusts==2.0.0",
            "requests==2.31.0",
            "Python_Dotenv==1.0.0",
            "boto==2.49.0",
            "tool @ git+https://example.com/tool.git",
            "safe @ git+https://example.com/safe.git@" + SHA,
            "--index-url https://pypi.org/simple",
            "# git+https://example.com/commented.git",
        ]) + "\n")
        found = self.found()
        self.assertEqual(sorted((f["rule_id"].split(".")[-1], f["locations"][0]["start_line"]) for f in found),
                         [("confusion", 1), ("lookalike-name", 2), ("unpinned-source", 6)])
        self.assertNotIn("hunter2", json.dumps(found))

    def test_real_packages_near_a_popular_name_are_not_flagged(self):
        for name in ("psycopg", "scapy", "tslint", "enquirer"):
            eco = "npm" if name in ("tslint", "enquirer") else "pypi"
            self.assertIsNone(supply_chain.lookalike(eco, name), name)
        self.assertEqual(supply_chain.lookalike("npm", "crossenv"), "cross-env")

    def test_poetry_without_a_lockfile(self):
        self.write("pyproject.toml", "[tool.poetry.dependencies]\nflask = \"^3.0\"\n")
        self.assertEqual([h[0] for h in self.hits()], ["lockfile"])
        self.write("poetry.lock", "")
        self.assertEqual(self.hits(), [])

    def test_a_library_pyproject_needs_no_lockfile(self):
        self.write("pyproject.toml", "[project]\ndependencies = [\"flask>=3\"]\n")
        self.assertEqual(self.hits(), [])


if __name__ == "__main__":
    unittest.main()
