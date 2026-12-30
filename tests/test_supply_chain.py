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

    def stale(self):
        return [f["description"].split(" for: ")[1].split(". ")[0] for f in self.found()
                if "out of date" in f["title"]]

    def test_js_lockfiles_out_of_date_and_registries(self):
        deps = {"lodash": "^4.17.21", "@acme/ui": "^1.0.0", "@other/lib": "^1.0.0", "esbuild": "^0.20.0"}
        pnpm = "lockfileVersion: '6.0'\n\nimporters:\n\n  .:\n    dependencies:\n" + "".join(
            "      '%s':\n        specifier: %s\n        version: 1.0.0\n" % kv for kv in deps.items()) + (
            "\npackages:\n\n  /esbuild@0.20.0:\n    resolution: {integrity: sha512-x}\n    requiresBuild: true\n"
            "\n  /@acme/ui@1.0.0:\n    resolution: {integrity: sha512-x, tarball: https://npm.acme.example/ui.tgz}\n"
            "\n  /@other/lib@1.0.0:\n    resolution: {integrity: sha512-x, tarball: https://npm.other.example/l.tgz}\n")
        pnpm13 = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\n---\n" + json.dumps({
            "projects": {".": {"dependencies": {n: s if n == "esbuild" else {"specifier": s, "version": "1.0.0"}
                                                 for n, s in deps.items()}}},
            "packages": {"@acme/ui@1.0.0": {"tarball": "https://npm.acme.example/ui.tgz"},
                         "@other/lib@1.0.0": {"tarball": "https://npm.other.example/l.tgz"}}}, indent=1)
        yarn1 = "# yarn lockfile v1\n\n" + "".join(
            '"%s@%s":\n  version "1.0.0"\n  resolved "https://%s/x.tgz#abc"\n\n' % (n, s, {
                "@acme/ui": "npm.acme.example", "@other/lib": "npm.other.example"}.get(n, "registry.yarnpkg.com"))
            for n, s in deps.items())
        berry = "__metadata:\n  version: 8\n\n" + "".join(
            '"%s@npm:%s":\n  version: 1.0.0\n  resolution: "%s@npm:1.0.0%s"\n\n' % (n, s, n, {
                "@acme/ui": "::__archiveUrl=https%3A%2F%2Fnpm.acme.example%2Fui.tgz",
                "@other/lib": "::__archiveUrl=https%3A%2F%2Fnpm.other.example%2Fl.tgz"}.get(n, "")) for n, s in deps.items())
        bun = '{"workspaces": {"": {"dependencies": %s,},},\n "packages": {\n%s}}' % (json.dumps(deps), "".join(
            '"%s": ["%s@1.0.0", "%s", {}, "sha512-x"],\n' % (n, n, {
                "@acme/ui": "https://npm.acme.example/ui.tgz", "@other/lib": "https://npm.other.example/l.tgz"}.get(n, ""))
            for n in deps))
        for lock, text in (("pnpm-lock.yaml", pnpm), ("pnpm-lock.yaml", pnpm13), ("yarn.lock", yarn1),
                           ("yarn.lock", berry), ("bun.lock", bun)):
            with self.subTest(lock=lock, start=text[:20]):
                self.write(".npmrc", "@acme:registry=https://npm.acme.example/\n")
                self.write(lock, text)
                self.write("package.json", {"dependencies": deps})
                want = [("confusion", lock)] + ([("install-script", "package.json")] if text is pnpm else [])
                found = self.found()
                self.assertEqual(sorted((f["rule_id"].split(".")[-1], f["locations"][0]["path"]) for f in found), want)
                self.assertEqual(found[-1]["locations"][0]["symbol"], "@other")
                self.write("package.json", {"dependencies": dict(deps, lodash="^5.0.0")})
                self.assertEqual(self.stale(), ["lodash"])
            os.remove(os.path.join(self.p, lock))

    def test_yarn_workspaces_resolutions_and_strangers_are_not_stale(self):
        self.write("package.json", {"workspaces": ["packages/*"], "resolutions": {"a/**/left": "2.0.0"},
                                    "dependencies": {"left": "^1.0.0", "@my/b": "1.0.0"}})
        self.write("packages/b/package.json", {"name": "@my/b", "dependencies": {"right": "^1.0.0"}})
        self.write("packages/b/example/package.json", {"dependencies": {"stranger": "^1.0.0"}})
        self.write("yarn.lock", 'other@^1.0.0:\n  version "1.0.0"\n')
        self.assertEqual(self.stale(), ["right"])

    def test_python_locks_and_lookalikes_in_pyproject(self):
        self.write("pyproject.toml", """[project]
name = "app"
dependencies = [
    "flask[async]>=3",  # web "quoted"
    "reqeusts==2.31.0",
    "Typing_Extensions==4.1.0",
]
[project.optional-dependencies]
all = ["app[x]", "missing-one"]
[dependency-groups]
dev = [{include-group = "lint"}, "pytest"]
[tool.other]
list = ["not-a-dependency"]
""")
        self.write("uv.lock", "".join('[[package]]\nname = "%s"\nversion = "%s"\n\n' % p for p in (
            ("flask", "3.0.0"), ("reqeusts", "2.31.0"), ("typing-extensions", "4.0.0"), ("pytest", "8.0.0"))))
        self.assertEqual(self.stale(), ["Typing_Extensions, missing-one"])
        self.assertEqual([h[2] for h in self.hits() if h[0] == "lookalike-name"],
                         ["Dependency reqeusts is one edit from the popular package requests"])
        # another project under the same root is not a member, even when its name is locked from the registry
        self.write("vendored/pyproject.toml", '[project]\nname = "flask"\ndependencies = ["werkzeug"]\n')
        self.assertEqual(len(self.stale()), 1)
        with open(os.path.join(self.p, "uv.lock"), "a", encoding="utf-8") as fh:
            fh.write('[[package]]\nname = "flask"\nversion = "1.0.0"\nsource = { editable = "vendored" }\n')
        self.assertIn("werkzeug", self.stale())

    def test_pipfile_lock(self):
        self.write("Pipfile", '[packages]\nflask = "*"\nlocal = {path = "."}\n[requires]\npython_version = "3.12"\n')
        self.write("Pipfile.lock", {"default": {"flask": {"version": "==3.0.0"}}, "develop": {}})
        self.assertEqual(self.hits(), [])
        self.write("Pipfile", '[packages]\nflask = "*"\nredis = "*"\n')
        self.assertEqual(self.stale(), ["redis"])

    def test_cargo(self):
        self.write("Cargo.toml", """[package]
name = "app"
[dependencies]
serde = "1"
alias = { package = "real", version = "1" }
shared.workspace = true
moving = { git = "https://example.com/m" }
[dependencies.fixed]
git = "https://example.com/f"
rev = "%s"
""" % SHA)
        self.write("src/main.rs", "fn main() {}\n")
        self.assertEqual(sorted(h[0] for h in self.hits()), ["lockfile", "unpinned-source"])
        lock = "".join('[[package]]\nname = "%s"\nversion = "1.0.0"\n\n' % n
                       for n in ("app", "real", "moving", "fixed"))
        self.write("Cargo.lock", lock)
        self.assertEqual(self.stale(), ["serde"])
        self.assertEqual([f["locations"][0]["symbol"] for f in self.found() if "source" in f["rule_id"]], ["moving"])

    def test_bundler(self):
        self.write("Gemfile", 'gem "rails", "~> 7.1"\ngem "moving",\n  github: "a/b"\n'
                              'gem "fixed", git: "https://example.com/f", ref: "%s"\n' % SHA)
        self.assertEqual(sorted(h[0] for h in self.hits()), ["lockfile", "unpinned-source"])
        self.write("Gemfile.lock", "DEPENDENCIES\n  fixed!\n  moving!\n\nBUNDLED WITH\n   2.5.0\n")
        self.assertEqual(self.stale(), ["rails"])
        self.write("Gemfile", 'if ENV["X"]\n  gem "rails"\nend\n')
        self.assertEqual(self.hits(), [])

    def test_composer(self):
        manifest = {"type": "project", "require": {"php": "^8.2", "a/one": "^1.0", "a/moving": "dev-main",
                    "a/fixed": "dev-main#" + SHA}, "require-dev": {"roave/security-advisories": "dev-latest"}}
        self.write("composer.json", manifest)
        self.assertEqual(sorted(h[0] for h in self.hits()), ["lockfile", "unpinned-source"])
        self.write("composer.lock", {"packages": [{"name": "a/moving", "replace": {"A/Fixed": "*"}}],
                                     "packages-dev": [{"name": "roave/security-advisories"}]})
        self.assertEqual(self.stale(), ["a/one"])

    def test_go(self):
        self.write("go.mod", "module example.com/app\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.1.0 // indirect\n"
                             "\texample.com/c v1.0.0\n)\n\nexclude example.com/d v1.0.0\n\nreplace example.com/c => ../c\n")
        self.assertEqual([h[0] for h in self.hits()], ["lockfile"])
        self.write("go.sum", "example.com/a v1.0.0 h1:x=\nexample.com/a v1.0.0/go.mod h1:x=\nexample.com/b v1.0.0/go.mod h1:x=\n")
        self.assertEqual(self.stale(), ["example.com/b"])


if __name__ == "__main__":
    unittest.main()
