"""Python dependency scanning against tests/fixtures/python-deps.

The offline tests feed osv() recorded-shape output. Set AGENT_AUDIT_ONLINE=1 to also run the real
osv-scanner (needs network) and check the same expectations end to end.
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures", "python-deps")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import scan  # noqa: E402
import triage  # noqa: E402


def osv_package(name, version, vuln_ids, cvss="7.5"):
    return {"package": {"name": name, "version": version, "ecosystem": "PyPI"},
            "vulnerabilities": [{"id": i, "summary": "issue in %s" % name} for i in vuln_ids],
            "groups": [{"ids": [i], "max_severity": cvss} for i in vuln_ids]}


def osv_output(project, source, packages):
    import json
    return json.dumps({"results": [{"source": {"path": os.path.join(project, source), "type": "lockfile"},
                                    "packages": packages}]})


def run_osv(project, code=1, out="", err=""):
    raw = tempfile.mkdtemp()
    try:
        with mock.patch.object(scan, "which", return_value="osv-scanner"), \
                mock.patch.object(scan, "run_cmd", return_value=(code, out, err)):
            return scan.osv(project, {}, raw)
    finally:
        shutil.rmtree(raw)


def by_name(findings):
    return {f["locations"][0]["symbol"].split(":", 1)[1]: f for f in findings}


class CoverageTest(unittest.TestCase):
    def test_pinned_requirements_are_fully_covered(self):
        cov = scan.dependency_coverage(os.path.join(FIX, "pinned"), {}, {"requirements.txt"})
        self.assertEqual(cov, {"scanned": ["requirements.txt"], "not_checked": [], "unpinned": []})

    def test_poetry_lock_covers_pyproject(self):
        cov = scan.dependency_coverage(os.path.join(FIX, "poetry"), {}, {"poetry.lock"})
        self.assertEqual(cov["not_checked"], [])

    def test_pyproject_without_lockfile_is_not_checked(self):
        cov = scan.dependency_coverage(os.path.join(FIX, "unlocked"), {}, set())
        self.assertEqual(cov["not_checked"], ["pyproject.toml"])
        self.assertIn("NOT CHECKED", scan.coverage_note(cov))

    def test_requirements_with_ranges_are_flagged_unpinned(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "requirements.txt"), "w") as fh:
                fh.write("# comment\n-r base.txt\nflask==2.2.0\nrequests>=2.20\n")
            cov = scan.dependency_coverage(d, {}, {"requirements.txt"})
            self.assertEqual(cov["unpinned"], ["requirements.txt"])
            self.assertIn("guesses", scan.coverage_note(cov))
        finally:
            shutil.rmtree(d)

    def test_excluded_folders_are_ignored(self):
        cov = scan.dependency_coverage(FIX, {"exclude": ["unlocked/**"]}, set())
        self.assertNotIn("unlocked/pyproject.toml", cov["not_checked"])


class OsvTest(unittest.TestCase):
    def test_pinned_vulnerable_and_clean_packages(self):
        project = os.path.join(FIX, "pinned")
        out = osv_output(project, "requirements.txt",
                         [osv_package("jinja2", "2.11.2", ["GHSA-h5c8-rqwp-cp95"]), osv_package("six", "1.17.0", [])])
        status, findings = run_osv(project, out=out)
        self.assertEqual(status["status"], "ran")
        self.assertNotIn("note", status)
        f = by_name(findings)
        self.assertEqual(set(f), {"jinja2"})
        self.assertEqual(f["jinja2"]["locations"][0]["start_line"], 1)
        self.assertEqual(f["jinja2"]["confidence"], "likely")

    def test_poetry_lock_reports_direct_and_transitive(self):
        project = os.path.join(FIX, "poetry")
        out = osv_output(project, "poetry.lock", [
            osv_package("flask", "2.2.0", ["GHSA-m2qf-hxjv-5gpq"]),
            osv_package("werkzeug", "2.2.2", ["GHSA-xg9f-g7g7-2323"]),
            osv_package("jinja2", "3.1.6", [])])
        status, findings = run_osv(project, out=out)
        f = by_name(findings)
        self.assertEqual(set(f), {"flask", "werkzeug"})
        # a lockfile pins the transitive version, so it is not downgraded to a guess
        self.assertEqual(f["werkzeug"]["confidence"], "likely")
        self.assertEqual(status["coverage"]["not_checked"], [])

    def test_missing_lockfile_is_a_coverage_gap_not_a_clean_result(self):
        status, findings = run_osv(os.path.join(FIX, "unlocked"), code=128,
                                   err="No package sources found, --help for usage information.")
        self.assertEqual(findings, [])
        self.assertEqual(status["status"], "ran")
        self.assertEqual(status["coverage"]["not_checked"], ["pyproject.toml"])
        self.assertIn("NOT CHECKED (no lockfile): pyproject.toml", status["note"])


class DevDependencyTest(unittest.TestCase):
    def test_development_only_packages_are_labelled_and_ranked_below_runtime(self):
        import json
        packages = {"": {"name": "app"},
                    "node_modules/runtime-lib": {"version": "1.0.0"},
                    "node_modules/build-tool": {"version": "1.0.0", "dev": True},
                    "node_modules/shared": {"version": "1.0.0"},
                    "node_modules/build-tool/node_modules/shared": {"version": "2.0.0", "dev": True}}
        # a real lockfile is often past 1 MB
        packages.update({"node_modules/filler-%d" % n: {"version": "1.0.0", "integrity": "x" * 100}
                         for n in range(8000)})
        with tempfile.TemporaryDirectory() as project:
            with open(os.path.join(project, "package-lock.json"), "w", encoding="utf-8") as fh:
                json.dump({"lockfileVersion": 3, "packages": packages}, fh)
            found = [osv_package(name, version, ["GHSA-1"], cvss="9.8") for name, version in
                     (("build-tool", "1.0.0"), ("runtime-lib", "1.0.0"), ("shared", "2.0.0"))]
            for p in found:
                p["package"]["ecosystem"] = "npm"
            _, findings = run_osv(project, out=osv_output(project, "package-lock.json", found))
            final, _ = triage.triage(project, findings, [])
        self.assertEqual([(f["locations"][0]["symbol"], f["severity"]) for f in final],
                         [("npm:runtime-lib", "critical"), ("npm:shared", "critical"), ("npm:build-tool", "high")])
        titles = by_name(final)
        self.assertIn("Development-only, advisory critical", titles["build-tool"]["title"])
        for name in ("runtime-lib", "shared"):  # shared is also a runtime dependency
            self.assertNotIn("Development-only", titles[name]["title"])


class PipAuditTest(unittest.TestCase):
    FOUND = '{"dependencies": [{"name": "flask", "version": "2.0.0", "vulns": [{"id": "X-1"}]}]}'

    def audit(self, requirements, output=FOUND):
        """Run pip_audit on a requirements file; return what a stand-in pip-audit was given."""
        given = []

        def fake(cmd, cwd, timeout, env=None):
            with open(cmd[cmd.index("-r") + 1], encoding="utf-8") as fh:
                given.append((cmd, fh.read()))
            return 0, output, ""

        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "requirements.txt"), "w", encoding="utf-8") as fh:
                fh.write(requirements)
            with mock.patch.object(scan, "which", return_value="pip-audit"), mock.patch.object(scan, "run_cmd", fake):
                status, findings = scan.pip_audit(tmp, tmp)
        return given, status, findings

    def test_only_exact_pins_reach_pip_audit_so_nothing_is_installed(self):
        given, status, findings = self.audit(
            "# comment\n--index-url https://packages.example/simple\n--pre\n"
            "flask[async] == 2.0.0 ; python_version > '3'  # web\nDjango==4.2rc1 \\\n    --hash=sha256:00\n"
            "./localpkg\n-e .\n--editable=.\n-r other.txt\n--requirement other.txt\n"
            "git+https://example.com/x.git\nrequests>=2\nsix==1.*\nbad==not-a-version\n"
            "evil==1.0 @ https://example.com/evil.tar.gz\n")
        self.assertEqual([text for _, text in given], ["flask==2.0.0\ndjango==4.2rc1\n"])
        self.assertTrue({"--no-deps", "--disable-pip"} <= set(given[0][0]))
        self.assertIn("NOT CHECKED: 10 requirement(s)", status["note"])
        self.assertEqual(findings[0]["locations"][0]["path"], "requirements.txt")

    def test_versions_of_one_package_are_audited_separately_up_to_a_cap(self):
        given, status, _ = self.audit("b_c==3\n" + "".join("A==%d\n" % i for i in range(9)))
        self.assertEqual([text for _, text in given][:2], ["b-c==3\na==0\n", "a==1\n"])
        self.assertEqual(len(given), scan.PIP_AUDIT_VERSIONS)
        self.assertIn("NOT CHECKED: 4 requirement(s)", status["note"])

    def test_nothing_checked_is_never_reported_as_ran(self):
        given, status, _ = self.audit("flask\n")
        self.assertEqual((given, status["status"]), ([], "skipped"))
        _, status, _ = self.audit("flask==2.0.0\n", output="Traceback ...")
        self.assertEqual(status["status"], "failed")
        self.assertIn("did not finish for requirements.txt", status["note"])
        _, status, _ = self.audit("flask==2.0.0\n",
                                  output='{"dependencies": [{"name": "flask", "skip_reason": "not on PyPI"}]}')
        self.assertEqual(status["status"], "skipped")

    def test_a_crafted_long_line_does_not_stall_the_pattern(self):
        start = time.monotonic()
        scan.exact_pins("a" + " " * 1_000_000 + "!\n" + ("a" + " " * 1900 + "!\n") * 200)
        self.assertLess(time.monotonic() - start, 5)


@unittest.skipUnless(os.environ.get("AGENT_AUDIT_ONLINE") and shutil.which("osv-scanner"),
                     "set AGENT_AUDIT_ONLINE=1 with osv-scanner installed to query OSV")
class OsvLiveTest(unittest.TestCase):
    def scan_copy(self, name):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        project = os.path.join(d, name)
        shutil.copytree(os.path.join(FIX, name), project)
        status, findings = scan.osv(project, {}, d)
        return status, by_name(findings)

    def test_pinned(self):
        status, f = self.scan_copy("pinned")
        self.assertIn("jinja2", f)
        self.assertNotIn("six", f)

    def test_poetry(self):
        status, f = self.scan_copy("poetry")
        self.assertIn("flask", f)
        self.assertIn("werkzeug", f)
        self.assertNotIn("jinja2", f)

    def test_unlocked(self):
        status, f = self.scan_copy("unlocked")
        self.assertEqual(f, {})
        self.assertIn("NOT CHECKED", status.get("note", ""))


if __name__ == "__main__":
    unittest.main()
