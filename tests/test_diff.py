import hashlib
import json
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
sys.path.insert(0, SCRIPTS)
import scan  # noqa: E402
import triage  # noqa: E402
from lib import diff  # noqa: E402

# Planted bugs for the scanner to find: written to a temp repo, never executed.
OLD_APP = """import os

def old_ping(host):
    os.system("ping " + host)

def check(user):
    if not user.is_admin:
        raise PermissionError
    return True
"""
NEW_BUG = """
def new_lookup(db, name):
    return db.execute("SELECT * FROM users WHERE name = '%s'" % name)
"""


def git(project, *args):
    subprocess.run(["git", "-C", project, "-c", "user.name=t", "-c", "user.email=t@example.com",
                    "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"] + list(args),
                   check=True, capture_output=True)


def write(project, path, text):
    with open(os.path.join(project, path), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def run(script, *args):
    return subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                          capture_output=True, text=True, encoding="utf-8")


def finding(line, rule="core.injection.command", **extra):
    return dict({"rule_id": rule, "title": "bug at %d" % line, "severity": "high", "confidence": "likely",
                 "area": "injection", "source": "agent", "description": "planted for the test",
                 "locations": [{"path": "app.py", "start_line": line}]}, **extra)


@unittest.skipUnless(shutil.which("git"), "git not installed")
class DiffModeTest(unittest.TestCase):
    """A base commit with an old bug, and a branch that adds one bug and touches an unrelated file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True) if sys.version_info >= (3, 10) \
            else tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p = self.tmp.name
        git(self.p, "init", "-q")
        git(self.p, "symbolic-ref", "HEAD", "refs/heads/main")
        write(self.p, "app.py", OLD_APP)
        write(self.p, "other.py", "X = 1\n")
        write(self.p, "requirements.txt", "flask==2.0.0\n")
        git(self.p, "add", "-A")
        git(self.p, "commit", "-qm", "base")
        git(self.p, "checkout", "-qb", "feature")
        write(self.p, "app.py", OLD_APP + NEW_BUG)
        write(self.p, "other.py", "X = 2\n")
        git(self.p, "commit", "-qam", "change")

    def out(self, name):
        with open(os.path.join(self.p, ".security-audit", name), encoding="utf-8") as fh:
            return json.load(fh)

    def test_recon_records_changed_files_and_hunks_from_the_default_branch(self):
        proc = run("recon.py", self.p, "--diff")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        d = self.out("recon.json")["diff"]
        self.assertEqual((d["base_ref"], d["dirty"], d["deleted"]), ("main", False, []))
        self.assertEqual(sorted(d["files"]), ["app.py", "other.py"])
        self.assertTrue(diff.touches(d, {"path": "app.py", "start_line": 12}))
        self.assertFalse(diff.touches(d, {"path": "app.py", "start_line": 4}))
        self.assertFalse(diff.touches(d, {"path": "requirements.txt", "start_line": 1}))

    def test_uncommitted_new_and_deleted_lines_are_part_of_the_change(self):
        write(self.p, "app.py", OLD_APP.replace("    if not user.is_admin:\n        raise PermissionError\n", ""))
        write(self.p, "new file.py", "a = 1\nb = 2\n")
        os.remove(os.path.join(self.p, "other.py"))
        d = diff.compute(self.p)
        self.assertTrue(d["dirty"])
        self.assertEqual(d["deleted"], ["other.py"])
        self.assertTrue(diff.touches(d, {"path": "new file.py", "start_line": 2}))
        self.assertTrue(diff.touches(d, {"path": "app.py", "start_line": 6, "end_line": 7}))  # the removed guard
        self.assertFalse(diff.touches(d, {"path": "app.py", "start_line": 4}))

    def test_a_bad_base_stops_before_the_previous_run_is_touched(self):
        os.makedirs(os.path.join(self.p, ".security-audit"))
        write(self.p, ".security-audit/findings.json", "{}")
        for bad in ("nope", "--output=x"):
            proc = run("recon.py", self.p, "--diff=" + bad)
            self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertTrue(os.path.isfile(os.path.join(self.p, ".security-audit", "findings.json")))

    def test_reading_the_diff_does_not_run_the_repos_filters(self):
        marker = os.path.join(self.p, "ran").replace("\\", "/")
        write(self.p, ".gitattributes", "*.py filter=evil\n")
        git(self.p, "config", "filter.evil.clean", "touch '%s'; cat" % marker)
        write(self.p, "other.py", "X = 3\n")
        diff.compute(self.p)
        self.assertFalse(os.path.exists(marker))
        self.assertIn("filter.evil.clean", diff.safe_env(self.p).values())

    def test_an_oddly_named_filter_is_refused_not_run(self):
        marker = os.path.join(self.p, "ran").replace("\\", "/")
        write(self.p, ".gitattributes", "*.py filter=e\x0cvil\n")
        git(self.p, "config", "filter.e\x0cvil.clean", "touch '%s'; cat" % marker)
        write(self.p, "other.py", "X = 3\n")
        with self.assertRaises(diff.DiffError):
            diff.compute(self.p)
        self.assertFalse(os.path.exists(marker))

    def test_gitattributes_cannot_hide_changed_lines(self):
        write(self.p, ".gitattributes", "app.py -diff\n")
        git(self.p, "add", "-A")
        git(self.p, "commit", "-qm", "hide")
        d = diff.compute(self.p)
        self.assertTrue(diff.touches(d, {"path": "app.py", "start_line": 12}))
        self.assertFalse(diff.touches(d, {"path": "app.py", "start_line": 4}))

    def test_only_an_exact_rename_has_no_changed_lines(self):
        git(self.p, "mv", "requirements.txt", "reqs.txt")
        os.chmod(os.path.join(self.p, "reqs.txt"), 0o644)
        self.assertEqual(diff.compute(self.p)["files"]["reqs.txt"], [])

    def test_a_partial_clone_cannot_run_commands_through_lazy_fetch(self):
        marker = os.path.join(self.p, "fetched").replace("\\", "/")
        blob = subprocess.run(["git", "-C", self.p, "rev-parse", "main:app.py"], capture_output=True,
                              text=True, check=True).stdout.strip()
        os.chmod(os.path.join(self.p, ".git", "objects", blob[:2], blob[2:]), 0o644)
        os.remove(os.path.join(self.p, ".git", "objects", blob[:2], blob[2:]))
        for key, value in (("core.repositoryformatversion", "1"), ("extensions.partialclone", "origin"),
                           ("remote.origin.promisor", "true"), ("protocol.ext.allow", "always"),
                           ("remote.origin.url", "ext::sh -c touch%% %s" % marker)):
            git(self.p, "config", key, value)
        with self.assertRaises(diff.DiffError):
            diff.compute(self.p, "main")
        self.assertFalse(os.path.exists(marker))

    def test_conditional_includes_in_the_repo_config_are_detected(self):
        self.assertFalse(diff.has_includes(self.p))
        git(self.p, "config", "includeIf.gitdir:**/worktrees/**.path", "extra")
        self.assertTrue(diff.has_includes(self.p))

    def test_includes_in_the_worktree_config_are_detected_too(self):
        # git worktree add copies config.worktree, so an include there follows into the base checkout
        git(self.p, "config", "extensions.worktreeConfig", "true")
        git(self.p, "config", "--worktree", "includeIf.gitdir:**/worktrees/**.path", "extra")
        self.assertTrue(diff.has_includes(self.p))

    def test_a_path_that_is_not_utf8_stops_the_diff(self):
        blob = subprocess.run(["git", "-C", self.p, "rev-parse", "HEAD:other.py"], capture_output=True,
                              check=True).stdout.strip()
        subprocess.run(["git", "-C", self.p, "update-index", "-z", "--index-info"], check=True,
                       input=b"100644 " + blob + b"\tbad\xff.py\0")
        git(self.p, "commit", "-qm", "odd name")
        with self.assertRaises(diff.DiffError):
            diff.compute(self.p, "HEAD")

    def test_every_dependency_file_a_scanner_reads_opens_the_gate(self):
        for path in ("pylock.toml", "bun.lockb", "dev-requirements.txt", "requirements/base.txt",
                     "buildscript-gradle.lockfile", "renv.lock"):
            self.assertTrue(scan.is_dependency_file(path), path)
        self.assertFalse(scan.is_dependency_file("docs/notes.txt"))

    def test_an_advisory_is_known_only_for_the_manifest_that_had_it(self):
        def dep(path, ids, ver="1.0"):
            return scan.dep_finding("npm-audit", "npm", "left-pad", ver, "high", ids, [], path)
        old = ({"status": "ran"}, [dep("a/package.json", ["GHSA-1"]), dep("a/package.json", ["npm"])])
        new = ({"status": "ran"}, [dep("moved/package.json", ["GHSA-1"]), dep("b/package.json", ["GHSA-1"]),
                                   dep("a/package.json", ["npm"], "2.0")])
        status, found = scan.only_new_advisories(new, old, {"moved/package.json": "a/package.json"})
        self.assertEqual([f["locations"][0]["path"] for f in found], ["b/package.json", "a/package.json"])
        self.assertIn("already in the base", status["note"])

    def test_triage_reports_only_what_the_change_introduced(self):
        self.assertEqual(run("recon.py", self.p, "--diff", "main").returncode, 0)
        os.makedirs(os.path.join(self.p, ".security-audit", "candidates"))
        old, new = finding(4), finding(12, "core.injection.sql")
        reachable = finding(7, "core.access.missing", area="access-control", introduced_by_change=True)
        write(self.p, ".security-audit/candidates/agent.json", json.dumps([old, new, reachable]))
        proc = run("triage.py", self.p)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = self.out("findings.json")
        self.assertEqual(sorted(f["locations"][0]["start_line"] for f in doc["findings"]), [7, 12])
        self.assertEqual([(d["line"], d["reason"]) for d in doc["dropped"]], [(4, "outside the diff")])
        self.assertEqual(doc["diff"]["base_ref"], "main")
        self.assertNotIn("changes", doc)  # no run comparison: the diff run only covers part of the project
        self.assertEqual(run("report.py", self.p).returncode, 0)
        with open(os.path.join(self.p, ".security-audit", "security-report.md"), encoding="utf-8") as fh:
            self.assertIn("**Diff review.**", fh.read())

        fp = doc["dropped"][0]["fingerprint"]
        final, _ = triage.triage(self.p, [finding(4)], [], [{"fingerprint": fp, "verdict": "introduced"}],
                                 changes=self.out("recon.json")["diff"])
        self.assertEqual(len(final), 1)

    def test_unchanged_manifests_skip_the_dependency_scan(self):
        self.assertEqual(run("recon.py", self.p, "--diff").returncode, 0)
        proc = run("scan.py", self.p, "--only", "osv-scanner,npm-audit,pip-audit")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([(t["name"], t["status"]) for t in self.out("tools.json")], [("osv-scanner", "skipped")])

    def test_only_advisories_the_base_did_not_have_are_kept(self):
        def dep(name, ids):
            return scan.dep_finding("osv-scanner", "PyPI", name, "1", "high", ids, [], "requirements.txt")

        status, new = scan.only_new_advisories(
            ({"status": "ran", "findings": 3}, [dep("flask", ["A"]), dep("jinja2", ["B", "C"]), dep("new", ["D"])]),
            ({"status": "ran"}, [dep("flask", ["A"]), dep("jinja2", ["B"])]))
        self.assertEqual([f["locations"][0]["symbol"] for f in new], ["PyPI:jinja2", "PyPI:new"])
        self.assertEqual(status["findings"], 2)
        self.assertTrue(all(f["introduced_by_change"] for f in new))
        status, new = scan.only_new_advisories(({"status": "ran"}, [dep("flask", ["A"])]), ({"status": "failed"}, []))
        self.assertEqual(len(new), 1)  # can't compare: report rather than hide
        self.assertIn("base", status["note"])
        with tempfile.TemporaryDirectory() as dest:
            write(self.p, "requirements.txt", "flask==3.0.0\n")
            diff.export_base(self.p, "main", scan.is_dependency_file, dest)
            self.assertEqual(os.listdir(dest), ["requirements.txt"])
            with open(os.path.join(dest, "requirements.txt"), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "flask==2.0.0\n")

    def test_semgrep_scans_changed_files_against_the_base_commit(self):
        changes = diff.compute(self.p)
        with mock.patch.object(scan, "which", return_value="semgrep"), \
                mock.patch.object(scan, "run_cmd", return_value=(0, '{"results": []}', "")) as cmd:
            scan.semgrep(self.p, ["core"], {}, self.p, True, changes)
            args = cmd.call_args[0][0]
            self.assertEqual(args[args.index("--baseline-commit") + 1], changes["base"])
            self.assertEqual(args[args.index("--") + 1:], ["app.py", "other.py"])
            scan.semgrep(self.p, ["core"], {}, self.p, True, dict(changes, dirty=True))
            self.assertNotIn("--baseline-commit", cmd.call_args[0][0])

    @unittest.skipUnless(shutil.which("semgrep"), "Semgrep is needed")
    def test_real_semgrep_reports_only_new_hits_when_committed(self):
        for script, args in (("recon.py", ["--diff", "main"]), ("scan.py", ["--only", "semgrep", "--offline"])):
            done = run(script, self.p, *args)
            self.assertEqual(done.returncode, 0, done.stderr)
        with open(os.path.join(self.p, ".security-audit", "candidates", "scanners.json"), encoding="utf-8") as fh:
            found = json.load(fh)
        self.assertEqual([f["locations"][0]["start_line"] for f in found], [12], done.stdout)
        self.assertTrue(found[0]["introduced_by_change"], done.stdout)  # set only if the baseline run worked

    def test_gitleaks_scans_the_commit_range(self):
        changes = diff.compute(self.p)
        seen, envs = [], []

        def fake(cmd, cwd, timeout, env=None):
            seen.append(cmd)
            envs.append(env)
            with open(cmd[cmd.index("--report-path") + 1], "w", encoding="utf-8") as fh:
                json.dump([{"RuleID": "k", "File": "app.py", "StartLine": 1, "Commit": "c" * 40},
                           ] if cmd[1] == "git" else [{"RuleID": "k", "File": "requirements.txt"}], fh)
            return 0, "", ""

        with mock.patch.object(scan, "which", return_value="gitleaks"), mock.patch.object(scan, "run_cmd", fake):
            _, found = scan.gitleaks(self.p, {}, self.p, {"is_toplevel": True}, dict(changes, dirty=True))
        self.assertIn("--log-opts=--no-textconv --no-ext-diff %s..HEAD" % changes["base"], seen[0])
        self.assertEqual({e["GIT_ALLOW_PROTOCOL"] for e in envs}, {"none"})  # git log -p must not fetch
        self.assertEqual([c[1] for c in seen], ["git", "dir"])
        self.assertEqual([(f["locations"][0]["path"], f.get("introduced_by_change")) for f in found],
                         [("app.py", True)])  # the unchanged file's hit in the working tree is dropped

    def test_scanners_do_not_run_commands_from_the_repo_config(self):
        marker = os.path.join(self.p, "ran")
        write(self.p, os.path.join(".git", "info", "attributes"), "* diff=planted\n")
        git(self.p, "config", "diff.planted.textconv", "echo x >>ran; cat")  # harmless: it only leaves a mark
        git(self.p, "config", "core.fsmonitor", "echo x >>ran")
        commands = []

        def git_like_the_scanner(cmd, cwd, timeout, env=None):
            commands.append(cmd)
            if cmd[0] == "semgrep":  # it lists files with git
                subprocess.run(["git", "ls-files", "-m"], cwd=cwd, env=env, capture_output=True, check=True)
                return 0, '{"results": []}', ""
            opts = [a.split("=", 1)[1].split() for a in cmd if a.startswith("--log-opts=")]
            args = opts[0] if opts else ["--full-history", "--all"]
            subprocess.run(["git", "log", "-p", "-U0"] + args, cwd=cwd, env=env, capture_output=True, check=True)
            write(self.p, cmd[cmd.index("--report-path") + 1], "[]")
            return 0, "", ""

        with mock.patch.object(scan, "which", side_effect=str), \
                mock.patch.object(scan, "run_cmd", git_like_the_scanner):
            scan.semgrep(self.p, ["core"], {}, self.p, True)
            scan.gitleaks(self.p, {}, self.p, {"is_toplevel": True})
        self.assertFalse(os.path.exists(marker), "a command from the repo's git config ran")
        self.assertIn("--log-opts=--no-textconv --no-ext-diff --full-history --all --diff-filter=tuxdb",
                      commands[-1])  # without its default options gitleaks would scan only HEAD

    @unittest.skipUnless(shutil.which("gitleaks"), "Gitleaks is needed")
    def test_real_gitleaks_reports_only_new_secrets(self):
        def secret(path, seed):  # built at run time so no token-shaped text is committed to this repo
            write(self.p, path, 'token = "ghp_%s"\n' % hashlib.sha256(seed.encode()).hexdigest()[:36])

        def scanned():
            for script, args in (("recon.py", ["--diff", "main"]), ("scan.py", ["--only", "gitleaks", "--offline"])):
                done = run(script, self.p, *args)
                self.assertEqual(done.returncode, 0, done.stderr)
            with open(os.path.join(self.p, ".security-audit", "candidates", "scanners.json"), encoding="utf-8") as fh:
                return sorted(f["locations"][0]["path"] for f in json.load(fh))

        git(self.p, "checkout", "-q", "main")
        secret("old.py", "in the base")
        git(self.p, "add", "old.py")
        git(self.p, "commit", "-qm", "old secret")
        git(self.p, "checkout", "-q", "feature")
        git(self.p, "merge", "-q", "-m", "merge main", "main")
        secret("new.py", "on the branch")
        git(self.p, "add", "new.py")
        git(self.p, "commit", "-qm", "new secret")
        self.assertEqual(scanned(), ["new.py"])

        secret("draft.py", "not committed yet")
        self.assertEqual(scanned(), ["draft.py", "new.py"])


if __name__ == "__main__":
    unittest.main()
