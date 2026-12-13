import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import run_e2e  # noqa: E402

KEY = {"fixture": "x", "must_find": [], "must_not_flag": []}


class ExternalModeTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.proj = os.path.join(self.d, "proj")
        os.makedirs(os.path.join(self.proj, "src"))
        os.makedirs(os.path.join(self.proj, ".git"))
        os.makedirs(os.path.join(self.proj, ".security-audit"))
        for rel, text in (("src/app.js", "x"), (".git/HEAD", "ref"), (".security-audit/findings.json", "{}")):
            with open(os.path.join(self.proj, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        self.bases = []

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)
        for b in self.bases:
            shutil.rmtree(b, ignore_errors=True)

    def key(self, path, data=KEY):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))
        return path

    def test_key_outside_project_accepted(self):
        key = self.key(os.path.join(self.d, "key.json"))
        self.assertEqual(run_e2e.check_external(self.proj, key), (os.path.abspath(self.proj), os.path.abspath(key)))

    def test_key_inside_project_refused(self):
        key = self.key(os.path.join(self.proj, "src", "key.json"))
        with self.assertRaises(SystemExit) as cm:
            run_e2e.check_external(self.proj, key)
        self.assertIn("outside the project", str(cm.exception))

    def test_key_inside_toolkit_refused(self):
        key = os.path.join(ROOT, "tests", "expected", "node-web-app.json")
        with self.assertRaises(SystemExit) as cm:
            run_e2e.check_external(self.proj, key)
        self.assertIn("outside this toolkit", str(cm.exception))

    def test_bad_key_refused(self):
        for data in ("not json", {"fixture": "x"}):
            key = self.key(os.path.join(self.d, "bad.json"), data)
            with self.assertRaises(SystemExit):
                run_e2e.check_external(self.proj, key)

    def test_copy_leaves_original_and_drops_history(self):
        if not run_e2e.safe_which("git"):
            self.skipTest("git not installed")
        before = sorted(os.walk(self.proj))
        base, dst = run_e2e.prepare(self.proj, "proj")
        self.bases.append(base)
        self.assertEqual(sorted(os.walk(self.proj)), before)
        self.assertTrue(os.path.isfile(os.path.join(dst, "src", "app.js")))
        self.assertFalse(os.path.exists(os.path.join(dst, ".security-audit")))
        with open(os.path.join(dst, ".git", "HEAD"), encoding="utf-8") as fh:
            self.assertNotEqual(fh.read(), "ref")  # fresh repo, not the original history

    def test_transcript_redacted(self):
        log = os.path.join(self.d, "t.jsonl")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write('{"text": "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYzzzzzzzzzzzz"}\n')
        run_e2e.redact_file(log)
        with open(log, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("wJalrXUtnFEMIK7MDENGbPxRfiCYzzzzzzzzzzzz", text)
        self.assertIn("[redacted]", text)


if __name__ == "__main__":
    unittest.main()
