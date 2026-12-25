import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import benchmark  # noqa: E402
from eval_fixture import evaluate  # noqa: E402


class BenchmarkTest(unittest.TestCase):
    def test_comments_are_blanked_without_moving_lines(self):
        js = "// hint\nconst u = 'http://x'; // kept\n/* fix:\n   csrf()\n*/\nrun();\n"
        self.assertEqual(benchmark.strip_comments("a.js", js), "\nconst u = 'http://x'; // kept\n\n\n\nrun();\n")
        py = "x = '# not a comment'\n# hint\ny = 1  # hint\n"
        self.assertEqual(benchmark.strip_comments("a.py", py), "x = '# not a comment'\n\ny = 1\n")
        self.assertEqual(benchmark.strip_comments("a.html", "<p>\n<!-- a\nb -->\n</p>"), "<p>\n\n\n</p>")

    def test_clean_removes_history_and_tutorials(self):
        with tempfile.TemporaryDirectory() as tmp:
            for rel in (".git/config", "docs/bugs.html", "README.md", "app.js"):
                os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
                with open(os.path.join(tmp, rel), "w", encoding="utf-8") as fh:
                    fh.write("// hint\ncode();\n")
            benchmark.clean(tmp, ["docs", "README.md"])
            self.assertEqual(os.listdir(tmp), ["app.js"])
            with open(os.path.join(tmp, "app.js"), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "\ncode();\n")

    def test_the_agents_toolkit_copy_has_no_keys(self):
        names = ["expected", "benchmarks", "fixtures", "NOTES.md", "run_e2e.py"]
        self.assertEqual(set(names) - benchmark.TOOLKIT_IGNORE("tests", names), {"run_e2e.py"})

    def test_keys_are_pinned_and_licensed(self):
        for name in os.listdir(benchmark.KEYS):
            with open(os.path.join(benchmark.KEYS, name), encoding="utf-8") as fh:
                key = json.load(fh)
            self.assertRegex(key["commit"], r"^[0-9a-f]{40}$")
            self.assertTrue(key["repo"].startswith("https://github.com/") and key["license"], name)
            ids = [i["id"] for i in key["must_find"] + key["must_not_flag"]]
            self.assertEqual(len(ids), len(set(ids)))

    def test_a_bug_reported_at_its_other_location_counts(self):
        key = {"must_find": [{"id": "x", "path": "routes.js", "lines": [5, 5], "area": ["auth"],
                              "also": [{"path": "handler.js", "lines": [40, 50]}]}]}
        finding = {"id": "AA-001", "title": "t", "area": "auth", "severity": "low", "confidence": "likely"}
        for path, line, found in (("handler.js", 45, 1), ("routes.js", 5, 1), ("handler.js", 5, 0)):
            got = evaluate([dict(finding, locations=[{"path": path, "start_line": line}])], key)
            self.assertEqual(len(got["found"]), found, (path, line))


if __name__ == "__main__":
    unittest.main()
