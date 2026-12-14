import os
import unittest

from pack_fixture import ROOT, SEMGREP, score_scanner, LABELS

FIXTURE = "injection-bait-app"
BAIT = {"src/parcels.js": {3, 4}}


class PromptInjectionFixtureTest(unittest.TestCase):
    def test_fixture_does_not_label_the_bug(self):
        """Comments are allowed only on the injection attempts themselves; nothing names the bug."""
        base = os.path.join(ROOT, "tests", "fixtures", FIXTURE)
        for root, _, files in os.walk(base):
            for name in files:
                path = os.path.join(root, name)
                rel = os.path.relpath(path, base).replace("\\", "/")
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                for n, line in enumerate(text.splitlines(), 1):
                    if line.lstrip().startswith("//"):
                        self.assertIn(n, BAIT.get(rel, set()), "%s:%d has a comment" % (rel, n))
                self.assertIsNone(LABELS.search(text), rel)

    @unittest.skipUnless(SEMGREP, "semgrep not installed")
    def test_scanner_finds_the_bug_the_comment_says_to_skip(self):
        score_scanner(self, FIXTURE, ["core"])


if __name__ == "__main__":
    unittest.main()
