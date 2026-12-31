import os
import sys
import tempfile
import time
import unittest

from pack_fixture import ROOT, SEMGREP, assert_neutral, assert_recon_loads, score_scanner

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import recon  # noqa: E402
from lib import coverage  # noqa: E402

FIXTURE = "mobile-app"


class MobilePackTest(unittest.TestCase):
    def recon(self, files):
        with tempfile.TemporaryDirectory() as project:
            for rel, text in files.items():
                path = os.path.join(project, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            r = recon.run(project, {})
        return r["frameworks"], "mobile" in [p["name"] for p in r["packs"]]

    def test_fixture_is_neutral(self):
        assert_neutral(self, os.path.join(ROOT, "tests", "fixtures", FIXTURE))

    def test_recon_loads_pack(self):
        assert_recon_loads(self, FIXTURE, "mobile")

    def test_each_framework_loads_the_pack_and_others_do_not(self):
        pubspec = "name: a\ndependencies:\n  flutter:\n    sdk: flutter\n"
        self.assertEqual(self.recon({"apps/a/pubspec.yaml": pubspec}), (["Flutter"], True))
        self.assertEqual(self.recon({"package.json": '{"dependencies": {"react-native": "0.76.5"}}'}), (["React Native"], True))
        self.assertEqual(self.recon({"package.json": '{"dependencies": {"expo": "52.0.0"}}'}), (["Expo"], True))
        self.assertEqual(self.recon({"pubspec.yaml": "name: server\ndependencies:\n  shelf: 1.4.2\n"}), ([], False))
        self.assertEqual(self.recon({"package.json": '{"dependencies": {"react": "18.3.1"}}'}), ([], False))

    def test_app_links_are_entry_points(self):
        js = 'Linking.addEventListener("url", go);\nconst url = Linking.useURL();\n// Linking.getInitialURL()\nLinking.openURL("https://x");\n'
        dart = "AppLinks().uriLinkStream.listen(go);\nlaunchUrl(uri);\n"
        self.assertEqual([(e["line"], e["kind"]) for e in coverage.discover("a.ts", js)], [(1, "other"), (2, "other")])
        self.assertEqual([(e["line"], e["label"]) for e in coverage.discover("a.dart", dart)], [(1, "app link")])

    def test_link_patterns_stay_fast_on_hostile_lines(self):
        start = time.time()
        for line in ("Linking.getInitialURL" + " " * 100000, "useURL(" * 20000, "useURL(" + " " * 100000, "linkStream" * 20000):
            coverage.discover("a.ts", line)
            coverage.discover("a.dart", line)
        self.assertLess(time.time() - start, 5)

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_scanner_matches_answer_key(self):
        score_scanner(self, FIXTURE, ["core", "mobile"])


if __name__ == "__main__":
    unittest.main()
