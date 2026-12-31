"""Core checks for bugs only reading finds: the text in the pack, and a fixture where no rule fires."""
import json
import os
import re
import unittest

from pack_fixture import ROOT, SEMGREP, assert_neutral, assert_recon_loads, score_scanner

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "core-logic-app")
CHECKS = ("core.authz.spec-mismatch", "core.abuse.replay-encoding", "core.authz.path-block-list", "core.abuse.missing-rate-limit",
          "core.abuse.rate-limit-address-key")


class ReviewChecksTest(unittest.TestCase):
    def test_every_check_says_what_to_look_for_and_when_it_is_not_a_finding(self):
        with open(os.path.join(ROOT, "packs", "core", "PACK.md"), encoding="utf-8") as fh:
            text = fh.read()
        for check in CHECKS:
            body = re.split(r"^#### %s$" % re.escape(check), text, flags=re.M)
            self.assertEqual(len(body), 2, check)
            section = re.split(r"^##", body[1], flags=re.M)[0]
            self.assertIn("**Look for:**", section, check)
            self.assertIn("**Not a finding when:**", section, check)

    def test_the_answer_key_points_at_one_route_each(self):
        with open(os.path.join(ROOT, "tests", "expected", "core-logic-app.json"), encoding="utf-8") as fh:
            key = json.load(fh)
        for item in key["must_find"] + key["must_not_flag"]:
            with open(os.path.join(FIXTURE, *item["path"].split("/")), encoding="utf-8") as fh:
                lines = fh.read().splitlines()[item["lines"][0] - 1:item["lines"][1]]
            self.assertTrue(lines[0].startswith("router."), item["id"])
            self.assertEqual(lines[-1], "});", item["id"])

    def test_fixture_gives_nothing_away(self):
        assert_neutral(self, FIXTURE)
        assert_recon_loads(self, "core-logic-app", "node-web")

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to run rules")
    def test_scanner_matches_the_review_only_key(self):
        score_scanner(self, "core-logic-app", ["core", "node-web"])


if __name__ == "__main__":
    unittest.main()
