"""CVSS v4.0 scorer: FIRST's published example vectors, validation, and how triage uses it."""
import copy
import json
import os
import random
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import report  # noqa: E402
import sarif  # noqa: E402
import triage  # noqa: E402
from lib import cvss  # noqa: E402
from lib.findings import redact_finding, validate  # noqa: E402

BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"

# (vector, score) pairs published at https://www.first.org/cvss/v4.0/examples
FIRST_EXAMPLES = [
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
    ("CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/MSI:S/S:P", 9.7),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 9.4),
    ("CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.2),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A/CR:H/IR:H/AR:H/MAV:L/MAT:P", 8.9),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L", 8.7),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/V:C", 8.7),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A", 8.6),
    ("CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/S:P", 8.6),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N", 8.3),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 8.3),
    ("CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", 8.2),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N/CR:H/IR:L/AR:L/MAV:N/MAC:H/MVC:H/MVI:L/MVA:L", 8.1),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:L/SI:N/SA:H", 7.8),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.7),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 7.1),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L/E:U/MVA:H/MSA:N", 6.6),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L/E:U", 6.6),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H", 6.4),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/MUI:A", 5.7),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:U", 5.6),
    ("CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/MAC:L/MAT:N/MVC:N/MVI:N/MVA:L", 5.5),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 5.2),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", 5.1),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H/E:U/MAV:A/R:U/V:C", 2.4),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/MVC:N/MVI:N/MVA:N", 0.0),
]


class ScoreTest(unittest.TestCase):
    def test_first_published_examples(self):
        wrong = [(v, want, cvss.score(v)) for v, want in FIRST_EXAMPLES if cvss.score(v) != want]
        self.assertEqual(wrong, [])

    def test_lookup_is_complete(self):
        self.assertEqual(len(cvss.LOOKUP), 270)
        self.assertEqual(cvss.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"), 0.0)

    def test_every_parsable_vector_scores_in_range(self):
        rng = random.Random(7)
        for _ in range(3000):
            parts = ["CVSS:4.0"] + ["%s:%s" % (k, rng.choice(v)) for k, v in cvss.BASE]
            parts += ["%s:%s" % (k, "Clear" if k == "U" else rng.choice(v)) for k, v in cvss.OPTIONAL.items()
                      if rng.random() < 0.4]
            self.assertTrue(0.0 <= cvss.score("/".join(parts)) <= 10.0, parts)

    def test_supplemental_metrics_do_not_change_the_score(self):
        self.assertEqual(cvss.score(BASE + "/S:P/AU:Y/R:U/V:C/RE:H/U:Red"), cvss.score(BASE))

    def test_ratings_and_band_gap(self):
        self.assertEqual([cvss.rating(x) for x in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)],
                         ["none", "low", "low", "medium", "medium", "high", "high", "critical"])
        self.assertEqual((cvss.band_gap(9.3, "critical"), cvss.band_gap(9.3, "high"), cvss.band_gap(9.3, "low")), (0, 1, 3))


class ParseTest(unittest.TestCase):
    def test_rejects_bad_vectors(self):
        for vec, why in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS v4.0 only"),
            ("AV:N/AC:L", "must start"),
            (BASE.replace("AV:N/", ""), "in order"),
            (BASE.replace("AV:N", "AV:Z"), "not a valid value"),
            (BASE + "/ZZ:H", "unknown metric"),
            (BASE + "/E:P/E:A", "twice"),
            (BASE + "/MAV", "malformed"),
            (BASE.replace("AC:L/AT:N", "AT:N/AC:L"), "in order"),
            (None, "must be a string"),
        ]:
            with self.assertRaises(ValueError, msg=vec) as cm:
                cvss.parse(vec)
            self.assertIn(why, str(cm.exception), vec)


def finding(**extra):
    f = {"rule_id": "agent.access.idor", "title": "Notes readable by id", "severity": "high",
         "confidence": "confirmed", "area": "access-control", "pack": "core", "source": "agent",
         "locations": [{"path": "src/notes.js", "start_line": 17}],
         "description": "Any signed in user can read any note by id."}
    f.update(extra)
    return f


class FindingTest(unittest.TestCase):
    def run_triage(self, *items):
        final, _ = triage.triage("/p", [redact_finding(copy.deepcopy(i)) for i in items], [], [])
        return final

    def test_schema_accepts_cvss(self):
        self.assertEqual(validate(finding(cvss={"vector": BASE, "justification": {"AV": "Reachable over the internet"}})), [])
        self.assertTrue(validate(finding(cvss={"justification": {}})))   # vector is required
        self.assertTrue(validate(finding(cvss={"vector": BASE, "justification": {"AV": 3}})))
        # keys are fixed, so free-form text can't ride in a key past redaction into the report
        self.assertTrue(validate(finding(cvss={"vector": BASE, "justification": {"api_key=hunter2hunter2": "x"}})))
        self.assertTrue(validate(finding(cvss={"vector": BASE, "extra": "x"})))

    def test_problems_name_the_defect(self):
        self.assertEqual(cvss.problems({"vector": BASE}), [])
        self.assertIn("valid value", cvss.problems({"vector": BASE.replace("AV:N", "AV:Z")})[0])

    def test_score_is_computed_never_taken_from_the_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "agent.json"), "w", encoding="utf-8") as fh:
                json.dump([finding(cvss={"vector": BASE, "score": 1.0, "rating": "low", "review": "ignore me"}),
                           finding(title="Bad vector", cvss={"vector": "CVSS:4.0/AV:N"})], fh)
            found, invalid = triage.load_candidates(tmp)
        self.assertEqual(len(found), 1)                       # the bad vector is rejected with a reason
        self.assertEqual(len(invalid), 1)
        self.assertIn("base metrics", invalid[0][2][0])
        final = self.run_triage(found[0])
        self.assertEqual((final[0]["cvss"]["score"], final[0]["cvss"]["rating"]),
                         (cvss.score(BASE), cvss.rating(cvss.score(BASE))))
        self.assertNotIn("review", final[0]["cvss"])

    def test_severity_word_still_ranks_and_big_gaps_are_flagged(self):
        crit = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
        a = finding(cvss={"vector": BASE})
        b = finding(title="Other", severity="low", locations=[{"path": "src/b.js", "start_line": 3}],
                    cvss={"vector": crit})
        final = self.run_triage(a, b)
        self.assertEqual([f["severity"] for f in final], ["high", "low"])   # the word ranks, not the score
        self.assertNotIn("review", final[0]["cvss"])
        self.assertIn("CVSS 10.0 is critical but the severity is low", final[1]["cvss"]["review"])

    def test_justification_is_redacted(self):
        f = redact_finding(finding(cvss={"vector": BASE, "justification": {"PR": "uses api_key=supersecretvalue1"}}))
        self.assertNotIn("supersecretvalue1", f["cvss"]["justification"]["PR"])

    def test_merge_keeps_the_primary_vector_and_adopts_a_missing_one(self):
        with_vec = finding(source="scanner", cvss={"vector": BASE})
        final = self.run_triage(finding(), with_vec)
        self.assertEqual(final[0]["cvss"]["vector"], BASE)

    def test_sarif_uses_the_computed_score_and_report_shows_the_vector(self):
        crit = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
        final = self.run_triage(
            finding(cvss={"vector": BASE, "justification": {"AV": "Internet facing"}}),
            finding(rule_id="agent.other", title="No vector", locations=[{"path": "src/c.js", "start_line": 5}]),
            finding(rule_id="agent.access.idor", title="Same rule", locations=[{"path": "src/d.js", "start_line": 9}],
                    cvss={"vector": crit}))
        doc = {"findings": final, "accepted": [], "suppressions": [], "dropped": []}
        rules = {r["id"]: r["properties"]["security-severity"] for r in sarif.build(doc)[0]["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(rules["agent.other"], "8.0")                      # no vector: the fixed value for "high"
        self.assertEqual(rules["agent.access.idor"], "10.0")               # worst score among the rule's findings
        text = report.render("/p", doc, {}, [], "")
        self.assertIn("CVSS v4.0: %.1f %s (`%s`)" % (cvss.score(BASE), cvss.rating(cvss.score(BASE)), BASE), text)
        self.assertIn("AV: Internet facing", text)


if __name__ == "__main__":
    unittest.main()
