import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import triage  # noqa: E402


def f(rule="core.injection.sql", line=10, sev="high", conf="likely", src="agent", tool="agent", area="injection", path="src/db.js", **kw):
    d = {"rule_id": rule, "title": "SQL built from request", "severity": sev, "confidence": conf,
         "area": area, "source": src, "tool": tool, "locations": [{"path": path, "start_line": line}],
         "description": "Concatenated SQL."}
    d.update(kw)
    return d


class TriageTest(unittest.TestCase):
    def run_triage(self, items, suppress=(), verdicts=()):
        return triage.triage(None, copy.deepcopy(items), list(suppress), list(verdicts))

    def test_exact_duplicates_merge(self):
        final, dropped = self.run_triage([f(), f()])
        self.assertEqual(len(final), 1)

    def test_cross_tool_near_merge_keeps_strongest(self):
        items = [f(rule="semgrep:sql", src="scanner", tool="semgrep", conf="suspected", line=11),
                 f(conf="confirmed", line=10)]
        final, _ = self.run_triage(items)
        self.assertEqual(len(final), 1)
        self.assertEqual(final[0]["confidence"], "confirmed")
        self.assertEqual(final[0]["rule_id"], "core.injection.sql")
        self.assertIn("semgrep:sql", final[0]["merged_from"])

    def fp_of(self, item):
        final, _ = self.run_triage([item])
        return final[0]["fingerprint"]

    def test_false_positive_does_not_take_nearby_real_finding(self):
        scanner = f(rule="semgrep:sql", src="scanner", tool="semgrep", line=21)
        real = f(line=24, conf="confirmed", locations=[{"path": "src/db.js", "start_line": 24, "symbol": "search"}])
        verdict = {"fingerprint": self.fp_of(scanner), "verdict": "false-positive", "reason": "allowlisted column"}
        final, dropped = self.run_triage([scanner, real], verdicts=[verdict])
        self.assertEqual([x["rule_id"] for x in final], ["core.injection.sql"])
        self.assertEqual(len(dropped), 1)

    def test_false_positive_drops_scanner_repeats_of_same_hit(self):
        local = f(rule="semgrep:local-sql", src="scanner", tool="semgrep", line=21)
        registry = f(rule="semgrep:registry-sql", src="scanner", tool="semgrep", line=21, area="config")
        verdict = {"fingerprint": self.fp_of(local), "verdict": "false-positive", "reason": "constant"}
        final, dropped = self.run_triage([local, registry], verdicts=[verdict])
        self.assertEqual(final, [])
        self.assertEqual(len(dropped), 2)

    def test_duplicate_verdict_merges_across_areas(self):
        scanner = f(rule="semgrep:md5", src="scanner", tool="semgrep", area="config", line=16)
        agent = f(rule="core.auth.password-storage", area="auth", line=15, conf="confirmed")
        verdict = {"fingerprint": self.fp_of(scanner), "verdict": "duplicate", "of": self.fp_of(agent)}
        final, dropped = self.run_triage([scanner, agent], verdicts=[verdict])
        self.assertEqual(len(final), 1)
        self.assertEqual(final[0]["rule_id"], "core.auth.password-storage")
        self.assertIn("semgrep:md5", final[0]["merged_from"])
        self.assertEqual(dropped, [])

    def test_same_tool_different_rules_stay_separate(self):
        items = [f(rule="semgrep:a", src="scanner", tool="semgrep"), f(rule="semgrep:b", src="scanner", tool="semgrep", line=11)]
        final, _ = self.run_triage(items)
        self.assertEqual(len(final), 2)

    def test_same_tool_same_line_merges(self):
        items = [f(rule="semgrep:a", src="scanner", tool="semgrep"), f(rule="semgrep:b", src="scanner", tool="semgrep")]
        final, _ = self.run_triage(items)
        self.assertEqual(len(final), 1)

    def test_same_script_same_symbol_different_rules_stay_separate(self):
        items = [f(rule="mcp.auth.per-tool", src="pack-script", tool="mcp_inventory", area="access-control",
                   locations=[{"path": "s.js", "start_line": 5, "symbol": "tool export"}]),
                 f(rule="mcp.input.path-traversal", src="pack-script", tool="mcp_inventory", area="access-control",
                   locations=[{"path": "s.js", "start_line": 9, "symbol": "tool export"}])]
        final, _ = self.run_triage(items)
        self.assertEqual(len(final), 2)

    def test_far_apart_stay_separate(self):
        final, _ = self.run_triage([f(line=10), f(line=40)])
        self.assertEqual(len(final), 2)

    def test_drop_suspected_low(self):
        final, dropped = self.run_triage([f(sev="low", conf="suspected"), f(sev="low", conf="likely", line=50)])
        self.assertEqual(len(final), 1)
        self.assertEqual(dropped[0]["reason"], "suspected low")

    def test_suppress_and_verdicts(self):
        items = [f(line=10), f(line=40, rule="core.injection.command"), f(line=80, rule="core.config.cors", area="config")]
        first, _ = self.run_triage(items)
        fps = {x["rule_id"]: x["fingerprint"] for x in first}
        final, dropped = self.run_triage(
            items,
            suppress=[{"fingerprint": fps["core.config.cors"], "reason": "accepted"}],
            verdicts=[{"fingerprint": fps["core.injection.command"], "verdict": "false-positive", "reason": "constant"},
                      {"fingerprint": fps["core.injection.sql"], "verdict": "confirmed", "confidence": "confirmed", "reason": "traced"}],
        )
        self.assertEqual([x["rule_id"] for x in final], ["core.injection.sql"])
        self.assertEqual(final[0]["confidence"], "confirmed")
        self.assertEqual(len(dropped), 2)

    def test_independent_check_is_marked_and_keeps_the_earlier_adjustment(self):
        fp = self.fp_of(f())
        first = {"fingerprint": fp, "verdict": "adjust", "severity": "critical", "reason": "admin session"}
        check = {"fingerprint": fp, "verdict": "confirmed", "independent": True, "reason": "no guard found"}
        final, _ = self.run_triage([f()], verdicts=[first, check])
        self.assertEqual((final[0]["severity"], final[0]["independently_verified"]), ("critical", True))
        self.assertIn("no guard found", final[0]["evidence"])
        self.assertIn("admin session", final[0]["evidence"])

    def test_a_secret_in_a_candidate_file_does_not_stay_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "agent.json")
            bad = f(evidence="x.js:3 process.env.JWT_SECRET || 'dev-value-2031'", description="Sign with dev-value-2031.")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump([bad, {"description": "dev-value-2031", "locations": "broken"}], fh)
            found, invalid = triage.load_candidates(tmp)
            self.assertEqual((len(found), len(invalid)), (1, 1))
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("value-2031", text)
            self.assertEqual(json.loads(text)[0]["locations"], bad["locations"])
            before = os.stat(path).st_mtime_ns
            triage.load_candidates(tmp)
            self.assertEqual(os.stat(path).st_mtime_ns, before)  # nothing left to mask, so not rewritten

    def test_a_candidate_cannot_mark_itself_verified(self):
        final, _ = self.run_triage([f(independently_verified=True)])
        self.assertNotIn("independently_verified", final[0])

    def test_a_finding_rejected_on_verification_is_dropped_with_the_reason(self):
        verdict = {"fingerprint": self.fp_of(f()), "verdict": "false-positive", "independent": True,
                   "reason": "input is checked by the router"}
        final, dropped = self.run_triage([f()], verdicts=[verdict])
        self.assertEqual(final, [])
        self.assertEqual(dropped[0]["reason"], "rejected on verification: input is checked by the router")

    def test_checking_a_merged_hit_does_not_verify_the_primary(self):
        primary = f(sev="critical", conf="confirmed")
        hit = f(rule="semgrep:sql", src="scanner", tool="semgrep", sev="medium", line=11)
        own = {"fingerprint": self.fp_of(primary), "verdict": "adjust", "severity": "critical", "reason": "mine"}
        theirs = {"fingerprint": self.fp_of(hit), "verdict": "adjust", "severity": "low", "independent": True,
                  "reason": "weak pattern"}
        final, _ = self.run_triage([primary, hit], verdicts=[own, theirs])
        self.assertEqual((len(final), final[0]["severity"]), (1, "critical"))
        self.assertNotIn("independently_verified", final[0])

    def test_secrets_in_verdict_reasons_are_redacted(self):
        why = 'the guard is password = "supersecretvalue1"'
        for verdict in ("confirmed", "false-positive"):
            out = self.run_triage([f()], verdicts=[{"fingerprint": self.fp_of(f()), "verdict": verdict, "reason": why}])
            self.assertIn("the guard is", str(out))
            self.assertNotIn("supersecretvalue1", str(out))

    def test_rank_and_ids(self):
        items = [f(sev="medium", line=1, path="a.js"), f(sev="critical", line=1, path="b.js"),
                 f(sev="high", conf="suspected", line=1, path="c.js"), f(sev="high", conf="confirmed", line=1, path="d.js")]
        final, _ = self.run_triage(items)
        self.assertEqual([x["locations"][0]["path"] for x in final], ["b.js", "d.js", "c.js", "a.js"])
        self.assertEqual(final[0]["id"], "AA-001")


class UnmatchedVerdictTest(unittest.TestCase):
    """A typo in a fingerprint must not pass for a verdict that was applied."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project, self.od = tmp.name, os.path.join(tmp.name, ".security-audit")
        self.write("candidates/agent.json", [f(), f(rule="core.auth.session", area="auth", path="src/auth.js")])
        self.assertEqual(self.triage().returncode, 0)
        with open(os.path.join(self.od, "findings.json"), encoding="utf-8") as fh:
            self.a, self.b = [x["fingerprint"] for x in json.load(fh)["findings"]]

    def write(self, name, data):
        path = os.path.join(self.od, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)

    def triage(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "triage.py"), self.project] + list(args),
                              capture_output=True, text=True, encoding="utf-8", timeout=60)

    def check(self, verdict, *expected):
        self.write("verdicts.json", [verdict])
        r = self.triage()
        self.assertEqual(r.returncode, 0, r.stderr)
        for text in expected:
            self.assertIn(text, r.stderr)
        self.assertEqual("VERDICT IGNORED" in r.stderr, bool(expected), r.stderr)
        self.assertEqual(self.triage("--strict").returncode, 1 if expected else 0)

    def test_unknown_of(self):
        self.check({"fingerprint": self.a, "verdict": "duplicate", "of": "0000000000000000"},
                   "verdicts.json[0]", "`of`", "0000000000000000")

    def test_missing_of(self):
        self.check({"fingerprint": self.a, "verdict": "duplicate"}, "no `of`")

    def test_unknown_fingerprint(self):
        self.check({"fingerprint": "ffffffffffffffff", "verdict": "false-positive"}, "`fingerprint`", "ffffffffffffffff")

    def test_valid_verdicts_are_quiet(self):
        self.check({"fingerprint": self.a, "verdict": "duplicate", "of": self.b})

    def test_verdict_for_a_finding_that_is_gone_is_quiet(self):
        self.write("candidates/agent.json", [f()])
        for _ in range(2):  # still known after findings.json was rewritten without it
            self.check({"fingerprint": self.b, "verdict": "confirmed"})
            self.check({"fingerprint": self.a, "verdict": "confirmed"})

    def test_fix_check_of_a_previous_finding_is_quiet(self):
        self.write("previous/findings.json", {"findings": [{"fingerprint": "abcdabcdabcdabcd"}]})
        self.check({"fingerprint": "abcdabcdabcdabcd", "verdict": "fixed"})


if __name__ == "__main__":
    unittest.main()
