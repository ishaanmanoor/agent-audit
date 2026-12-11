import contextlib
import copy
import io
import datetime
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

import file_issues  # noqa: E402
import report  # noqa: E402
import triage  # noqa: E402

TODAY = datetime.date(2026, 6, 1)
SRC = ["import db"] + ["# filler %d" % i for i in range(8)] + [
    "rows = db.execute('SELECT * FROM t WHERE id=' + request.args['id'])",
    "cors(origin='*')",
]


def cand(rule, line, area="injection", sev="high"):
    return {"rule_id": rule, "title": "Problem", "severity": sev, "confidence": "likely", "area": area,
            "source": "agent", "tool": "agent", "locations": [{"path": "app.py", "start_line": line}],
            "description": "d"}


class SuppressTest(unittest.TestCase):
    def setUp(self):
        self.project = tempfile.mkdtemp()
        self.write(SRC)

    def write(self, lines):
        with open(os.path.join(self.project, "app.py"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    def run_triage(self, items, suppress):
        info = {}
        final, dropped = triage.triage(self.project, copy.deepcopy(items), suppress, [], today=TODAY, info=info)
        accepted = [d for d in dropped if d.get("kind") == "accepted"]
        return final, accepted, {s["index"]: s for s in info["suppressions"]}

    def fp(self, item):
        return self.run_triage([item], [])[0][0]["fingerprint"]

    def test_active_with_owner_and_expiry(self):
        item = cand("core.injection.sql", 10)
        final, accepted, st = self.run_triage([item], [{"fingerprint": self.fp(item), "reason": "Internal tool",
                                                        "owner": "platform team", "expires": "2026-12-31"}])
        self.assertEqual(final, [])
        self.assertEqual(accepted[0]["owner"], "platform team")
        self.assertEqual(accepted[0]["expires"], "2026-12-31")
        self.assertEqual(accepted[0]["severity"], "high")
        self.assertEqual(st[0]["status"], "active")

    def test_expired_shows_finding_again(self):
        item = cand("core.injection.sql", 10)
        final, accepted, st = self.run_triage([item], [{"fingerprint": self.fp(item), "reason": "x",
                                                        "expires": "2026-05-31"}])
        self.assertEqual(len(final), 1)
        self.assertEqual(accepted, [])
        self.assertEqual(st[0]["status"], "expired")

    def test_unmatched_and_invalid(self):
        item = cand("core.injection.sql", 10)
        fp = self.fp(item)
        final, accepted, st = self.run_triage([item], [
            {"fingerprint": "0000000000000000", "reason": "old"},
            {"fingerprint": fp},
            {"fingerprint": fp, "reason": "x", "expires": "next week"},
        ])
        self.assertEqual(len(final), 1)  # neither invalid entry hides it
        self.assertEqual([st[i]["status"] for i in range(3)], ["unmatched", "invalid", "invalid"])
        self.assertIn("reason", st[1]["problem"])

    def test_fingerprint_survives_line_movement(self):
        item = cand("core.injection.sql", 10)
        sup = [{"fingerprint": self.fp(item), "reason": "accepted"}]
        self.write(SRC[:1] + ["# new line"] * 5 + SRC[1:])
        final, accepted, st = self.run_triage([cand("core.injection.sql", 15)], sup)
        self.assertEqual(final, [])
        self.assertEqual(st[0]["status"], "active")

    def test_changed_code_unmatches(self):
        item = cand("core.injection.sql", 10)
        sup = [{"fingerprint": self.fp(item), "reason": "accepted"}]
        changed = list(SRC)
        changed[9] = "rows = db.execute('SELECT * FROM t WHERE name=' + request.args['name'])"
        self.write(changed)
        final, accepted, st = self.run_triage([item], sup)
        self.assertEqual(len(final), 1)
        self.assertEqual(st[0]["status"], "unmatched")

    def test_secrets_in_reason_and_owner_redacted(self):
        item = cand("core.injection.sql", 10)
        token = "ghp_" + "a1B2" * 9
        final, accepted, st = self.run_triage([item], [{"fingerprint": self.fp(item), "reason": "rotated, was " + token,
                                                        "owner": "api_key=supersecretvalue1"}])
        text = repr((accepted, st))
        self.assertNotIn(token, text)
        self.assertNotIn("supersecretvalue1", text)

    def test_report_and_issue_close(self):
        item = cand("core.injection.sql", 10)
        fp = self.fp(item)
        final, accepted, st = self.run_triage([item, cand("core.config.cors", 11, "config", "medium")],
                                              [{"fingerprint": fp, "reason": "VPN only", "owner": "ops"},
                                               {"fingerprint": "ffffffffffffffff", "reason": "gone"}])
        doc = {"findings": final, "accepted": accepted, "suppressions": list(st.values()), "dropped": []}
        text = report.render(self.project, doc, {}, [], "")
        self.assertIn("## Accepted risks", text)
        self.assertIn("VPN only", text)
        self.assertIn("matches no finding", text)
        issues = [{"number": 7, "state": "OPEN", "title": "t", "body": "<!-- agent-audit:fp=%s -->" % fp}]
        acc = {a["fingerprint"]: "VPN only" for a in accepted}
        actions, _, _ = file_issues.plan_actions(final, "me/app", "public", {}, issues, [], acc)
        close = [a for a in actions if a["action"] == "close-issue"]
        self.assertTrue(close[0]["accepted"])
        self.assertIn("accepted risk", file_issues.describe(close[0]))
        gh = Recorder()
        with contextlib.redirect_stdout(io.StringIO()):
            done = file_issues.apply(gh, "me/app", close, "")
        self.assertEqual(done[0]["url"], "#7")
        self.assertNotIn("VPN only", repr(gh.calls))  # the reason is never published

    def test_merged_part_does_not_hide_group(self):
        sql = cand("core.injection.sql", 10, sev="critical")
        scan = dict(cand("semgrep.sql", 10, sev="medium"), source="scanner", tool="semgrep", confidence="suspected")
        scan_fp = self.fp(scan)
        final, accepted, st = self.run_triage([sql, scan], [{"fingerprint": scan_fp, "reason": "scanner noise"}])
        self.assertEqual([f["severity"] for f in final], ["critical"])
        self.assertEqual(accepted, [])
        self.assertEqual(st[0]["status"], "partial")


class Recorder:
    def __init__(self):
        self.calls = []

    def comment(self, repo, number, text):
        self.calls.append(("comment", number, text))

    def set_state(self, repo, number, state):
        self.calls.append((state, number))

    def ensure_label(self, repo, name, color):
        pass


if __name__ == "__main__":
    unittest.main()
