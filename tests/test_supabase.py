import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "packs", "supabase", "checks"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import rls_audit  # noqa: E402
import triage  # noqa: E402

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "supabase-app")


class SplitSqlTest(unittest.TestCase):
    def test_comments_quotes_and_dollar_bodies(self):
        sql = ("-- a; comment\ncreate table t (x text default 'a;b');\n"
               "create function f() returns int as $body$ select 1; select 2; $body$ language sql;\n"
               "/* block; */ alter table t enable row level security;")
        stmts = list(rls_audit.split_sql(sql))
        self.assertEqual(len(stmts), 3)
        self.assertEqual(stmts[0][1], 2)
        self.assertIn("select 2", stmts[1][0])
        self.assertEqual(stmts[2][1], 4)

    def test_replay_drop_and_revoke(self):
        s = rls_audit.Schema()
        for stmt, line in rls_audit.split_sql(
                "create table public.a (id int); create table b (id int); alter table b enable row level security;"
                "create policy p on b for select using (true); drop policy p on b; drop table if exists a;"):
            s.apply(stmt, "x.sql", line)
        self.assertEqual(list(s.tables), [("public", "b")])
        self.assertTrue(s.tables[("public", "b")]["rls"])
        self.assertEqual(s.policies, {})


class FixtureTest(unittest.TestCase):
    def run_audit(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "f.json")
            subprocess.run([sys.executable, os.path.join(ROOT, "packs", "supabase", "checks", "rls_audit.py"),
                            FIXTURE, "--out", out], check=True, capture_output=True)
            with open(out, encoding="utf-8") as fh:
                return json.load(fh)

    def test_finds_planted_and_skips_decoys_after_triage(self):
        findings = self.run_audit()
        final, dropped = triage.triage(FIXTURE, findings, [], [])
        with open(os.path.join(ROOT, "tests", "expected", "supabase-app.json"), encoding="utf-8") as fh:
            expected = json.load(fh)
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import eval_fixture
        res = eval_fixture.evaluate(final, expected)
        self.assertEqual(res["missed"], [], res)
        self.assertEqual(res["decoys_flagged"], [], res)
        self.assertEqual(len(res["found"]), 7)
        self.assertEqual([d["reason"] for d in dropped], ["suspected low"])

    def test_key_evidence_is_redacted(self):
        for f in self.run_audit():
            if f["rule_id"] == "supabase.keys.service-role-exposed":
                self.assertNotIn("3c-3BY2qcRx4tHMK", json.dumps(f))


if __name__ == "__main__":
    unittest.main()
