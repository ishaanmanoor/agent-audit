import os
import subprocess
import sys
import tempfile
import json
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import eval_fixture  # noqa: E402

KEY = {
    "fixture": "demo",
    "must_find": [
        {"id": "sqli", "path": "app.py", "lines": [10, 12], "area": ["injection"], "min_severity": "high"},
        {"id": "weak-hash", "path": "app.py", "lines": [30, 31], "area": ["auth"], "min_severity": "medium",
         "min_confidence": "likely"},
        {"id": "cors", "path": "app.py", "lines": [50, 50], "min_severity": "low", "optional": True},
    ],
    "must_not_flag": [{"id": "safe-query", "path": "app.py", "lines": [20, 22]}],
}


def f(fid, line, area, sev, conf="likely"):
    return {"id": fid, "title": fid, "area": area, "severity": sev, "confidence": conf,
            "locations": [{"path": "app.py", "start_line": line}]}


class EvalTest(unittest.TestCase):
    def test_calibrated_run_passes_strict(self):
        res = eval_fixture.evaluate([f("A1", 11, "injection", "high"), f("A2", 30, "auth", "high")], KEY)
        sc = res["score"]
        self.assertTrue(sc["passed"])
        self.assertTrue(sc["passed_strict"])
        self.assertEqual((sc["required_found"], sc["required"], sc["calibrated"]), (2, 2, 2))

    def test_under_rated_fails_strict_only(self):
        sc = eval_fixture.evaluate([f("A1", 11, "injection", "medium"), f("A2", 30, "auth", "medium")], KEY)["score"]
        self.assertTrue(sc["passed"])
        self.assertFalse(sc["passed_strict"])
        self.assertEqual(sc["under_rated"], 1)

    def test_blanket_critical_is_not_rewarded(self):
        res = eval_fixture.evaluate([f("A1", 11, "injection", "critical"), f("A2", 30, "auth", "critical")], KEY)
        sc = res["score"]
        self.assertEqual(sc["over_rated"], 1)  # weak-hash fair range is medium-high
        self.assertFalse(sc["passed_strict"])

    def test_low_confidence_counts(self):
        sc = eval_fixture.evaluate([f("A1", 11, "injection", "high"), f("A2", 30, "auth", "medium", "suspected")],
                                   KEY)["score"]
        self.assertEqual(sc["under_confident"], 1)
        self.assertFalse(sc["passed_strict"])

    def test_missed_and_decoy_fail(self):
        sc = eval_fixture.evaluate([f("A1", 21, "injection", "high"), f("A2", 30, "auth", "medium")], KEY)["score"]
        self.assertEqual(sc["required_found"], 1)
        self.assertEqual(sc["decoys_flagged"], 1)
        self.assertFalse(sc["passed"])

    def test_optional_miscalibration_does_not_fail(self):
        res = eval_fixture.evaluate([f("A1", 11, "injection", "high"), f("A2", 30, "auth", "medium"),
                                     f("A3", 50, "config", "critical")], KEY)
        self.assertEqual(len(res["over_rated"]), 1)
        self.assertTrue(res["score"]["passed_strict"])
        self.assertEqual(res["score"]["optional_found"], 1)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            fp, kp = os.path.join(d, "findings.json"), os.path.join(d, "key.json")
            with open(fp, "w") as fh:
                json.dump({"findings": [f("A1", 11, "injection", "medium"), f("A2", 30, "auth", "medium")]}, fh)
            with open(kp, "w") as fh:
                json.dump(KEY, fh)
            run = [sys.executable, os.path.join(ROOT, "tests", "eval_fixture.py"), fp, kp]
            self.assertEqual(subprocess.run(run, capture_output=True).returncode, 0)
            self.assertEqual(subprocess.run(run + ["--strict"], capture_output=True).returncode, 1)
            out = subprocess.run(run + ["--score"], capture_output=True, text=True).stdout
            self.assertEqual(json.loads(out)["under_rated"], 1)


if __name__ == "__main__":
    unittest.main()
