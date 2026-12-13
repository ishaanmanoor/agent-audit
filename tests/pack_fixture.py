"""Shared helpers for pack fixture tests: find Semgrep, scan a fixture copy, check neutrality."""
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))


def find_semgrep():
    found = shutil.which("semgrep")
    if found:
        return found
    dirs = [sysconfig.get_path("scripts")]
    if os.name == "nt":
        dirs.append(sysconfig.get_path("scripts", scheme="nt_user"))
    names = ("pysemgrep.exe", "semgrep.exe") if os.name == "nt" else ("semgrep",)
    for d in dirs:
        for name in names:
            path = os.path.join(d, name)
            if os.path.isfile(path):
                return path
    return None


SEMGREP = find_semgrep()
LABELS = re.compile(r"\b(?:safe|unsafe|vulnerable|insecure|planted|decoy|exploit)\b", re.IGNORECASE)
COMMENT = re.compile(r"^\s*(//|#(?!!)|/\*|\*)")


def assert_neutral(test, fixture_dir):
    """No file names, text or comments that tell the reviewer which code is the bug."""
    for root, dirs, files in os.walk(fixture_dir):
        for name in dirs + files:
            test.assertIsNone(LABELS.search(name), name)
        for name in files:
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            test.assertIsNone(LABELS.search(text), path)
            if not name.endswith((".md", ".json", ".txt")):
                for n, line in enumerate(text.splitlines(), 1):
                    test.assertIsNone(COMMENT.match(line), "%s:%d has a comment" % (path, n))


def assert_recon_loads(test, fixture, pack):
    """recon.py picks the pack from the fixture's own signals."""
    with tempfile.TemporaryDirectory() as temp:
        project = os.path.join(temp, fixture)
        shutil.copytree(os.path.join(ROOT, "tests", "fixtures", fixture), project)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "recon.py"), project],
                              capture_output=True, text=True, timeout=120)
        test.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(os.path.join(project, ".security-audit", "recon.json"), encoding="utf-8") as fh:
            names = {p["name"] for p in json.load(fh)["packs"]}
    test.assertIn(pack, names)


def scan(fixture, packs):
    """Run the packs' Semgrep rules over a temp copy of tests/fixtures/<fixture> (Semgrep skips tests/)."""
    with tempfile.TemporaryDirectory() as temp:
        shutil.copytree(os.path.join(ROOT, "tests", "fixtures", fixture), os.path.join(temp, fixture))
        cmd = [SEMGREP, "scan", "--json", "--metrics=off", "--quiet", "--disable-version-check"]
        for pack in packs:
            cmd += ["--config", os.path.join(ROOT, "packs", pack, "checks", "semgrep")]
        proc = subprocess.run(cmd + [fixture], cwd=temp, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, encoding="utf-8", timeout=300)
    if proc.returncode not in (0, 1):
        raise AssertionError(proc.stderr + proc.stdout)
    data = json.loads(proc.stdout)
    if data.get("errors"):
        raise AssertionError(data["errors"])
    findings = []
    for r in data.get("results", []):
        meta = ((r.get("extra") or {}).get("metadata") or {}).get("agent_audit") or {}
        path = r["path"].replace("\\", "/").split(fixture + "/", 1)[-1]
        findings.append({"id": r["check_id"], "title": r["extra"].get("message", ""),
                         "area": meta.get("area", "config"), "severity": meta.get("severity", "medium"),
                         "confidence": meta.get("confidence", "suspected"),
                         "locations": [{"path": path, "start_line": r["start"]["line"], "end_line": r["end"]["line"]}]})
    return findings


def score_scanner(test, fixture, packs):
    """Every rule-backed bug found, no lookalike flagged, no finding outside a keyed bug; >= 2 review-only bugs."""
    import eval_fixture
    with open(os.path.join(ROOT, "tests", "expected", fixture + ".json"), encoding="utf-8") as fh:
        key = json.load(fh)
    findings = scan(fixture, packs)
    scanner_key = dict(key, must_find=[i for i in key["must_find"] if i.get("semgrep", True)])
    res = eval_fixture.evaluate(findings, scanner_key)
    test.assertEqual(res["missed"], [], res)
    test.assertEqual(res["decoys_flagged"], [], res)
    def keyed(f):
        loc = f["locations"][0]
        return any(i["path"] == loc["path"] and i["lines"][0] <= loc["start_line"] <= i["lines"][1]
                   for i in scanner_key["must_find"])
    test.assertEqual([f for f in findings if not keyed(f)], [], "findings outside the answer key")
    test.assertGreaterEqual(len([i for i in key["must_find"] if not i.get("semgrep", True)]), 2)
