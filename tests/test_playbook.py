"""The playbook stays small, and every file and section it names exists."""
import glob
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.findings import validate  # noqa: E402

BUDGETS = {"AUDIT.md": 4500, "audit/worker.md": 3000}  # bytes; every audit, or every subagent, pays for these
PHASE_FILES = ["recon.md", "diff.md", "review.md", "live.md", "triage.md", "poc.md", "report.md", "issues.md", "worker.md"]


def read(rel):
    with open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8") as fh:
        return fh.read()


class PlaybookTest(unittest.TestCase):
    def test_size_budgets(self):
        for rel, limit in BUDGETS.items():
            self.assertLessEqual(len(read(rel).encode("utf-8")), limit, rel)

    def test_core_names_every_phase_file_and_nothing_else(self):
        named = set(re.findall(r"`audit/([\w-]+\.md)`", read("AUDIT.md")))
        on_disk = {os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "audit", "*.md"))}
        self.assertEqual(named, set(PHASE_FILES))
        self.assertEqual(on_disk, set(PHASE_FILES))

    def test_every_script_and_playbook_file_named_exists(self):
        for rel in ["AUDIT.md"] + ["audit/" + n for n in PHASE_FILES]:
            for path in re.findall(r"AGENT_AUDIT_ROOT/([\w./-]+\.\w+)", read(rel)):
                self.assertTrue(os.path.isfile(os.path.join(ROOT, *path.split("/"))), "%s names %s" % (rel, path))
            for name in re.findall(r"`([a-z]+\.md)`", read(rel)):
                if name == "notes.md":  # written into the project
                    continue
                self.assertIn(name, PHASE_FILES, "%s names %s" % (rel, name))

    def test_worker_example_is_a_valid_candidate(self):
        reply = json.loads(re.search(r"```json\n(.*?)```", read("audit/worker.md"), re.S).group(1))
        for finding in reply["candidates"]:
            self.assertEqual(validate(finding), [])


if __name__ == "__main__":
    unittest.main()
