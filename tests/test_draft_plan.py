"""probe.py --draft: a plan of cross-user reads from recon's routes and the accounts' records."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import probe  # noqa: E402


def route(label, path="r.js", line=1, kind="route", op=None):
    e = {"kind": kind, "path": path, "line": line, "label": label}
    return dict(e, spec=[{"op": op}]) if op else e


def live(*records):
    return {"targets": [{"name": "staging", "base_url": "http://127.0.0.1:9"}],
            "accounts": [{"name": "alice", "records": list(records)}, {"name": "bob"}]}


class DraftTest(unittest.TestCase):
    def symbols(self, entries, *records):
        requests, problems, _ = probe.draft(entries, live(*records), "staging")
        return [r["location"]["symbol"] for r in requests], len(problems)

    def test_records_find_their_route(self):
        entries = [route("GET /api/notes/:id"), route("GET /api/notes/export"), route("DELETE /api/notes/:id"),
                   route("GET /orders/{id}/lines"), route("GET /:id", op="GET /api/tickets/{id}")]
        for record, label in (("/api/notes/7", "GET /api/notes/:id"), ("/api/notes/7?full=1", "GET /api/notes/:id"),
                              ("/api/notes/export", "GET /api/notes/export"), ("/api/tickets/3", "GET /:id"),
                              ("/v2/orders/5/lines", "GET /orders/{id}/lines")):  # mounted under a prefix
            self.assertEqual(self.symbols(entries, record), ([label], 0), record)

    def test_a_mounted_router_is_known_by_its_file(self):
        entries = [route("GET /{expense_id}", "app/routes/expenses.py"), route("GET /{name}", "app/routes/receipts.py")]
        self.assertEqual(self.symbols(entries, "/expenses/7"), (["GET /{expense_id}"], 0))
        self.assertEqual(self.symbols(entries, "/api/receipts/a.png"), (["GET /{name}"], 0))
        self.assertEqual(self.symbols(entries, "/trips/7"), ([], 1))

    def test_no_guessing(self):
        self.assertEqual(self.symbols([route("GET /:id")], "/api/tickets/3"), ([], 1))
        self.assertEqual(self.symbols([route("GET /a/:id", "x.js"), route("GET /a/:id", "y.js")], "/a/3"), ([], 1))
        self.assertEqual(self.symbols([route("POST /a/:id")], "/a/3"), ([], 1))
        self.assertEqual(self.symbols([route("GET /a/:id")], "https://other.example/a/3"), ([], 1))

    def test_routes_without_a_record_are_named(self):
        _, _, untested = probe.draft([route("GET /a/:id"), route("GET /b/:id"), route("GET /c")], live("/a/1"), "staging")
        self.assertEqual([e["label"] for e in untested], ["GET /b/:id"])

    def test_many_routes_stay_fast(self):
        entries = [route("GET /" + "/".join([":a"] * 30) + "/%d" % n) for n in range(3000)]
        start = time.time()
        probe.draft(entries, live(*["/" + "x/" * 40 + str(n) for n in range(50)]), "staging")
        self.assertLess(time.time() - start, 10)

    def test_command_writes_once_and_sends_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".security-audit"))
            with open(os.path.join(tmp, "audit.config.yml"), "w", encoding="utf-8") as fh:
                fh.write("live:\n  targets:\n    - name: staging\n      base_url: http://127.0.0.1:9\n  accounts:\n"
                         "    - name: alice\n      records: [/api/notes/7]\n    - name: bob\n")
            with open(os.path.join(tmp, ".security-audit", "recon.json"), "w", encoding="utf-8") as fh:
                json.dump({"entries": [route("GET /api/notes/:id", "src/notes.js", 17)]}, fh)

            def run(*args):
                return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "probe.py"), tmp] + list(args),
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", timeout=60)
            self.assertIn("not in live.targets", run("--draft", "prod").stderr)
            done = run("--draft", "staging", "--send")
            self.assertEqual(done.returncode, 0, done.stderr)
            with open(os.path.join(tmp, ".security-audit", "live", "plan.json"), encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), {"requests": [{
                    "id": "C1", "target": "staging", "path": "/api/notes/7", "owner": "alice",
                    "location": {"path": "src/notes.js", "start_line": 17, "symbol": "GET /api/notes/:id"}}]})
            self.assertFalse(os.path.exists(os.path.join(tmp, ".security-audit", "live", "requests.json")))
            self.assertIn("already exists", run("--draft", "staging").stderr)
            self.assertIn("/api/notes/7 as alice, then every other account", run().stdout)


if __name__ == "__main__":
    unittest.main()
