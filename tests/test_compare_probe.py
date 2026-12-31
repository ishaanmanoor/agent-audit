"""Cross-user reads against a local server: one route checks the owner, one does not, one forgets sign-in."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.live import LiveClient, Refused  # noqa: E402
import probe  # noqa: E402


class Notes(BaseHTTPRequestHandler):
    seen, gone = [], set()

    def log_message(self, *a):
        pass

    def do_DELETE(self):
        who = (self.headers.get("Authorization") or "").replace("Bearer tok-", "")
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        Notes.seen.append((self.path, who))
        route, body = self.path.split("/")[1], {"deleted": 1, "id": 1}
        if route == "polite" and who != "alice":  # says no with a 200
            status, body = 200, {"error": "not yours"}
        elif route == "flaky" and who != "alice":
            status = 500
        elif self.path in Notes.gone or route == "never":
            status = 404
        elif route == "open" or route == "loose" and who or who == "alice":
            status = 200
            Notes.gone.add(self.path)
        else:
            status = 403
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        who = (self.headers.get("Authorization") or "").replace("Bearer tok-", "")
        Notes.seen.append((self.path, who))
        note = {"id": 1, "owner": "alice", "text": "groceries", "served_at": "2026-01-01T00:00:%02dZ" % len(Notes.seen)}
        if self.path == "/public/1":
            status, body = 200, note
        elif not who:
            status, body = 401, {}
        elif self.path == "/loose/1" or (self.path == "/strict/1" and who == "alice"):
            status, body = 200, note
        elif self.path == "/mine":  # everyone gets their own record
            status, body = 200, {"id": who, "owner": who, "text": "note of %s" % who, "served_at": note["served_at"]}
        elif self.path == "/empty":
            status, body = 200, []
        else:
            status, body = 404, {}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class CompareTest(unittest.TestCase):
    def setUp(self):
        Notes.seen, Notes.gone = [], set()
        server = ThreadingHTTPServer(("127.0.0.1", 0), Notes)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project = tmp.name
        self.url = "http://127.0.0.1:%d" % server.server_port
        self.cfg = {"live": {"targets": [{"name": "local", "base_url": self.url}], "rate_limit_per_second": 1000,
                             "accounts": [{"name": "alice", "token": "tok-alice"}, {"name": "bob", "token": "tok-bob"}]}}

    def probe(self, path, **more):
        item = dict({"id": "C1", "target": "local", "path": path, "owner": "alice",
                     "location": {"path": "src/notes.js", "start_line": 4, "symbol": "GET " + path}}, **more)
        results, findings = probe.run_plan(self.project, self.cfg, {"requests": [item]}, True)
        return results[0]["result"], findings

    def test_only_routes_that_serve_the_owners_record_to_others_are_reported(self):
        result, findings = self.probe("/loose/1")
        self.assertEqual((result, findings[0]["rule_id"], findings[0]["confidence"]),
                         ("vulnerable", "core.authz.idor", "likely"))
        self.assertIn("as bob returned what alice gets", findings[0]["reproduction"])
        self.assertEqual(Notes.seen, [("/loose/1", "alice"), ("/loose/1", "bob"), ("/loose/1", "")])
        result, findings = self.probe("/public/1")
        self.assertEqual(findings[0]["rule_id"], "core.authz.missing-auth")
        for path in ("/strict/1", "/mine"):
            self.assertEqual(self.probe(path), ("protected", []), path)
        for path in ("/empty", "/nothing"):
            self.assertEqual(self.probe(path), ("baseline-failed", []), path)

    def test_only_writes_that_work_for_others_are_reported(self):
        live = self.cfg["live"]
        live["write_routes"] = ["DELETE /%s/1" % r for r in ("open", "loose", "strict", "polite", "flaky", "never")]
        for route, rule in (("open", "core.authz.missing-auth"), ("loose", "core.authz.idor")):
            result, findings = self.probe("/%s/1" % route, method="DELETE")  # the owner's own delete then finds nothing
            self.assertEqual((result, findings[0]["rule_id"], findings[0]["confidence"]), ("vulnerable", rule, "likely"))
        self.assertIn("DELETE /loose/1 as bob returned 2xx; then as alice: HTTP 404", findings[0]["reproduction"])
        self.assertEqual(Notes.seen[-3:], [("/loose/1", ""), ("/loose/1", "bob"), ("/loose/1", "alice")])
        for route, result in (("strict", "protected"), ("polite", "inconclusive"), ("flaky", "inconclusive"),
                              ("never", "baseline-failed")):
            self.assertEqual(self.probe("/%s/1" % route, method="delete"), (result, []), route)

    def test_no_write_is_sent_outside_the_safeguards(self):
        live = self.cfg["live"]
        self.assertEqual(self.probe("/open/1", method="DELETE"), ("refused", []))
        live["race_routes"] = ["DELETE /open/1"]  # agreeing to one kind of write is not agreeing to the other
        self.assertEqual(self.probe("/open/1", method="DELETE"), ("refused", []))
        live["write_routes"] = ["DELETE /open/1", "TRACE /open/1"]
        self.assertEqual(self.probe("/open/2", method="DELETE"), ("refused", []))
        self.assertEqual(self.probe("/open/1", method="TRACE"), ("refused", []))
        # someone at the console says yes, and it is still refused
        client = LiveClient(self.project, {"live": dict(live, production_hosts=["127.0.0.1"], allow_production=True)},
                            confirm=lambda host: True)
        with self.assertRaisesRegex(Refused, "staging only"):
            client.write("local", "DELETE", "/open/1")
        for more in ({"max_requests": 2}, {"accounts": live["accounts"][:1]}, {"accounts": live["accounts"] + [{"name": "carol"}]}):
            self.cfg = {"live": dict(live, **more)}
            self.assertEqual(self.probe("/open/1", method="DELETE"), ("refused", []), more)
        self.assertEqual(Notes.seen, [])

    def test_one_account_is_not_enough(self):
        self.cfg["live"]["accounts"] = self.cfg["live"]["accounts"][:1]
        self.assertEqual(self.probe("/loose/1"), ("refused", []))
        self.assertEqual(Notes.seen, [])

    def test_the_dry_run_sends_nothing(self):
        os.makedirs(os.path.join(self.project, ".security-audit", "live"))
        with open(os.path.join(self.project, "audit.config.yml"), "w", encoding="utf-8") as fh:
            fh.write("live:\n  targets:\n    - name: local\n      base_url: %s\n" % self.url)
        with open(os.path.join(self.project, ".security-audit", "live", "plan.json"), "w", encoding="utf-8") as fh:
            json.dump({"requests": [{"id": "C1", "target": "local", "path": "/loose/1", "owner": "alice"}]}, fh)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "probe.py"), self.project],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("every other account and anonymous", proc.stdout)
        self.assertEqual(Notes.seen, [])


if __name__ == "__main__":
    unittest.main()
