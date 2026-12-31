"""Parallel copies of one write, against a local server with an atomic and a non-atomic transfer."""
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

COPIES = 5


class Bank(BaseHTTPRequestHandler):
    balance, lock, together, seen = 0, threading.Lock(), None, 0

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        Bank.seen += 1
        if self.path == "/transfer":  # read, wait for the others to have read too, then write
            funds = Bank.balance
            try:
                Bank.together.wait(5)
            except threading.BrokenBarrierError:
                pass
            ok = funds >= 100
            if ok:
                Bank.balance = funds - 100
        else:
            with Bank.lock:
                ok = Bank.balance >= 100
                if ok:
                    Bank.balance -= 100
        self.send_response(200 if ok else 402)
        self.send_header("Content-Length", "0")
        self.end_headers()


class RaceTest(unittest.TestCase):
    def setUp(self):
        Bank.balance, Bank.seen, Bank.together = 100, 0, threading.Barrier(COPIES)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Bank)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project = tmp.name
        self.url = "http://127.0.0.1:%d" % server.server_port
        self.cfg = {"live": {"targets": [{"name": "local", "base_url": self.url}], "max_requests": 20,
                             "race_routes": ["POST /transfer", "POST /withdraw"]}}

    def item(self, path, **more):
        return dict({"id": "R1", "target": "local", "method": "POST", "path": path, "copies": COPIES,
                     "body": {"cents": 100},
                     "location": {"path": "src/wallet.js", "start_line": 3, "symbol": "POST " + path}}, **more)

    def test_a_double_spend_is_reported_and_a_conditional_update_is_not(self):
        results, findings = probe.run_plan(self.project, self.cfg, {"requests": [self.item("/transfer")]}, True)
        self.assertEqual((results[0]["result"], results[0]["successes"]), ("vulnerable", COPIES))
        self.assertEqual((findings[0]["rule_id"], findings[0]["area"], findings[0]["confidence"]),
                         ("core.abuse.non-atomic-state-change", "abuse", "likely"))
        Bank.balance = 100
        results, findings = probe.run_plan(self.project, self.cfg, {"requests": [self.item("/withdraw")]}, True)
        self.assertEqual((results[0]["result"], results[0]["successes"], findings), ("protected", 1, []))
        self.assertEqual(Bank.balance, 0)

    def test_nothing_is_sent_outside_the_safeguards(self):
        def refused(path="/transfer", method="POST", copies=COPIES, **live):
            client = LiveClient(self.project, {"live": dict(self.cfg["live"], **live)}, confirm=lambda host: True)
            with self.assertRaises(Refused) as caught:
                client.race("local", method, path, copies)
            return str(caught.exception)

        self.assertIn("race_routes", refused("/other"))
        self.assertIn("race_routes", refused(method="DELETE", race_routes=["DELETE /transfer"]))
        self.assertIn("race_routes", refused(race_routes=[]))
        for copies in (1, 11, "5", None):
            self.assertIn("copies", refused(copies=copies))
        self.assertIn("budget", refused(max_requests=COPIES - 1))
        self.assertIn("staging only", refused(production_hosts=["127.0.0.1"], allow_production=True))
        self.assertEqual(Bank.seen, 0)

    def test_the_dry_run_shows_the_body_and_sends_nothing(self):
        os.makedirs(os.path.join(self.project, ".security-audit", "live"))
        with open(os.path.join(self.project, "audit.config.yml"), "w", encoding="utf-8") as fh:
            fh.write("live:\n  targets:\n    - name: local\n      base_url: %s\n" % self.url)
        with open(os.path.join(self.project, ".security-audit", "live", "plan.json"), "w", encoding="utf-8") as fh:
            json.dump({"requests": [self.item("/transfer")]}, fh)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "probe.py"), self.project],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("5 parallel copies of POST /transfer", proc.stdout)
        self.assertIn('{"cents": 100}', proc.stdout)
        self.assertEqual(Bank.seen, 0)


if __name__ == "__main__":
    unittest.main()
