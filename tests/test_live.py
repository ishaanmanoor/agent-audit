import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from lib.live import LiveClient, Refused, blocked_address, blocked_ip, is_production, resolve_env  # noqa: E402

ALICE, BOB = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"


class Mock(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def reply(self, status, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        Mock.seen.append(("GET", self.path, self.headers.get("Authorization")))
        auth = self.headers.get("Authorization") or ""
        if self.path == "/api/admin/users":
            return self.reply(200, [{"id": 1, "email": "a@example.test"}])
        if self.path == "/api/notes/1":
            return self.reply(200 if auth else 401, {"id": 1})
        if self.path == "/api/private":
            return self.reply(403, {"error": "forbidden"})
        if self.path == "/redirect":
            return self.reply(302, {}, {"Location": "http://169.254.169.254/"})
        if self.path.startswith("/rest/v1/notes"):
            return self.reply(200, [{"id": 1, "user_id": ALICE, "body": "x"}])
        if self.path.startswith("/rest/v1/messages"):
            if auth.endswith("tok-alice"):
                return self.reply(200, [{"id": 1, "sender_id": ALICE}, {"id": 2, "sender_id": BOB}])
            return self.reply(200, [])
        if self.path.startswith("/rest/v1/"):
            return self.reply(200, [])
        self.reply(404, {})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        Mock.seen.append(("POST", self.path, body))
        if self.path.startswith("/auth/v1/token"):
            name = body["email"].split("@")[0]
            uid = {"alice": ALICE, "bob": BOB}[name]
            return self.reply(200, {"access_token": "tok-" + name, "user": {"id": uid}})
        if self.path == "/mcp":
            if body.get("method") == "tools/list":
                return self.reply(200, {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "export"}]}})
            return self.reply(200, {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18"}})
        self.reply(404, {})


def cfg_for(base, **live):
    conf = {"targets": [{"name": "local", "base_url": base}], "rate_limit_per_second": 1000, "max_requests": 50}
    conf.update(live)
    return {"live": conf}


class ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Mock)
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        Mock.seen.clear()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class ClientTest(ServerCase):
    def client(self, **live):
        return LiveClient(self.tmp, cfg_for(self.base, **live), confirm=lambda host: False, sleep=lambda s: None)

    def test_refuses_unlisted_target_and_writes(self):
        c = self.client()
        with self.assertRaises(Refused):
            c.request("other", "GET", "/")
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            with self.assertRaises(Refused):
                c.request("local", method, "/api/notes/1", body={"x": 1})
        with self.assertRaises(Refused):
            c.request("local", "POST", "/mcp", body={"jsonrpc": "2.0", "method": "tools/call"})
        self.assertEqual(Mock.seen, [])

    def test_budget_and_no_redirects(self):
        c = self.client(max_requests=2)
        self.assertEqual(c.request("local", "GET", "/redirect")["status"], 302)
        c.request("local", "GET", "/api/private")
        with self.assertRaises(Refused):
            c.request("local", "GET", "/api/private")
        self.assertEqual(len(Mock.seen), 2)

    def test_path_cannot_change_host(self):
        c = self.client()
        resp = c.request("local", "GET", "//evil.example/x")
        self.assertEqual(Mock.seen[0][1], "/evil.example/x")
        self.assertEqual(resp["status"], 404)

    def test_production_needs_flag_and_console_confirmation(self):
        prod = {"name": "prod-api", "base_url": self.base}
        self.assertTrue(is_production(prod, {}))
        self.assertTrue(is_production({"name": "x", "base_url": "https://api.example.com"},
                                      {"production_hosts": ["example.com"]}))
        self.assertFalse(is_production({"name": "staging", "base_url": "https://staging.product.dev"}, {}))
        cfg = {"live": {"targets": [prod]}}
        with self.assertRaisesRegex(Refused, "allow_production"):
            LiveClient(self.tmp, cfg, confirm=lambda h: True).request("prod-api", "GET", "/")
        cfg["live"]["allow_production"] = True
        with self.assertRaisesRegex(Refused, "not confirmed"):
            LiveClient(self.tmp, cfg, confirm=lambda h: False).request("prod-api", "GET", "/")
        LiveClient(self.tmp, cfg, confirm=lambda h: h == "127.0.0.1", sleep=lambda s: None).request("prod-api", "GET", "/")
        self.assertEqual(len(Mock.seen), 1)

    def test_env_refs_limited_to_audit_prefix(self):
        os.environ["AUDIT_X_TEST"] = "v"
        self.assertEqual(resolve_env("env:AUDIT_X_TEST"), "v")
        with self.assertRaises(Refused):
            resolve_env("env:AWS_SECRET_ACCESS_KEY")

    def test_address_forms(self):
        self.assertTrue(blocked_ip("::ffff:169.254.169.254"))
        self.assertTrue(blocked_ip("fe80::1%3"))
        self.assertTrue(blocked_ip("0.0.0.0"))
        self.assertFalse(blocked_ip("127.0.0.1"))
        self.assertTrue(blocked_address("no-such-host.invalid"))

    def test_metadata_address_refused(self):
        cfg = {"live": {"targets": [{"name": "meta", "base_url": "http://169.254.169.254"}]}}
        with self.assertRaisesRegex(Refused, "metadata"):
            LiveClient(self.tmp, cfg).request("meta", "GET", "/")


def write_config(project, text):
    with open(os.path.join(project, "audit.config.yml"), "w", encoding="utf-8") as fh:
        fh.write(text)


class ProbeScriptTest(ServerCase):
    def run_script(self, *args, env=None):
        e = dict(os.environ, **(env or {}))
        return subprocess.run([sys.executable] + list(args), capture_output=True, text=True, env=e)

    def test_plan_dry_run_then_send(self):
        write_config(self.tmp, "live:\n  targets:\n    - name: local\n      base_url: %s\n"
                               "  rate_limit_per_second: 100\n  accounts:\n    - name: bob\n      token: env:AUDIT_T_BOB\n" % self.base)
        os.makedirs(os.path.join(self.tmp, ".security-audit", "live"))
        plan = {"requests": [
            {"id": "P1", "target": "local", "method": "GET", "path": "/api/admin/users", "expect": "denied",
             "rule_id": "core.authz.missing-auth", "title": "Admin user list is public", "severity": "critical",
             "location": {"path": "src/routes/admin.js", "start_line": 12}},
            {"id": "P2", "target": "local", "method": "GET", "path": "/api/notes/1", "as": "bob", "expect": "denied",
             "location": {"path": "src/routes/notes.js", "start_line": 17}},
            {"id": "P3", "target": "local", "method": "GET", "path": "/api/private", "expect": "denied"}]}
        with open(os.path.join(self.tmp, ".security-audit", "live", "plan.json"), "w") as fh:
            json.dump(plan, fh)
        dry = self.run_script(os.path.join(ROOT, "scripts", "probe.py"), self.tmp)
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("Nothing was sent", dry.stdout)
        self.assertEqual(Mock.seen, [])
        sent = self.run_script(os.path.join(ROOT, "scripts", "probe.py"), self.tmp, "--send", env={"AUDIT_T_BOB": "bob-token"})
        self.assertEqual(sent.returncode, 0, sent.stderr)
        with open(os.path.join(self.tmp, ".security-audit", "candidates", "live-plan.json")) as fh:
            found = json.load(fh)
        self.assertEqual([f["locations"][0]["path"] for f in found], ["src/routes/admin.js", "src/routes/notes.js"])
        self.assertTrue(all(f["confidence"] == "confirmed" and f["source"] == "live" for f in found))
        with open(os.path.join(self.tmp, ".security-audit", "live", "requests.json")) as fh:
            self.assertEqual(len(json.load(fh)), 3)
        self.assertNotIn("bob-token", json.dumps(found))

    def test_mcp_probe(self):
        write_config(self.tmp, "live:\n  targets:\n    - name: local\n      base_url: %s\n  rate_limit_per_second: 100\n" % self.base)
        r = self.run_script(os.path.join(ROOT, "scripts", "probe.py"), self.tmp, "--mcp", "local", "--send")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.tmp, ".security-audit", "candidates", "live-mcp.json")) as fh:
            self.assertEqual(json.load(fh)[0]["rule_id"], "mcp.auth.per-tool")
        self.assertEqual([s[2]["method"] for s in Mock.seen], ["initialize", "tools/list"])

    def test_supabase_probe(self):
        proj = os.path.join(self.tmp, "app")
        shutil.copytree(os.path.join(ROOT, "tests", "fixtures", "supabase-app"), proj)
        write_config(proj, "live:\n  targets:\n    - name: staging\n      base_url: %s\n  rate_limit_per_second: 100\n"
                           "  accounts:\n    - name: alice\n      email: alice@example.test\n      password: env:AUDIT_PW\n"
                           "    - name: bob\n      email: bob@example.test\n      password: env:AUDIT_PW\n"
                           "  supabase:\n    url: %s\n    anon_key: env:AUDIT_ANON\n" % (self.base, self.base))
        script = os.path.join(ROOT, "packs", "supabase", "checks", "rls_probe.py")
        r = self.run_script(script, proj, "--send", env={"AUDIT_PW": "pw", "AUDIT_ANON": "anon-key"})
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        with open(os.path.join(proj, ".security-audit", "candidates", "live-supabase.json")) as fh:
            found = json.load(fh)
        titles = sorted(f["title"] for f in found)
        self.assertIn("Anyone with the anon key can read public.notes", titles)
        self.assertIn("Signed-in users can read other users' rows in public.messages", titles)
        self.assertTrue(all(m in ("GET", "POST") for m, *_ in Mock.seen))
        self.assertTrue(all(p.startswith("/auth/v1/token") for m, p, *_ in Mock.seen if m == "POST"))


if __name__ == "__main__":
    unittest.main()
