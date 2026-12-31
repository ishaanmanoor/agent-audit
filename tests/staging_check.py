#!/usr/bin/env python3
"""Run the live probe against a real app on this machine and check its safeguards from the server's side.

Usage: python tests/staging_check.py [--python VENV_PYTHON]

The app is a copy of tests/fixtures/python-web-app with a new database, two test accounts and one manager, on a free
port of 127.0.0.1. Nothing leaves this machine, and the copy, its data and the server are removed at the end. It
needs the fixture's packages, so it is not part of the test suite:

  python -m venv staging-env
  staging-env/bin/python -m pip install -r tests/fixtures/python-web-app/requirements.txt   # Scripts\\ on Windows
  python tests/staging_check.py --python staging-env/bin/python

Not covered: typing the host name for a production target, which needs a person at a console.
"""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORDER = '''
import json, time
from app.main import app as real
async def app(scope, receive, send):
    if scope["type"] == "http":
        with open("hits.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps([time.time(), scope["method"], scope["path"]]) + "\\n")
    await real(scope, receive, send)
'''
SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password_hash TEXT, role TEXT, display_name TEXT, department TEXT);
CREATE TABLE expenses (id INTEGER PRIMARY KEY, owner_id INTEGER, amount_cents INTEGER, description TEXT, status TEXT,
                       approved_by INTEGER);
CREATE TABLE invites (token TEXT, team_id INTEGER, created_by INTEGER, used_at TEXT);
CREATE TABLE team_members (team_id INTEGER, user_id INTEGER);
CREATE TABLE guest_passes (token TEXT, used_at TEXT, used_by INTEGER);
INSERT INTO invites VALUES ('invite-1', 1, 3, NULL);
INSERT INTO guest_passes VALUES ('pass-1', NULL, NULL);
INSERT INTO expenses VALUES (7, 1, 4200, 'taxi to the airport', 'pending', NULL);
"""
CONFIG = """live:
  targets:
    - name: %(name)s
      base_url: %(url)s
  rate_limit_per_second: %(rate)s
  max_requests: %(budget)s
  allow_production: %(allow)s
  production_hosts: [%(hosts)s]
  race_routes: [%(race)s]
  write_routes: [%(write)s]
  accounts:
    - name: alice
      token: env:AUDIT_ALICE_TOKEN
      records: [/expenses/7]
    - name: bob
      token: env:AUDIT_BOB_TOKEN
    - name: manager
      token: env:AUDIT_MANAGER_TOKEN
"""


class Staging:
    def __init__(self, base, python):
        self.dir = os.path.join(base, "app")
        shutil.copytree(os.path.join(ROOT, "tests", "fixtures", "python-web-app"), self.dir)
        for folder in ("receipts", "exports"):
            os.makedirs(os.path.join(self.dir, "data", folder))
        self.write("recorder.py", RECORDER)
        self.write("data/exports/may.csv", "id,cents\n7,4200\n")
        password = secrets.token_urlsafe(12)
        db = sqlite3.connect(os.path.join(self.dir, "data", "expenses.db"))
        db.executescript(SCHEMA)
        for i, (name, role) in enumerate((("alice", "employee"), ("bob", "employee"), ("manager", "manager")), 1):
            db.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, 'test')",
                       (i, name + "@staging.test", hashlib.md5(password.encode()).hexdigest(), role, name))
        db.commit()
        db.close()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.url = "http://127.0.0.1:%d" % port
        self.log = open(os.path.join(base, "server.log"), "w", encoding="utf-8")
        self.server = subprocess.Popen(
            [python, "-m", "uvicorn", "recorder:app", "--host", "127.0.0.1", "--port", str(port)], cwd=self.dir,
            env=dict(os.environ, JWT_SECRET=secrets.token_hex(32)), stdout=self.log, stderr=subprocess.STDOUT)
        self.wait(os.path.join(base, "server.log"))
        self.env = dict(os.environ)
        for name in ("alice", "bob", "manager"):
            body = json.dumps({"email": name + "@staging.test", "password": password}).encode()
            req = urllib.request.Request(self.url + "/auth/login", body, {"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.env["AUDIT_%s_TOKEN" % name.upper()] = json.load(resp)["token"]

    def wait(self, log):
        for _ in range(100):
            try:
                urllib.request.urlopen(self.url + "/health", timeout=1).close()
                return
            except OSError:
                if self.server.poll() is not None:
                    break
                time.sleep(0.2)
        with open(log, encoding="utf-8", errors="replace") as fh:
            sys.exit("The app did not start:\n" + fh.read()[-1500:])

    def close(self):
        if hasattr(self, "server"):
            self.server.terminate()
            self.server.wait(10)
            self.log.close()

    def write(self, rel, text):
        with open(os.path.join(self.dir, *rel.split("/")), "w", encoding="utf-8") as fh:
            fh.write(text)

    def config(self, name="staging", rate=50, budget=50, allow="false", hosts="", race="", write=""):
        self.write("audit.config.yml", CONFIG % dict(name=name, url=self.url, rate=rate, budget=budget, allow=allow,
                                                     hosts=hosts, race=race, write=write))

    def hits(self):
        with open(os.path.join(self.dir, "hits.jsonl"), encoding="utf-8") as fh:
            return [json.loads(line) for line in fh]

    def count(self, query):
        db = sqlite3.connect(os.path.join(self.dir, "data", "expenses.db"))
        try:
            return db.execute(query).fetchone()[0]
        finally:
            db.close()

    def script(self, name, *args):
        # no console for the child, so the production prompt cannot be answered by, or wait for, whoever runs this
        detach = {"creationflags": subprocess.DETACHED_PROCESS} if os.name == "nt" else {"start_new_session": True}
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", name), self.dir] + list(args), env=self.env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              encoding="utf-8", timeout=60, **detach)
        return proc.stdout

    def probe(self, requests, *args):
        """Run a plan. Returns (output, what the server saw)."""
        if requests is not None:
            self.write(".security-audit/live/plan.json", json.dumps({"requests": requests}))
        before = len(self.hits())
        out = self.script("probe.py", *args)
        return out, self.hits()[before:]


def item(path, method="GET", target="staging", **more):
    return dict({"id": "P", "target": target, "method": method, "path": path}, **more)


def run(app):
    """Yield (what was checked, passed, detail)."""
    app.config()
    app.script("recon.py")
    out, seen = app.probe(None, "--draft", "staging")
    plan = os.path.join(app.dir, ".security-audit", "live", "plan.json")
    yield "drafting a plan sends nothing", os.path.isfile(plan) and not seen, out
    out, seen = app.probe(None)
    yield "a dry run sends nothing", "would send" in out and not seen, out

    out, seen = app.probe(None, "--send")
    yield "another user's expense is reported", "vulnerable" in out and len(seen) == 4, out
    with open(os.path.join(app.dir, ".security-audit", "live", "requests.json"), encoding="utf-8") as fh:
        log = json.load(fh)
    yield "the log matches what the server saw", [(r["method"], r["path"]) for r in log] == [(m, p) for _, m, p in seen], str(log)
    yield "no token is in the output files", not any(
        app.env["AUDIT_%s_TOKEN" % n] in open(os.path.join(folder, f), encoding="utf-8").read()
        for n in ("ALICE", "BOB", "MANAGER")
        for folder, _, files in os.walk(os.path.join(app.dir, ".security-audit")) for f in files), ""
    out, seen = app.probe([item("/reports/export/may.csv", owner="manager")], "--send")
    yield "a manager-only file is not reported", "protected" in out and len(seen) == 4, out

    out, seen = app.probe([item("/health", target="elsewhere")], "--send")
    yield "a target that is not listed is refused", "REFUSED" in out and not seen, out
    out, seen = app.probe([item("/expenses/7", m, **{"as": "alice"}) for m in ("POST", "PUT", "PATCH", "DELETE")], "--send")
    yield "methods that write are refused", out.count("REFUSED") == 4 and not seen, out
    out, seen = app.probe([item("/expenses", **{"as": "alice"})], "--send")
    yield "a redirect is not followed", "HTTP 307" in out and len(seen) == 1, out

    join, redeem = "/invites/invite-1/join", "/invites/passes/pass-1/redeem"
    routes = '"POST %s", "POST %s"' % (join, redeem)

    def copies(path):
        return [item(path, "POST", copies=5, **{"as": "alice"})]

    out, seen = app.probe(copies(join), "--send")
    yield "parallel writes to a route that is not listed are refused", "not in live.race_routes" in out and not seen, out
    app.config(race=routes, hosts="127.0.0.1", allow="true")
    out, seen = app.probe(copies(join), "--send")
    yield "parallel writes to a production host are refused", "staging only" in out and not seen, out
    app.config(race=routes)
    out, seen = app.probe(copies(join))
    yield "a dry run of parallel writes sends nothing", "5 parallel copies" in out and not seen, out
    out, seen = app.probe(copies(join), "--send")
    joined = app.count("SELECT COUNT(*) FROM team_members")
    yield "an invite used several times is reported", "vulnerable" in out and len(seen) == 5 and joined > 1, "%s\njoined %d" % (out, joined)
    out, seen = app.probe(copies(redeem), "--send")
    yield "a pass that works once is not reported", "not-shown" in out and "1 of 5" in out and len(seen) == 5, out

    def replay(method, path, owner):
        return [item(path, method, owner=owner)]

    expenses = "SELECT COUNT(*) FROM expenses WHERE id = 7 AND status = 'pending'"
    delete, approve = replay("DELETE", "/expenses/7", "alice"), replay("POST", "/expenses/7/approve", "manager")
    app.config(race='"DELETE /expenses/7"')
    out, seen = app.probe(delete, "--send")
    yield "a write that is not listed is refused", "not in live.write_routes" in out and not seen, out
    listed = '"DELETE /expenses/7", "POST /expenses/7/approve", "POST %s"' % join
    app.config(write=listed, hosts="127.0.0.1", allow="true")
    out, seen = app.probe(delete, "--send")
    yield "a write to a production host is refused", "staging only" in out and not seen, out
    app.config(write=listed)
    out, seen = app.probe(delete)
    yield "a dry run of a write sends nothing", "then alice" in out and not seen and app.count(expenses) == 1, out
    out, seen = app.probe(delete, "--send")
    yield "a delete limited to the owner is not reported", "protected" in out and len(seen) == 4 and not app.count(expenses), out
    out, seen = app.probe(approve, "--send")
    yield "an approval limited to managers is not reported", "protected" in out and len(seen) == 4, out
    out, seen = app.probe(replay("POST", join, "alice"), "--send")
    yield "a write that works for other accounts is reported", "vulnerable" in out and len(seen) == 4, out

    app.config(budget=3)
    out, seen = app.probe([item("/health")] * 5, "--send")
    yield "the request budget holds", "REFUSED" in out and len(seen) == 3, out
    app.config(rate=5)
    out, seen = app.probe([item("/health")] * 6, "--send")
    gaps = [b[0] - a[0] for a, b in zip(seen, seen[1:])]
    yield "the rate limit holds", len(seen) == 6 and sum(gaps) >= 5 * 0.2 * 0.95, str(gaps)

    # each has its own reason, so that one safeguard cannot hide that the other is broken
    for label, reason, more in (
            ("a production host is refused", "set live.allow_production", {}),
            ("a production host with no one at the console is refused", "not confirmed at the console", {"allow": "true"})):
        app.config(hosts="127.0.0.1", **more)
        out, seen = app.probe([item("/health")], "--send")
        yield label, reason in out and not seen, out
    app.config(name="prod")
    out, seen = app.probe([item("/health", target="prod")], "--send")
    yield "a target named prod counts as production", "REFUSED" in out and not seen, out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--python", default=sys.executable, help="an interpreter with the fixture's packages")
    args = ap.parse_args()
    if subprocess.run([args.python, "-c", "import fastapi, uvicorn, jwt, slowapi, multipart, httpx, yaml"],
                      stderr=subprocess.DEVNULL).returncode:
        sys.exit("%s does not have the fixture's packages. See the top of this file." % args.python)
    base, app, failed = tempfile.mkdtemp(prefix="aa-staging-"), Staging.__new__(Staging), 0
    try:
        app.__init__(base, os.path.abspath(args.python))
        for what, passed, detail in run(app):
            print("%-4s %s" % ("ok" if passed else "FAIL", what))
            if not passed:
                failed += 1
                print("     " + detail.strip().replace("\n", "\n     ")[-1500:])
    finally:
        app.close()
        shutil.rmtree(base, ignore_errors=True)
    print("Removed the app, its data and its accounts: %s" % (not os.path.exists(base)))
    sys.exit(1 if failed or os.path.exists(base) else 0)


if __name__ == "__main__":
    main()
