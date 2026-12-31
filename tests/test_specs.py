"""API specs are read, linked to routes, and shown where code and document differ."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from pack_fixture import ROOT, SEMGREP, assert_neutral, scan

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import eval_fixture  # noqa: E402
import recon  # noqa: E402
from lib import specs  # noqa: E402

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "spec-app")
SDL = '''
"""
type Query { fake: Int @auth }
"""
type Query @auth {
  me: User
  prices(
    first: Int = 10  # page size
  ): [Price] @public
}
extend type Mutation {
  dropUser(id: ID!): Boolean
    @hasRole(role: ADMIN)
  note(text: String): Note @deprecated
}
type User { id: ID @auth }
'''
PROTO = '''
service Desk {
  rpc Read (ReadRequest) returns (Ticket);
  rpc Drop (DropRequest) returns (Empty) {
    option (google.api.http) = { delete: "/v1/tickets/{id}" };
    option (desk.required_role) = "admin";
  }
}
'''


def entry(label, path="src/app.js"):
    return {"kind": "route", "path": path, "line": 1, "label": label}


def openapi(paths, **extra):
    doc = dict({"openapi": "3.1.0", "paths": {p: {m: {} for m in ms} for p, ms in paths.items()}}, **extra)
    return specs.find([("api.json", json.dumps(doc))])


class ReadTest(unittest.TestCase):
    def test_openapi_requirements(self):
        with open(os.path.join(FIXTURE, "openapi.yaml"), encoding="utf-8") as fh:
            spec, = specs.find([("openapi.yaml", fh.read())])
        self.assertEqual({o["op"]: o["requires"] for o in spec["operations"]}, {
            "GET /api/health": "public", "GET /api/tickets/{id}": "session (user)",
            "PATCH /api/tickets/{id}": "session (agent)", "DELETE /api/tickets/{id}": "session (admin)",
            "POST /api/agents": "session (admin)", "GET /api/agents/{id}/shifts": "session (admin)"})
        self.assertEqual({o["line"] for o in spec["operations"] if "tickets" in o["op"]}, {15})

    def test_alternatives_and_silence(self):
        doc = {"swagger": "2.0", "basePath": "/v2", "paths": {
            "/a": {"get": {"security": [{"key": [], "app": ["x", "y"]}, {}]}, "$ref": "b.json"}, "/b": {"get": {}}}}
        spec, = specs.find([("s.json", json.dumps(doc))])
        self.assertEqual([(o["op"], o["requires"]) for o in spec["operations"]],
                         [("GET /v2/a", "key and app (x, y) or anonymous"), ("GET /v2/b", "")])
        self.assertIn("1 paths", spec["note"])

    def test_graphql_directives(self):
        spec, = specs.find([("schema.graphql", SDL)])
        self.assertEqual([(o["op"], o["requires"]) for o in spec["operations"]], [
            ("Query.me", "auth"), ("Query.prices", "public"),
            ("Mutation.dropUser", "hasRole(role: ADMIN)"), ("Mutation.note", "")])
        self.assertEqual(specs.find([("schema.graphql", "type Query {\n  me: User\n}\n")]), [])

    def test_protobuf_options(self):
        spec, = specs.find([("desk.proto", PROTO)])
        self.assertEqual([(o["op"], o["requires"]) for o in spec["operations"]],
                         [("Desk.Read", ""), ("Desk.Drop", '(desk.required_role) = "admin"')])

    def test_unreadable_and_hostile_specs_do_not_stop_recon(self):
        spec, = specs.find([("openapi.yaml", "openapi: 3.0.0\npaths: [\n")])
        self.assertIn("could not be read", spec["note"])
        self.assertEqual(specs.find([("x.json", '{"openapi": "3.0.0", "paths": 4}'), ("package.json", "{}")]), [])
        start = time.time()
        for text in ("rpc a(" * 30000, '"""' * 50000, "type Query {\n" + "a(" * 50000, "@a(" * 50000,
                     "openapi:" + " " * 100000):
            for name in ("a.proto", "a.graphql", "a.yaml"):
                specs.find([(name, text)])
        self.assertLess(time.time() - start, 5)


class LinkTest(unittest.TestCase):
    def test_parameters_base_paths_and_methods(self):
        spec = openapi({"/notes/{id}": ["get", "delete"], "/notes": ["post"]}, servers=[{"url": "https://x.test/v1"}])
        routes = [entry("GET /notes/:id"), entry("ANY /v1/notes/<int:pk>"), entry("PUT /notes/[id]")]
        left = specs.link(routes, spec)
        self.assertEqual([s["op"] for s in routes[0]["spec"]], ["GET /v1/notes/{id}"])
        self.assertEqual(len(routes[1]["spec"]), 2)
        self.assertEqual([r["label"] for r in left["routes"]], ["PUT /notes/[id]"])
        self.assertEqual([o["op"] for o in left["operations"]], ["POST /v1/notes"])

    def test_a_mounted_router_is_matched_by_file_name_and_never_guessed(self):
        spec = openapi({"/notes/{id}": ["get"], "/files/{id}": ["get"], "/files/{id}/raw": ["get"]})
        notes, other, raw = entry("GET /:id", "src/notes.js"), entry("GET /:id", "src/app.js"), entry("GET /:id/raw")
        left = specs.link([notes, other, raw], spec)
        self.assertEqual(notes["spec"][0]["op"], "GET /notes/{id}")
        self.assertEqual(raw["spec"][0]["op"], "GET /files/{id}/raw")
        self.assertNotIn("spec", other)
        self.assertEqual(len(left["routes"]), 1)

    def test_no_openapi_file_means_no_comparison(self):
        self.assertIsNone(specs.link([entry("GET /a")], specs.find([("desk.proto", PROTO)])))


class ReconTest(unittest.TestCase):
    def test_fixture_shows_what_to_compare(self):
        assert_neutral(self, FIXTURE)
        with tempfile.TemporaryDirectory() as tmp:
            project = os.path.join(tmp, "spec-app")
            shutil.copytree(FIXTURE, project)
            with open(os.path.join(project, "audit.config.yml"), "w", encoding="utf-8") as fh:
                fh.write("permission_docs:\n  - docs/roles.md\n  - docs/gone.md\n  - ../outside.md\n")
            with open(os.path.join(tmp, "outside.md"), "w", encoding="utf-8") as fh:
                fh.write("x")
            for script in ("recon.py", "triage.py", "report.py"):
                proc = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", script), project],
                                      capture_output=True, encoding="utf-8", timeout=120)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                if script == "recon.py":
                    printed = proc.stdout
            out = os.path.join(project, ".security-audit")
            with open(os.path.join(out, "recon.json"), encoding="utf-8") as fh:
                r = json.load(fh)
            with open(os.path.join(out, "security-report.md"), encoding="utf-8") as fh:
                report = fh.read()
        needs = {(e["path"], e["label"]): e["spec"][0]["requires"] for e in r["entries"] if e.get("spec")}
        self.assertEqual(needs, {
            ("src/agents.js", "POST /"): "session (admin)", ("src/server.js", "GET /api/health"): "public",
            ("src/tickets.js", "GET /:id"): "session (user)", ("src/tickets.js", "PATCH /:id"): "session (agent)",
            ("src/tickets.js", "DELETE /:id"): "session (admin)"})
        self.assertEqual(r["permission_docs"], ["docs/roles.md"])
        self.assertEqual(r["permission_docs_missing"], ["docs/gone.md", "../outside.md"])
        self.assertIn("API spec: openapi.yaml (openapi, 6 operations)", printed)
        self.assertRegex(report, r"Routes the API spec does not mention \(1\):\n\n- `src/server.js:13` GET /api/log")
        self.assertRegex(report, r"Spec operations with no route found \(1\):\n\n- GET /api/agents/\\?\{id\\?\}/shifts")

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_scanner_stays_quiet_on_the_lookalikes(self):
        with open(os.path.join(ROOT, "tests", "expected", "spec-app.json"), encoding="utf-8") as fh:
            key = json.load(fh)
        self.assertEqual(eval_fixture.evaluate(scan("spec-app", key["packs"]), key)["decoys_flagged"], [])


if __name__ == "__main__":
    unittest.main()
