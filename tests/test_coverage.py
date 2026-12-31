import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib import coverage  # noqa: E402
import recon  # noqa: E402
import report  # noqa: E402


def labels(rpath, text):
    return [(e["kind"], e["line"], e["label"]) for e in coverage.discover(rpath, text)]


class DiscoverTest(unittest.TestCase):
    def test_a_router_can_have_any_name(self):
        js = 'const tickets = Router();\ntickets.get("/:id", show);\nconst log = createLog();\nlog.get("/x");\n'
        self.assertEqual([e["label"] for e in coverage.discover("src/tickets.js", js)], ["GET /:id"])

    def test_express_routes(self):
        text = "router.get('/a', h)\n// app.post('/x', h)\napp.post(\"/b\", auth, h)\n"
        self.assertEqual(labels("src/r.js", text), [("route", 1, "GET /a"), ("route", 3, "POST /b")])

    def test_python_routes(self):
        text = "@router.get('/me')\ndef me(): pass\n@app.route('/x', methods=['POST'])\ndef x(): pass\n"
        found = labels("app/r.py", text)
        self.assertEqual([f[1] for f in found], [1, 3])
        self.assertIn("GET /me", found[0][2])
        self.assertIn("POST", found[1][2])

    def test_mcp_tools(self):
        found = labels("src/tools.js", "server.tool('get_note', schema, h)\n")
        self.assertEqual(found, [("mcp-tool", 1, "get_note")])

    def test_sql_functions(self):
        found = labels("supabase/migrations/1.sql", "create or replace function public.f() returns int\n")
        self.assertEqual(found[0][0], "rpc")
        self.assertIn("public.f", found[0][2])

    def test_plain_file_has_none(self):
        self.assertEqual(labels("src/util.js", "const x = 1\nfunction add(a, b) { return a + b }\n"), [])


ENTRIES = [
    {"kind": "route", "path": "src/a.js", "line": 3, "label": "GET /a"},
    {"kind": "route", "path": "src/a.js", "line": 9, "label": "POST /a"},
    {"kind": "mcp-tool", "path": "src/t.js", "line": 2, "label": "read"},
]


class MergeTest(unittest.TestCase):
    def status(self, rows):
        return {(r["path"], r["line"]): r["status"] for r in rows}

    def test_no_coverage_file_means_not_reviewed(self):
        m = coverage.merge(ENTRIES, None)
        self.assertEqual(set(self.status(m["rows"]).values()), {"not-reviewed"})
        self.assertEqual(m["problems"], [])

    def test_line_and_file_marks(self):
        cov = {"entries": [
            {"path": "src/a.js", "status": "excluded", "reason": "dead code"},
            {"path": "./src/a.js", "line": 3, "status": "reviewed"},
        ]}
        st = self.status(coverage.merge(ENTRIES, cov)["rows"])
        self.assertEqual(st[("src/a.js", 3)], "reviewed")  # line mark beats file mark
        self.assertEqual(st[("src/a.js", 9)], "excluded")
        self.assertEqual(st[("src/t.js", 2)], "not-reviewed")

    def test_reviewer_added_entry(self):
        cov = {"entries": [{"path": "src/ws.js", "line": 4, "kind": "route", "label": "WS /live", "status": "reviewed"}]}
        rows = coverage.merge(ENTRIES, cov)["rows"]
        added = [r for r in rows if r["source"] == "reviewer"]
        self.assertEqual(len(added), 1)
        self.assertEqual((added[0]["kind"], added[0]["label"], added[0]["status"]), ("route", "WS /live", "reviewed"))

    def test_bad_marks_are_reported_not_counted(self):
        cov = {"entries": [
            {"path": "src/a.js", "line": 3, "status": "done"},
            {"path": "src/a.js", "line": 9, "status": "excluded"},
            {"path": "src/t.js", "line": 0, "status": "reviewed"},
            {"status": "reviewed"},
            "junk",
        ]}
        m = coverage.merge(ENTRIES, cov)
        self.assertEqual(set(self.status(m["rows"]).values()), {"not-reviewed"})
        self.assertEqual(len(m["problems"]), 5)

    def test_entries_not_a_list(self):
        m = coverage.merge(ENTRIES, {"entries": "x"})
        self.assertEqual(m["problems"], ["coverage.json has no entries list"])

    def test_counts(self):
        cov = {"entries": [{"path": "src/a.js", "line": 3, "status": "reviewed"}]}
        c = coverage.counts(coverage.merge(ENTRIES, cov)["rows"])
        self.assertEqual(c["route"], {"reviewed": 1, "excluded": 0, "not-reviewed": 1})
        self.assertEqual(c["mcp-tool"]["not-reviewed"], 1)


class ReportTest(unittest.TestCase):
    DOC = {"generated_at": "t", "findings": [], "summary": {}, "inputs": ["agent.json"]}

    def test_section_lists_unreviewed(self):
        recon = {"entries": ENTRIES, "entries_total": 3}
        inv = report.inventory(recon, {"entries": [{"path": "src/a.js", "status": "reviewed"}]})
        text = report.render("/p", self.DOC, recon, [], "", inv)
        self.assertIn("## Entry point coverage", text)
        self.assertIn("treat these counts as a floor", text)
        self.assertIn("| route | 2 | 2 | 0 | 0 |", text)
        self.assertIn("| mcp-tool | 1 | 0 | 0 | 1 |", text)
        self.assertIn("`src/t.js:2` mcp-tool read", text)

    def test_missing_coverage_file_flagged(self):
        recon = {"entries": ENTRIES, "entries_total": 3}
        text = report.render("/p", self.DOC, recon, [], "", report.inventory(recon, None))
        self.assertIn("No coverage.json", text)

    def test_old_recon_has_no_section(self):
        self.assertIsNone(report.inventory({"entry_points": []}, None))
        self.assertNotIn("Entry point coverage", report.render("/p", self.DOC, {}, [], "", None))


class CloudflareAndElectronTest(unittest.TestCase):
    def labels(self, path, text):
        return [(e["kind"], e["line"], e["label"]) for e in coverage.discover(path, text)]

    def test_pages_functions(self):
        for path, line, label in [
            ("functions/api/files/[id].js", "export async function onRequestGet({ params }) {", "GET /api/files/:id"),
            ("functions/index.ts", "export const onRequest: PagesFunction = async () => {", "ANY /"),
            ("site/functions/l/[[path]].js", "export const onRequestPost = [auth, save];", "POST /l/:path*"),
            ("functions/api/_middleware.js", "export function onRequest(c) {", "ANY /api/* (middleware)"),
        ]:
            with self.subTest(path):
                self.assertEqual(self.labels(path, line + "\n"), [("route", 1, label)])

    def test_not_pages_functions(self):
        self.assertEqual(self.labels("src/api.js", "export function onRequestGet() {}\n"), [])
        self.assertEqual(self.labels("functions/a.js", "import { onRequestGet } from './b.js';\n// export function onRequest() {}\n"), [])

    def test_worker_fetch(self):
        self.assertEqual(self.labels("relay/src/index.js", "export default {\n  async fetch(request, env) {\n    return x;\n  },\n};\n"),
                         [("route", 2, "worker fetch")])
        self.assertEqual(self.labels("w.ts", "export default { fetch: app.fetch } satisfies ExportedHandler;\n"), [("route", 1, "worker fetch")])
        self.assertEqual(self.labels("w.js", "export default {\n  name: 'x',\n  async load() {\n    const r = await fetch(url);\n  },\n};\n"), [])

    def test_electron_ipc(self):
        src = "ipcMain.handle('updates:check', async e => {});\nipcMain.on(CHANNEL, go);\nipcRenderer.on('x', y);\n"
        self.assertEqual(self.labels("desktop/main.js", src), [("rpc", 1, "ipc updates:check"), ("rpc", 2, "ipc CHANNEL")])

    def test_recon_lists_all_three_and_names_the_silent_folder(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in {
                "functions/api/a.js": "export function onRequestPost() {}\n",
                "relay/index.js": "export default {\n  fetch(r) {\n  },\n};\n", "relay/wrangler.toml": "name = 'r'\n",
                "desktop/main.js": "ipcMain.handle('a', b);\n", "engine/run.js": "loop();\n", "tests/a.js": "x();\n",
                "package.json": '{"devDependencies": {"electron": "1"}}',
            }.items():
                os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
            r = recon.run(d, {})
        self.assertEqual(sorted(e["label"] for e in r["entries"]), ["POST /api/a", "ipc a", "worker fetch"])
        self.assertEqual(r["folders_without_entries"], [{"folder": "engine", "files": 1}])
        self.assertIn("No entry point found in: engine/ (source files: 1)", recon.summary(r))
        self.assertEqual(r["deploy"], ["Cloudflare Pages", "Cloudflare Workers"])
        self.assertEqual(r["frameworks"], ["Electron"])


class EndToEndTest(unittest.TestCase):
    def test_recon_then_report_writes_inventory(self):
        d = tempfile.mkdtemp()
        try:
            proj = os.path.join(d, "app")
            shutil.copytree(os.path.join(ROOT, "tests", "fixtures", "node-web-app"), proj)
            run = lambda *a: subprocess.run([sys.executable] + list(a), capture_output=True, text=True, timeout=120)
            r = run(os.path.join(ROOT, "scripts", "recon.py"), proj)
            self.assertEqual(r.returncode, 0, r.stderr)
            od = os.path.join(proj, ".security-audit")
            with open(os.path.join(od, "recon.json"), encoding="utf-8") as fh:
                recon = json.load(fh)
            self.assertGreater(recon["entries_total"], 10)
            with open(os.path.join(od, "coverage.json"), "w", encoding="utf-8") as fh:
                json.dump({"entries": [{"path": "src/routes/notes.js", "status": "reviewed"}]}, fh)
            with open(os.path.join(od, "findings.json"), "w", encoding="utf-8") as fh:
                json.dump({"generated_at": "t", "findings": [], "summary": {}, "inputs": ["agent.json"]}, fh)
            r = run(os.path.join(ROOT, "scripts", "report.py"), proj)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(od, "entry-points.json"), encoding="utf-8") as fh:
                inv = json.load(fh)
            reviewed = [e for e in inv["entries"] if e["status"] == "reviewed"]
            self.assertEqual({e["path"] for e in reviewed}, {"src/routes/notes.js"})
            self.assertEqual(len(reviewed), 4)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
