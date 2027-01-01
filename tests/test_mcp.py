import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "packs", "mcp-server", "checks", "mcp_inventory.py")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "mcp-server-app")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "tests"))


def run(project):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "f.json")
        subprocess.run([sys.executable, SCRIPT, project, "--out", out], check=True, capture_output=True)
        with open(out, encoding="utf-8") as fh:
            return json.load(fh)


class FixtureTest(unittest.TestCase):
    def test_finds_planted_and_skips_decoys(self):
        import eval_fixture
        import triage
        with tempfile.TemporaryDirectory() as d:
            import shutil
            proj = os.path.join(d, "app")
            shutil.copytree(FIXTURE, proj)
            final, _ = triage.triage(proj, run(proj), [], [])
        with open(os.path.join(ROOT, "tests", "expected", "mcp-server-app.json"), encoding="utf-8") as fh:
            res = eval_fixture.evaluate(final, json.load(fh))
        self.assertEqual(res["missed"], [], res)
        self.assertEqual(res["decoys_flagged"], [], res)


class RawProtocolTest(unittest.TestCase):
    SERVER = textwrap.dedent("""\
        export function handle(request) {
          switch (request.method) {
            case "tools/list":
              return {tools: [
                {name: "echo", description: "Echo a value",
                 inputSchema: {type: "object", properties: {text: {type: "string"}}}},
                {"inputSchema": {"type": "object"}, "name": "ping"}
              ]};
            case "tools/call":
              return {content: [{type: "text", text: request.params.arguments.text}]};
          }
        }
        """)

    def audit(self, sources):
        with tempfile.TemporaryDirectory() as d:
            for name, src in sources.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write(src)
            subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "recon.py"), d],
                           check=True, capture_output=True, text=True)
            with open(os.path.join(d, ".security-audit", "recon.json"), encoding="utf-8") as fh:
                packs = [p["name"] for p in json.load(fh)["packs"]]
            inventory_run = subprocess.run([sys.executable, SCRIPT, d],
                                           check=True, capture_output=True, text=True)
            with open(os.path.join(d, ".security-audit", "mcp-inventory.json"), encoding="utf-8") as fh:
                inventory = json.load(fh)
            return packs, inventory, inventory_run

    def test_server_without_sdk_loads_pack_and_lists_literal_tools(self):
        packs, inventory, result = self.audit({"server.js": self.SERVER})
        self.assertIn("mcp-server", packs)
        self.assertEqual(sorted(t["tool"] for t in inventory["tools"]), ["echo", "ping"])
        self.assertTrue(all(t["auth"] is None for t in inventory["tools"]))
        self.assertEqual(json.loads(result.stdout), [])

    def test_client_request_does_not_load_server_pack(self):
        src = 'send({method: "tools/list"}); send({method: "tools/call", params: {name: "echo"}});'
        packs, inventory, _ = self.audit({"client.js": src})
        self.assertNotIn("mcp-server", packs)
        self.assertEqual(inventory["tools"], [])

    def test_no_literal_tools_reports_unknown_inventory(self):
        src = 'switch (method) { case "tools/list": return getTools(); case "tools/call": return invoke(); }'
        packs, inventory, result = self.audit({"server.js": src})
        self.assertIn("mcp-server", packs)
        self.assertEqual(inventory["tools"], [])
        self.assertIn("no literal tool declarations", result.stderr)
        self.assertEqual(inventory["unresolved_servers"], ["server.js"])

    def test_python_protocol_server(self):
        src = textwrap.dedent("""\
            def handle(method):
                if method == "tools/list":
                    return {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}
                if method == "tools/call":
                    return {"content": []}
            """)
        packs, inventory, _ = self.audit({"server.py": src})
        self.assertIn("mcp-server", packs)
        self.assertEqual([t["tool"] for t in inventory["tools"]], ["echo"])

    def test_protocol_branches_in_separate_files_do_not_load_pack(self):
        packs, inventory, _ = self.audit({
            "list.js": 'switch (method) { case "tools/list": return []; }',
            "call.js": 'switch (method) { case "tools/call": return []; }',
        })
        self.assertNotIn("mcp-server", packs)
        self.assertEqual(inventory["tools"], [])


class PythonServerTest(unittest.TestCase):
    def test_fastmcp_tools(self):
        src = textwrap.dedent('''\
            import subprocess
            from pathlib import Path
            from mcp.server.fastmcp import FastMCP, Context

            mcp = FastMCP("files")
            ROOT = Path("data").resolve()

            @mcp.tool()
            def read(name: str, ctx: Context) -> str:
                user = get_current_user(ctx)
                p = (ROOT / name).resolve()
                if not p.is_relative_to(ROOT):
                    raise ValueError("bad path")
                return p.read_text()

            @mcp.tool()
            def grep(pattern: str) -> str:
                return subprocess.run(f"grep -r {pattern} data", shell=True, capture_output=True).stdout

            if __name__ == "__main__":
                mcp.run(transport="streamable-http")
            ''')
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "server.py"), "w", encoding="utf-8") as fh:
                fh.write(src)
            rules = sorted((f["rule_id"], f["locations"][0]["symbol"]) for f in run(d))
        self.assertEqual(rules, [("mcp.auth.per-tool", "tool grep"),
                                 ("mcp.input.command-injection", "tool grep shell")])

    def test_stdio_server_without_auth_is_quiet(self):
        src = "server.tool('ping', {}, async () => ({ content: [] }));\nnew StdioServerTransport();\n"
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "index.js"), "w", encoding="utf-8") as fh:
                fh.write(src)
            self.assertEqual(run(d), [])


if __name__ == "__main__":
    unittest.main()
