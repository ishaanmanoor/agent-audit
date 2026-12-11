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
