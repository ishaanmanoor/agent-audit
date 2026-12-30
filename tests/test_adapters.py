import glob
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL = os.path.join(ROOT, "scripts", "install.py")


def run_install(*args):
    return subprocess.run([sys.executable, INSTALL] + list(args), capture_output=True, text=True, check=True).stdout


class AdapterTemplatesTest(unittest.TestCase):
    def test_every_adapter_points_at_audit_md(self):
        files = [p for p in glob.glob(os.path.join(ROOT, "adapters", "**", "*"), recursive=True)
                 if os.path.isfile(p) and not p.endswith("README.md")]
        self.assertGreaterEqual(len(files), 7)
        for path in files:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("AUDIT.md", text, path)
            if "claude-code" in path.replace("\\", "/"):
                self.assertIn("${CLAUDE_SKILL_DIR}/../../../..", text, path)
            else:
                self.assertIn("{{AGENT_AUDIT_ROOT}}", text, path)

    def test_claude_plugin_skill_resolves_to_root(self):
        skill_dir = os.path.join(ROOT, "adapters", "claude-code", "skills", "audit")
        self.assertTrue(os.path.isfile(os.path.join(skill_dir, "..", "..", "..", "..", "AUDIT.md")))
        with open(os.path.join(ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["skills"], ["./adapters/claude-code/skills/"])

    def test_skill_frontmatter_has_name_and_description(self):
        for path in [os.path.join(ROOT, "adapters", "shared", "SKILL.md"),
                     os.path.join(ROOT, "adapters", "claude-code", "skills", "audit", "SKILL.md")]:
            with open(path, encoding="utf-8") as fh:
                head = fh.read().split("---")[1]
            self.assertRegex(head, r"(?m)^name: [a-z-]+$")
            self.assertRegex(head, r"(?m)^description: .{40,}")


class InstallTest(unittest.TestCase):
    def test_install_all_is_idempotent_and_points_at_same_root(self):
        with tempfile.TemporaryDirectory() as d:
            out = run_install("--agent", "all", "--project", d)
            self.assertIn("created", out)
            expected = [
                ".agents/skills/agent-audit/SKILL.md", ".claude/skills/audit/SKILL.md",
                ".gemini/commands/audit.toml", ".cursor/rules/agent-audit.mdc", ".cursor/commands/audit.md",
                "AGENTS.md", "GEMINI.md", ".gitignore",
            ]
            root = ROOT.replace("\\", "/")
            for rel in expected:
                path = os.path.join(d, rel)
                self.assertTrue(os.path.isfile(path), rel)
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                if rel != ".gitignore":
                    self.assertIn(root + "/AUDIT.md", text, rel)
                    self.assertNotIn("{{AGENT_AUDIT_ROOT}}", text, rel)
            with open(os.path.join(d, ".claude", "skills", "audit", "SKILL.md"), encoding="utf-8") as fh:
                self.assertIn("name: audit", fh.read())
            again = run_install("--agent", "all", "--project", d)
            self.assertNotIn("created", again)
            with open(os.path.join(d, ".gitignore"), encoding="utf-8") as fh:
                self.assertEqual(fh.read().count(".security-audit/"), 1)

    def installed(self, agent, project, *args):
        """Run the installer for one agent; return {relative path: text} of what the project now holds."""
        run_install("--agent", agent, "--project", project, *args)
        found = {}
        for root, _, files in os.walk(project):
            for name in files:
                with open(os.path.join(root, name), encoding="utf-8") as fh:
                    found[os.path.relpath(os.path.join(root, name), project).replace(os.sep, "/")] = fh.read()
        return found

    def test_kimi_alone_gets_the_skill_and_agents_md(self):
        with tempfile.TemporaryDirectory() as d:
            files = self.installed("kimi", d)
        self.assertEqual(sorted(files), [".agents/skills/agent-audit/SKILL.md", ".gitignore", "AGENTS.md"])
        audit = ROOT.replace("\\", "/") + "/AUDIT.md"
        self.assertIn("name: agent-audit", files[".agents/skills/agent-audit/SKILL.md"])
        self.assertIn(audit, files[".agents/skills/agent-audit/SKILL.md"])
        self.assertIn(audit, files["AGENTS.md"])

    def test_cursor_alone_gets_an_on_request_rule_and_a_command(self):
        with tempfile.TemporaryDirectory() as d:
            files = self.installed("cursor", d)
        rule, command = ".cursor/rules/agent-audit.mdc", ".cursor/commands/audit.md"
        self.assertEqual(sorted(files), [command, rule, ".gitignore"])
        head = files[rule].split("---")[1]
        self.assertRegex(head, r"(?m)^description: .{40,}")
        self.assertRegex(head, r"(?m)^alwaysApply: false$")
        for name in (rule, command):
            self.assertIn(ROOT.replace("\\", "/") + "/AUDIT.md", files[name])
            self.assertNotIn("{{", files[name])

    def test_cursor_says_it_has_no_user_wide_install(self):
        with tempfile.TemporaryDirectory() as d:
            out = run_install("--agent", "cursor", "--user", "--project", d)
            self.assertIn("no user-wide install", out)
            self.assertEqual(os.listdir(d), [])

    def test_never_overwrites_foreign_files(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".agents", "skills", "agent-audit"))
            mine = os.path.join(d, ".agents", "skills", "agent-audit", "SKILL.md")
            with open(mine, "w") as fh:
                fh.write("my own skill\n")
            with open(os.path.join(d, "AGENTS.md"), "w") as fh:
                fh.write("# Team rules\n")
            out = run_install("--agent", "codex", "--project", d)
            self.assertIn("skipped", out)
            with open(mine) as fh:
                self.assertEqual(fh.read(), "my own skill\n")
            with open(os.path.join(d, "AGENTS.md")) as fh:
                self.assertEqual(fh.read(), "# Team rules\n")
            run_install("--agent", "codex", "--project", d, "--append-agents-md")
            run_install("--agent", "codex", "--project", d, "--append-agents-md")
            with open(os.path.join(d, "AGENTS.md")) as fh:
                text = fh.read()
            self.assertTrue(text.startswith("# Team rules"))
            self.assertEqual(text.count("agent-audit:start"), 1)

    def test_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            try:
                os.symlink(os.path.join(outside, "AGENTS.md"), os.path.join(d, "AGENTS.md"))
                os.symlink(outside, os.path.join(d, ".agents"), target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks not permitted here")
            out = run_install("--agent", "codex", "--project", d)
            self.assertIn("symlink", out)
            self.assertEqual(os.listdir(outside), [])

    def test_gemini_command_is_valid_toml(self):
        try:
            import tomllib
        except ImportError:
            self.skipTest("tomllib needs Python 3.11+")
        with tempfile.TemporaryDirectory() as d:
            run_install("--agent", "gemini", "--project", d)
            with open(os.path.join(d, ".gemini", "commands", "audit.toml"), "rb") as fh:
                data = tomllib.load(fh)
            self.assertIn("{{args}}", data["prompt"])
            self.assertIn("AUDIT.md", data["prompt"])


if __name__ == "__main__":
    unittest.main()
