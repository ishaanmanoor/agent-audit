#!/usr/bin/env python3
"""Blind audit of a pinned public vulnerable app, scored against tests/benchmarks/<app>.json.

Usage: python tests/benchmark.py --app nodegoat --agent claude [--cleanup]
       python tests/benchmark.py --app nodegoat --fetch-only

Nothing from the app is run or installed. Its files are downloaded to a temp dir, folders that
explain the bugs are removed, and comments are blanked (line numbers stay the same). The agent
gets a copy of this toolkit without the answer keys. Uses your own agent subscription.
"""
import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.common import safe_which  # noqa: E402

KEYS = os.path.join(ROOT, "tests", "benchmarks")
# whole-line // comments and /* */ blocks that start a line; code before a comment is left alone
JS_COMMENT = re.compile(r"^[ \t]*(?://[^\n]*|/\*.*?\*/)", re.M | re.S)
MARKUP_COMMENT = re.compile(r"<!--.*?-->|\{#.*?#\}", re.S)
# keys and notes the agent must not see
TOOLKIT_IGNORE = shutil.ignore_patterns(".git", "expected", "benchmarks", "fixtures", "NOTES.md", "__pycache__")


def blank(match):
    return re.sub(r"[^\n]", "", match.group())


def strip_comments(name, text):
    ext = os.path.splitext(name)[1].lower()
    if ext in (".js", ".cjs", ".mjs", ".ts"):
        return JS_COMMENT.sub(blank, text)
    if ext in (".html", ".jinja2"):
        return MARKUP_COMMENT.sub(blank, text)
    if ext == ".py":
        lines = text.splitlines(True)
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                row, col = tok.start
                lines[row - 1] = lines[row - 1][:col].rstrip() + "\n"
        return "".join(lines)
    return text


def clean(project, remove):
    """Drop what explains the bugs. Links are removed too, so nothing points outside the copy."""
    for rel in remove + [".git"]:
        path = os.path.join(project, *rel.split("/"))
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, onerror=force_remove)
        elif os.path.lexists(path):
            os.remove(path)
    for folder, dirs, files in os.walk(project):
        for name in dirs + files:
            path = os.path.join(folder, name)
            if os.path.islink(path):
                os.remove(path)
                continue
            if name not in files or name.endswith(".min.js"):
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except UnicodeDecodeError:
                continue
            stripped = strip_comments(name, text)
            if stripped != text:
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(stripped)


def force_remove(func, path, _):
    os.chmod(path, 0o700)  # git marks its object files read-only
    func(path)


def fetch(key, project):
    git = safe_which("git")
    os.makedirs(project)
    for cmd in (["init", "-q"], ["fetch", "-q", "--depth", "1", key["repo"], key["commit"]],
                ["-c", "core.autocrlf=false", "checkout", "-q", "FETCH_HEAD"]):
        subprocess.run([git] + cmd, cwd=project, check=True, timeout=300)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--app", required=True, choices=sorted(f[:-5] for f in os.listdir(KEYS) if f.endswith(".json")))
    ap.add_argument("--agent", choices=["claude", "codex", "gemini"])
    ap.add_argument("--fetch-only", action="store_true", help="prepare the app and stop")
    ap.add_argument("--cleanup", action="store_true", help="delete the temp copies after scoring")
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--worker-model", help="passed to run_e2e.py: ask for this model for workers")
    args = ap.parse_args()
    if not args.agent and not args.fetch_only:
        ap.error("--agent is required unless --fetch-only")

    keyfile = os.path.join(KEYS, args.app + ".json")
    with open(keyfile, encoding="utf-8") as fh:
        key = json.load(fh)
    base = tempfile.mkdtemp(prefix="aa-bench-")
    project = os.path.join(base, "webapp")  # neutral name
    fetch(key, project)
    clean(project, key["remove"])
    print("App: %s" % project, flush=True)
    if args.fetch_only:
        return
    toolkit = os.path.join(base, "toolkit")
    shutil.copytree(ROOT, toolkit, ignore=TOOLKIT_IGNORE)
    keydir = tempfile.mkdtemp(prefix="aa-key-")
    expected = shutil.copy(keyfile, keydir)
    cmd = [sys.executable, os.path.join(toolkit, "tests", "run_e2e.py"), "--agent", args.agent, "--project", project,
           "--expected", expected, "--timeout", str(args.timeout)] + (["--cleanup"] if args.cleanup else [])
    cmd += ["--worker-model", args.worker_model] if args.worker_model else []
    code = subprocess.run(cmd).returncode
    shutil.rmtree(keydir, ignore_errors=True)
    if args.cleanup:
        shutil.rmtree(base, ignore_errors=True)
    sys.exit(code)


if __name__ == "__main__":
    main()
