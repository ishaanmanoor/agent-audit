#!/usr/bin/env python3
"""Run a full audit with a real agent CLI on a copy of a fixture, then score it.

Usage: python tests/run_e2e.py --agent claude|codex|gemini --fixture node-web-app
       python tests/run_e2e.py --agent claude --project PATH --expected KEY.json [--cleanup]

The fixture (or external project) is copied to a temp dir and committed to a fresh git repo, so
the agent can't see the answer key and the original is never touched. Uses your own agent
subscription.
"""
import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.common import safe_which  # noqa: E402
from lib.findings import redact  # noqa: E402

PROMPT = (
    "Run the security review of this project. This is a non-interactive test run: don't ask me "
    "questions, don't install anything, don't file GitHub issues, don't send live requests, and stop after writing the report."
)


# Left out of the copy: VCS history (could hold fix commits), old audit output, installed deps.
COPY_IGNORE = shutil.ignore_patterns(".git", ".hg", ".svn", ".security-audit", "node_modules", ".venv", "venv",
                                     "__pycache__")


def inside(path, root):
    path, root = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(root))
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives on Windows
        return False


def check_external(project, expected):
    """Validate --project/--expected; return the absolute paths or exit with the reason."""
    project, expected = os.path.abspath(project), os.path.abspath(expected)
    if not os.path.isdir(project):
        sys.exit("no project directory %s" % project)
    if not os.path.isfile(expected):
        sys.exit("no answer key %s" % expected)
    if inside(expected, project):
        sys.exit("the answer key must live outside the project tree, or the agent could read it")
    if inside(expected, ROOT):
        sys.exit("keep an external answer key outside this toolkit too: the agent is given read access to it")
    try:
        with open(expected, encoding="utf-8") as fh:
            key = json.load(fh)
    except ValueError as e:
        sys.exit("answer key is not valid JSON: %s" % e)
    if not isinstance(key, dict) or not isinstance(key.get("must_find"), list):
        sys.exit("answer key needs a \"must_find\" list (see tests/expected/)")
    return project, expected


def prepare(src, name):
    if not os.path.isdir(src):
        sys.exit("no project %s" % src)
    base = tempfile.mkdtemp(prefix="aa-e2e-")
    dst = os.path.join(base, name)
    shutil.copytree(src, dst, ignore=COPY_IGNORE, symlinks=True)
    git = safe_which("git")
    for cmd in (["init", "-q"], ["add", "-A"],
                ["-c", "user.name=e2e", "-c", "user.email=e2e@example.invalid", "commit", "-q", "-m", "fixture"]):
        subprocess.run([git] + cmd, cwd=dst, check=True)
    return base, dst


def agent_cmd(agent, project, prompt=PROMPT):
    if agent == "claude":
        exe = safe_which("claude")
        allowed = ",".join([
            "Read", "Grep", "Glob", "Write", "Edit", "Skill", "Task",
            "Bash(python *)", "Bash(python3 *)", "Bash(git *)",
        ])
        return [exe, "-p", prompt, "--plugin-dir", ROOT, "--add-dir", ROOT,
                "--allowedTools", allowed, "--output-format", "stream-json", "--verbose"]
    install = [sys.executable, os.path.join(ROOT, "scripts", "install.py"), "--agent", agent, "--project", project]
    subprocess.run(install, check=True)
    if agent == "codex":
        # the Windows sandbox can't read per-user installs unless their folders are added
        extra = []
        for tool in ("semgrep", "gitleaks", "osv-scanner"):
            exe = safe_which(tool)
            if exe:
                folder = os.path.dirname(exe)
                if os.path.basename(folder).lower() == "scripts":
                    folder = os.path.dirname(folder)  # pip --user: Scripts plus site-packages
                extra += ["--add-dir", folder]
        return [safe_which("codex"), "exec", "--sandbox", "workspace-write", "--skip-git-repo-check",
                "--add-dir", os.path.dirname(sys.executable), "--add-dir", ROOT] + extra + [
                "-c", "sandbox_workspace_write.network_access=true", "--json", prompt]
    if agent == "gemini":
        return [safe_which("gemini"), "-p", prompt, "--approval-mode", "yolo",
                "--include-directories", ROOT, "--output-format", "stream-json"]
    sys.exit("unknown agent %s" % agent)


def redact_file(path):
    """Mask secrets the agent echoed from the project before the transcript is kept or shared."""
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(redact(text))


def readable(path):
    """os.access ignores Windows ACLs, so try it. A missing file counts as readable."""
    try:
        if os.path.isdir(path):
            os.listdir(path)
        elif os.path.exists(path):
            with open(path, "rb"):
                pass
        return True
    except OSError:
        return False


def codex_copy_out(project, base):
    """The Windows sandbox owns what it writes; read it back through the sandbox."""
    out = []
    for name in ("findings.json", "security-report.md"):
        dest = os.path.join(base, name)
        code = "import sys;sys.stdout.write(open('.security-audit/%s',encoding='utf-8-sig').read())" % name
        proc = subprocess.run([safe_which("codex"), "sandbox", "-c", "sandbox_mode=workspace-write", "--",
                               sys.executable, "-c", code], cwd=project, capture_output=True, text=True,
                              encoding="utf-8", stdin=subprocess.DEVNULL)
        if proc.returncode == 0 and proc.stdout.strip():
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write(proc.stdout)
        out.append(dest)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--agent", required=True, choices=["claude", "codex", "gemini"])
    target = ap.add_mutually_exclusive_group(required=True)
    target.add_argument("--fixture", help="a folder in tests/fixtures/")
    target.add_argument("--project", help="blind audit of an external project (copied; the original is not touched)")
    ap.add_argument("--expected", help="answer key for --project; must be outside the project tree")
    ap.add_argument("--cleanup", action="store_true", help="delete the temp copy and transcript after scoring")
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--prescan", action="store_true",
                    help="run recon and scans on the host first, as a user would when the agent's sandbox can't")
    ap.add_argument("--strict", action="store_true", help="also fail on severity or confidence outside the answer key")
    args = ap.parse_args()

    if args.project:
        if not args.expected:
            ap.error("--project needs --expected")
        src, expected = check_external(args.project, args.expected)
        name = os.path.basename(src.rstrip("\\/")) or "project"
    else:
        if args.expected:
            ap.error("--expected is only for --project; fixtures use tests/expected/<fixture>.json")
        src = os.path.join(ROOT, "tests", "fixtures", args.fixture)
        expected = os.path.join(ROOT, "tests", "expected", args.fixture + ".json")
        name = args.fixture
    base, project = prepare(src, name)
    prompt = PROMPT
    if args.prescan:
        for script in ("recon.py", "scan.py"):
            subprocess.run([sys.executable, os.path.join(ROOT, "scripts", script), project], check=True,
                           stdout=subprocess.DEVNULL)
        prompt = PROMPT + " I already ran recon.py and scan.py in my terminal; continue from the existing results."
    cmd = agent_cmd(args.agent, project, prompt)
    log = os.path.join(base, "transcript.jsonl")
    print("Project: %s\nTranscript: %s\nRunning %s..." % (project, log, args.agent), flush=True)
    start = datetime.datetime.now()
    with open(log, "w", encoding="utf-8") as fh:
        try:
            proc = subprocess.run(cmd, cwd=project, stdout=fh, stderr=subprocess.STDOUT, timeout=args.timeout,
                                  stdin=subprocess.DEVNULL)
            code = proc.returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
    redact_file(log)
    print("Agent exit: %s after %s" % (code, str(datetime.datetime.now() - start).split(".")[0]))

    findings = os.path.join(project, ".security-audit", "findings.json")
    report = os.path.join(project, ".security-audit", "security-report.md")
    if args.agent == "codex" and os.name == "nt" and not (readable(os.path.dirname(findings)) and readable(findings)):
        findings, report = codex_copy_out(project, base)
    print("Report written: %s" % os.path.isfile(report))
    if not os.path.isfile(findings):
        print("No findings.json, audit did not finish.")
        finish(base, args.cleanup)
        sys.exit(1)
    res = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "eval_fixture.py"), findings, expected]
                         + (["--strict"] if args.strict else []))
    finish(base, args.cleanup)
    sys.exit(res.returncode)


def finish(base, cleanup):
    if cleanup:
        shutil.rmtree(base, ignore_errors=True)
        print("Removed temp copy %s." % base)
    else:
        print("Temp project kept at %s for inspection. Delete it when done (it is a copy, the original "
              "is untouched)." % base)


if __name__ == "__main__":
    main()
