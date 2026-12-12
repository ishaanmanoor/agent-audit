#!/usr/bin/env python3
"""Run a full audit with a real agent CLI on a copy of a fixture, then score it.

Usage: python tests/run_e2e.py --agent claude|codex|gemini --fixture node-web-app

The fixture is copied to a temp dir and committed to a fresh git repo, so the agent can't
see the answer key in tests/expected/. Uses your own agent subscription.
"""
import argparse
import datetime
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.common import safe_which  # noqa: E402

PROMPT = (
    "Run the security review of this project. This is a non-interactive test run: don't ask me "
    "questions, don't install anything, don't file GitHub issues, and stop after writing the report."
)


def prepare(fixture):
    src = os.path.join(ROOT, "tests", "fixtures", fixture)
    if not os.path.isdir(src):
        sys.exit("no fixture %s" % fixture)
    base = tempfile.mkdtemp(prefix="aa-e2e-")
    dst = os.path.join(base, fixture)
    shutil.copytree(src, dst)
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
    ap.add_argument("--fixture", required=True)
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--prescan", action="store_true",
                    help="run recon and scans on the host first, as a user would when the agent's sandbox can't")
    ap.add_argument("--strict", action="store_true", help="also fail on severity or confidence outside the answer key")
    args = ap.parse_args()

    base, project = prepare(args.fixture)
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
    print("Agent exit: %s after %s" % (code, str(datetime.datetime.now() - start).split(".")[0]))

    findings = os.path.join(project, ".security-audit", "findings.json")
    report = os.path.join(project, ".security-audit", "security-report.md")
    if args.agent == "codex" and os.name == "nt" and not (readable(os.path.dirname(findings)) and readable(findings)):
        findings, report = codex_copy_out(project, base)
    print("Report written: %s" % os.path.isfile(report))
    if not os.path.isfile(findings):
        print("No findings.json, audit did not finish.")
        sys.exit(1)
    expected = os.path.join(ROOT, "tests", "expected", args.fixture + ".json")
    res = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "eval_fixture.py"), findings, expected]
                         + (["--strict"] if args.strict else []))
    print("Temp project kept at %s for inspection." % base)
    sys.exit(res.returncode)


if __name__ == "__main__":
    main()
