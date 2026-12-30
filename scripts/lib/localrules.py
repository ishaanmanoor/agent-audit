"""Semgrep rules written for this project's own confirmed bugs: find them, and prove each one works.

A rule is <id>.yml beside a test file <id>.<ext> with "ruleid: <id>" and "ok: <id>" comments. Drafts
live in .security-audit/rules, kept rules in .semgrep/agent-audit. Both come from the audited project,
so a rule may only add suspected findings, never raise one or hide another.
"""
import json
import os
import re
import shutil

from .common import inside, read_text

FOLDERS = (".security-audit/rules", ".semgrep/agent-audit")  # a draft replaces the kept rule it edits
LIMIT = 50
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,60}")


def collect(project, dest):
    """Copy usable rules with their tests into dest. Returns (ids, {id: why it can't be used})."""
    ids, bad = [], {}
    for folder in FOLDERS:
        base = os.path.join(project, *folder.split("/"))
        names = sorted(os.listdir(base)) if os.path.isdir(base) and inside(project, base) else []
        for name in names:
            rule, ext = os.path.splitext(name)
            if ext not in (".yml", ".yaml") or rule in ids or rule in bad:
                continue
            tests = [n for n in names if os.path.splitext(n)[0] == rule and n != name]
            paths = [os.path.join(base, n) for n in [name] + tests]
            if not NAME.fullmatch(rule):
                bad[rule] = "the file name must be lowercase letters, digits and dashes"
            elif len(tests) != 1:
                bad[rule] = "needs exactly one test file named %s.<ext>" % rule
            elif not all(os.path.isfile(p) and inside(project, p) for p in paths):
                bad[rule] = "not a regular file in the project"
            elif re.findall(r"^\s*(?:-\s+)?id:\s*[\"']?([^\s\"'#]+)", read_text(paths[0]), re.M) != [rule]:
                bad[rule] = "must hold one rule whose id is %s" % rule
            elif not all(re.search(r"\b%s:\s*%s\b" % (kind, re.escape(rule)), read_text(paths[1])) for kind in ("ruleid", "ok")):
                bad[rule] = "the test needs a \"ruleid: %s\" and an \"ok: %s\" case" % (rule, rule)
            elif len(ids) >= LIMIT:
                bad[rule] = "over the limit of %d rules" % LIMIT
            else:
                shutil.copyfile(paths[0], os.path.join(dest, rule + ".yml"))
                shutil.copyfile(paths[1], os.path.join(dest, tests[0]))
                ids.append(rule)
    return ids, bad


def _passed(out):
    """Ids that passed in `semgrep --test --json` output, or None when Semgrep gave no result."""
    try:
        results = json.loads(out)["results"]
        return {rule for r in results.values() for rule, c in r["checks"].items() if c["passed"] and c["matches"]}
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def failing(dest, ids, run):
    """Ids whose own test does not pass. run(args) runs Semgrep in dest and returns its stdout."""
    args = ["scan", "--test", "--json", "--metrics=off", "--disable-version-check", "--config"]
    passed = _passed(run(args + [".", "."])) if ids else set()
    if passed is None:  # one malformed rule stops the whole batch: test them one by one
        passed = set()
        for rule in ids:
            test = next(n for n in os.listdir(dest) if os.path.splitext(n)[0] == rule and n != rule + ".yml")
            passed |= _passed(run(args + [rule + ".yml", test])) or set()
    return [rule for rule in ids if rule not in passed]
