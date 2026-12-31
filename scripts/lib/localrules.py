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
from .findings import untrusted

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


def _checks(out):
    """{id: result} from `semgrep --test --json` output, or None when Semgrep gave no result."""
    try:
        results = json.loads(out)["results"]
        return {rule: c for r in results.values() for rule, c in r["checks"].items()}
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def _why(check, test):
    """Why one rule's result is a failure, or "" when it passed."""
    if check is None:
        return "Semgrep reported no result for it"
    if check.get("passed") and check.get("matches"):
        return ""
    errors = [str(e.get("message", "")) for e in check.get("errors") or [] if isinstance(e, dict)]
    if errors:
        return untrusted(errors[0], 200)
    missed, extra = set(), set()
    for m in (check.get("matches") or {}).values():
        expected, reported = set(m.get("expected_lines") or []), set(m.get("reported_lines") or [])
        missed |= expected - reported
        extra |= reported - expected
    parts = ["%s line %s of %s" % (what, ",".join(map(str, sorted(lines)[:6])), test)
             for what, lines in (("no match on", missed), ("unwanted match on", extra)) if lines]
    return "; ".join(parts)


def failing(dest, ids, run):
    """{id: why} for rules whose own test does not pass. run(args) runs Semgrep in dest: (stdout, stderr)."""
    args = ["scan", "--test", "--json", "--metrics=off", "--disable-version-check", "--config"]
    tests = {rule: next(n for n in os.listdir(dest) if os.path.splitext(n)[0] == rule and n != rule + ".yml")
             for rule in ids}
    checks = (_checks(run(args + [".", "."])[0]) if ids else None) or {}
    broken = {}
    # one malformed rule can stop the whole batch, and on Windows its parallel tests can lock each other
    # out of the settings file, which leaves rules out of the result
    for rule in [r for r in ids if r not in checks]:
        out, err = run(args + [rule + ".yml", tests[rule]])
        alone = _checks(out)
        if alone is None:  # it could not be read at all; keep what Semgrep said, without its traceback
            said = (out + "\n" + err).split("Traceback")[0].replace(dest + os.sep, "")
            broken[rule] = untrusted(said, 200) if said.strip() else "Semgrep gave no result"
        else:
            checks.update(alone)
    why = {rule: broken.get(rule) or _why(checks.get(rule), tests[rule]) for rule in ids}
    return {rule: "fails its own test: " + reason for rule, reason in why.items() if reason}
