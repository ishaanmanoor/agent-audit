#!/usr/bin/env python3
"""Plan and file GitHub issues (and draft security advisories) for audit findings.

Usage:
  python file_issues.py <project>                         dry run: write and print the plan
  python file_issues.py <project> --apply --plan-id ID    file exactly the plan shown in the dry run

Critical and high findings get one issue each. Medium and low go in one rollup checklist.
On a public repo, critical and high go to draft security advisories instead, unless
github.public_issues_for_high is true. Reruns match existing issues by fingerprint: they
update open ones, reopen ones that regressed, and close ones no longer found.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.common import configure_stdout, eprint, load_config, out_dir, read_json, safe_which, write_json  # noqa: E402
from lib.findings import redact  # noqa: E402

LABEL = "agent-audit"
FP_MARK = re.compile(r"<!-- agent-audit:fp=([0-9a-f]{16}) -->")
ROLLUP_MARK = "<!-- agent-audit:rollup -->"
ROLLUP_TITLE = "Security audit: medium and low findings"
LABEL_COLORS = {"critical": "b60205", "high": "d93f0b", "medium": "fbca04", "low": "c2e0c6"}


class Gh:
    """Thin wrapper over the gh CLI. Tests swap in a fake."""

    def __init__(self, project):
        self.exe = safe_which("gh", project)
        if not self.exe:
            raise SystemExit("gh is not installed. Install it from https://cli.github.com and run 'gh auth login'.")
        self.project = project

    def run(self, args, stdin=None):
        proc = subprocess.run([self.exe] + args, cwd=self.project, capture_output=True, text=True,
                              encoding="utf-8", input=stdin)
        if proc.returncode != 0:
            raise RuntimeError("gh %s failed: %s" % (" ".join(args[:3]), proc.stderr.strip()[-400:]))
        return proc.stdout

    def json(self, args, stdin=None):
        out = self.run(args, stdin)
        return json.loads(out) if out.strip() else None

    def repo(self, name=None):
        args = ["repo", "view"] + ([name] if name else []) + ["--json", "nameWithOwner,visibility"]
        data = self.json(args)
        return data["nameWithOwner"], data["visibility"].lower()

    def issues(self, repo):
        return self.json(["issue", "list", "-R", repo, "--label", LABEL, "--state", "all", "--limit", "1000",
                          "--json", "number,title,state,body"]) or []

    def advisories(self, repo):
        try:
            return self.json(["api", "repos/%s/security-advisories?per_page=100" % repo]) or []
        except RuntimeError:
            return []

    def ensure_label(self, repo, name, color):
        self.run(["label", "create", name, "-R", repo, "--color", color, "--force"])

    def create_issue(self, repo, title, body, labels):
        out = self.run(["issue", "create", "-R", repo, "--title", title, "--body-file", "-"]
                       + sum((["--label", lb] for lb in labels), []), stdin=body)
        return out.strip()

    def edit_issue(self, repo, number, body, labels=()):
        self.run(["issue", "edit", str(number), "-R", repo, "--body-file", "-"]
                 + sum((["--add-label", lb] for lb in labels), []), stdin=body)

    def comment(self, repo, number, text):
        self.run(["issue", "comment", str(number), "-R", repo, "--body-file", "-"], stdin=text)

    def set_state(self, repo, number, state):
        self.run(["issue", state, str(number), "-R", repo])

    def create_advisory(self, repo, payload):
        data = self.json(["api", "-X", "POST", "repos/%s/security-advisories" % repo, "--input", "-"],
                         stdin=json.dumps(payload))
        return (data or {}).get("html_url", "")

    def update_advisory(self, repo, ghsa, payload):
        self.json(["api", "-X", "PATCH", "repos/%s/security-advisories/%s" % (repo, ghsa), "--input", "-"],
                  stdin=json.dumps(payload))


def loc_str(f):
    loc = f["locations"][0]
    return "%s:%s" % (loc["path"], loc.get("start_line", ""))


def issue_title(f):
    return "[%s] %s" % (f["severity"], f["title"])


def issue_body(f):
    parts = ["**Severity:** %s  \n**Confidence:** %s  \n**Area:** %s  \n**Rule:** `%s`  \n**Location:** `%s`" % (
        f["severity"], f["confidence"], f["area"], f["rule_id"], loc_str(f))]
    for key, head in (("description", "What's wrong"), ("impact", "Impact"), ("reproduction", "How to reproduce"),
                      ("fix", "Fix"), ("evidence", "Evidence")):
        if f.get(key):
            parts.append("### %s\n\n%s" % (head, f[key]))
    if f.get("cwe"):
        parts.append("CWE: " + ", ".join(f["cwe"]))
    parts.append("<sub>Filed by agent-audit. Edits to this body are replaced on the next run; comment instead.</sub>")
    parts.append("<!-- agent-audit:fp=%s -->" % f["fingerprint"])
    return redact("\n\n".join(parts))


def rollup_body(open_items, fixed_fps, prior):
    lines = ["Medium and low severity findings from agent-audit. Checked items were not found in the latest run.", ""]
    for f in open_items:
        lines.append("- [ ] **%s** %s `%s` <!-- fp=%s -->" % (f["severity"], f["title"], loc_str(f), f["fingerprint"]))
    for fp in fixed_fps:
        lines.append("- [x] ~~%s~~ <!-- fp=%s -->" % (prior.get(fp, fp), fp))
    lines += ["", ROLLUP_MARK]
    return redact("\n".join(lines))


def rollup_items(body):
    """fingerprint -> text of each unchecked line in an existing rollup body."""
    out = {}
    for m in re.finditer(r"^- \[( |x)\] (.*?) <!-- fp=([0-9a-f]{16}) -->$", body or "", re.M):
        out[m.group(3)] = (m.group(1) == "x", re.sub(r"[*~`]", "", m.group(2)).strip())
    return out


def advisory_payload(f, repo):
    return {"summary": f["title"][:1024], "severity": f["severity"],
            "description": issue_body(f),
            "cwe_ids": [c for c in f.get("cwe") or [] if re.match(r"^CWE-\d+$", c)],
            "vulnerabilities": [{"package": {"ecosystem": "other", "name": repo.split("/")[1]},
                                 "vulnerable_version_range": None, "patched_versions": None,
                                 "vulnerable_functions": []}]}


def norm(text):
    return (text or "").replace("\r\n", "\n").strip()


def plan_actions(findings, repo, visibility, gh_cfg, issues, advisories, accepted=None, fix_checks=None):
    public = visibility == "public"
    to_advisory = public and gh_cfg.get("public_issues_for_high") is not True
    close_fixed = gh_cfg.get("close_fixed", True) is not False
    high = [f for f in findings if f["severity"] in ("critical", "high")]
    low = [f for f in findings if f["severity"] in ("medium", "low")]
    by_fp = {}
    rollup = None
    for iss in issues:
        if ROLLUP_MARK in (iss.get("body") or ""):
            rollup = rollup or iss
            continue
        m = FP_MARK.search(iss.get("body") or "")
        if m:
            by_fp.setdefault(m.group(1), iss)
    adv_by_fp = {}
    for adv in advisories:
        m = FP_MARK.search(adv.get("description") or "")
        if m:
            adv_by_fp[m.group(1)] = adv

    actions = []
    current = {f["fingerprint"] for f in findings}
    for f in high:
        fp = f["fingerprint"]
        labels = [LABEL, "security", "severity:" + f["severity"], "area:" + f["area"]]
        if to_advisory:
            adv = adv_by_fp.get(fp)
            if adv:
                if adv.get("state") in ("draft", "triage"):
                    actions.append({"action": "update-advisory", "ghsa": adv["ghsa_id"], "finding": f["id"],
                                    "fingerprint": fp, "title": f["title"]})
            else:
                actions.append({"action": "create-advisory", "finding": f["id"], "fingerprint": fp,
                                "title": f["title"], "severity": f["severity"]})
            continue
        iss = by_fp.get(fp)
        if not iss:
            actions.append({"action": "create-issue", "finding": f["id"], "fingerprint": fp,
                            "title": issue_title(f), "labels": labels})
        elif iss["state"].lower() == "closed":
            actions.append({"action": "reopen-issue", "number": iss["number"], "finding": f["id"],
                            "fingerprint": fp, "title": iss["title"], "labels": labels})
        elif norm(iss.get("body")) != norm(issue_body(f)):
            actions.append({"action": "update-issue", "number": iss["number"], "finding": f["id"],
                            "fingerprint": fp, "title": iss["title"], "labels": labels})
    if close_fixed:
        for fp, iss in sorted(by_fp.items(), key=lambda kv: kv[1]["number"]):
            if fp not in current and iss["state"].lower() == "open":
                check = (fix_checks or {}).get(fp)
                if check in ("partially-fixed", "moved"):
                    continue  # the fix review found the bug is not gone; leave the issue open
                a = {"action": "close-issue", "number": iss["number"], "fingerprint": fp, "title": iss["title"]}
                if fp in (accepted or {}):
                    a["accepted"] = True
                elif check == "fixed":
                    a["verified"] = True
                actions.append(a)

    prior = rollup_items(rollup["body"]) if rollup else {}
    fixed = [fp for fp, (done, _) in prior.items() if fp not in current or fp in {f["fingerprint"] for f in high}]
    body = rollup_body(low, fixed, {fp: text for fp, (_, text) in prior.items()}) if (low or fixed) else ""
    if low and not rollup:
        actions.append({"action": "create-rollup", "title": ROLLUP_TITLE, "count": len(low),
                        "fingerprints": [f["fingerprint"] for f in low]})
    elif rollup:
        state = rollup["state"].lower()
        if low and (state == "closed" or norm(rollup.get("body")) != norm(body)):
            actions.append({"action": "update-rollup", "number": rollup["number"], "count": len(low),
                            "reopen": state == "closed", "fingerprints": [f["fingerprint"] for f in low]})
        elif not low and state == "open" and close_fixed:
            actions.append({"action": "close-rollup", "number": rollup["number"]})
    return actions, body, to_advisory


def attach_content(actions, findings, repo):
    """Render what each action will publish into the plan, so the plan id binds the content."""
    by_fp = {f["fingerprint"]: f for f in findings}
    for a in actions:
        f = by_fp.get(a.get("fingerprint"))
        if a["action"] in ("create-issue", "update-issue", "reopen-issue"):
            a["body"] = issue_body(f)
        elif a["action"] == "create-advisory":
            a["payload"] = advisory_payload(f, repo)
        elif a["action"] == "update-advisory":
            payload = advisory_payload(f, repo)
            a["payload"] = {k: payload[k] for k in ("summary", "description", "severity")}


def plan_id(repo, actions, rollup):
    blob = json.dumps({"repo": repo, "actions": actions, "rollup": rollup}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:12]


def describe(a):
    kind = a["action"]
    ref = "#%s " % a["number"] if "number" in a else ""
    extra = " (%d items)" % a["count"] if "count" in a else (" (accepted risk)" if a.get("accepted") else
                                                             " (fix verified)" if a.get("verified") else "")
    return "%-16s %s%s%s" % (kind, ref, a.get("title", ROLLUP_TITLE), extra)


def apply(gh, repo, actions, rollup):
    done = []
    labels = {LABEL: "5319e7", "security": "d73a4a"}
    for a in actions:
        for lb in a.get("labels", []):
            if lb.startswith("severity:"):
                labels[lb] = LABEL_COLORS.get(lb.split(":")[1], "ededed")
            elif lb.startswith("area:"):
                labels[lb] = "c5def5"
    if any(a["action"].endswith("-issue") or "rollup" in a["action"] for a in actions):
        for name, color in labels.items():
            gh.ensure_label(repo, name, color)
    for a in actions:
        kind = a["action"]
        try:
            if kind == "create-issue":
                url = gh.create_issue(repo, a["title"], a["body"], a["labels"])
            elif kind == "update-issue":
                gh.edit_issue(repo, a["number"], a["body"], a["labels"])
                url = "#%s" % a["number"]
            elif kind == "reopen-issue":
                gh.set_state(repo, a["number"], "reopen")
                gh.edit_issue(repo, a["number"], a["body"], a["labels"])
                gh.comment(repo, a["number"], "agent-audit found this again in the latest run.")
                url = "#%s" % a["number"]
            elif kind == "close-issue":
                # the accepted-risk reason stays in the config and the local report, never in the tracker
                # fix-check reasons stay local too: they describe the code around a security bug
                gh.comment(repo, a["number"], "Closed as an accepted risk. agent-audit reopens it when the exception "
                                              "expires or is removed." if a.get("accepted") else
                           "agent-audit no longer finds this, and a review of the change confirmed the fix addresses "
                           "the root cause. Closing; reopen if that's wrong." if a.get("verified") else
                           "agent-audit no longer finds this. Closing; reopen if that's wrong.")
                gh.set_state(repo, a["number"], "close")
                url = "#%s" % a["number"]
            elif kind == "create-rollup":
                url = gh.create_issue(repo, ROLLUP_TITLE, rollup, [LABEL, "security"])
            elif kind == "update-rollup":
                if a.get("reopen"):
                    gh.set_state(repo, a["number"], "reopen")
                gh.edit_issue(repo, a["number"], rollup)
                url = "#%s" % a["number"]
            elif kind == "close-rollup":
                gh.comment(repo, a["number"], "No medium or low findings remain.")
                gh.set_state(repo, a["number"], "close")
                url = "#%s" % a["number"]
            elif kind == "create-advisory":
                url = gh.create_advisory(repo, a["payload"])
            elif kind == "update-advisory":
                gh.update_advisory(repo, a["ghsa"], a["payload"])
                url = a["ghsa"]
            else:
                continue
            done.append(dict(a, result="ok", url=url))
            print("done   %s %s" % (describe(a), url))
        except RuntimeError as e:
            done.append(dict(a, result="failed", error=str(e)))
            print("FAILED %s: %s" % (describe(a), e))
    return done


def main(argv=None, gh=None):
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project")
    ap.add_argument("--repo", help="owner/name; default: github.repo in the config, else the repo gh detects")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--plan-id", help="id printed by the dry run; --apply refuses a plan that changed")
    args = ap.parse_args(argv)
    project = os.path.abspath(args.project)
    cfg = load_config(project).get("github") or {}
    data = read_json(os.path.join(project, ".security-audit", "findings.json"))
    if not data:
        sys.exit("No .security-audit/findings.json. Run the audit first.")
    findings = data.get("findings") or []
    gh = gh or Gh(project)
    try:
        repo, visibility = gh.repo(args.repo or cfg.get("repo") or None)
        issues = gh.issues(repo)
    except RuntimeError as e:
        sys.exit("%s\nCheck 'gh auth status' and pass --repo owner/name if needed." % e)
    advisories = gh.advisories(repo)
    accepted = {a["fingerprint"]: a["reason"].split(":", 1)[-1].strip() for a in data.get("accepted") or []}
    fix_checks = {x["fingerprint"]: x.get("check") for x in (data.get("changes") or {}).get("fixed") or []}
    actions, rollup, to_advisory = plan_actions(findings, repo, visibility, cfg, issues, advisories, accepted, fix_checks)
    attach_content(actions, findings, repo)
    pid = plan_id(repo, actions, rollup)  # covers every body that will be published
    write_json(os.path.join(out_dir(project), "issues-plan.json"),
               {"repo": repo, "visibility": visibility, "plan_id": pid, "actions": actions, "rollup_body": rollup})

    print("Repository: %s (%s)" % (repo, visibility))
    if not args.repo and cfg.get("repo"):
        try:
            own = gh.repo(None)[0]
        except RuntimeError:
            own = None
        if own and own.lower() != repo.lower():
            print("WARNING: github.repo in audit.config.yml (%s) is not this checkout's repo (%s). "
                  "Confirm with the user before filing there." % (repo, own))
    if to_advisory:
        print("Public repo: critical and high findings go to draft security advisories (private until published).")
    if visibility == "public" and any("rollup" in a["action"] for a in actions):
        print("Note: the medium/low rollup issue will be public.")
    if not actions:
        print("Nothing to file: GitHub already matches the findings.")
        return 0
    for a in actions:
        print("  " + describe(a))
    print("Plan id: %s" % pid)
    if not args.apply:
        print("\nDry run. Nothing was sent to GitHub. Plan saved to .security-audit/issues-plan.json.")
        return 0
    if args.plan_id != pid:
        sys.exit("Refusing to apply: --plan-id %s does not match this plan (%s). Show the user the new dry run."
                 % (args.plan_id, pid))
    done = apply(gh, repo, actions, rollup)
    write_json(os.path.join(out_dir(project), "issues-result.json"), done)
    failed = [d for d in done if d["result"] != "ok"]
    eprint("%d actions, %d failed" % (len(done), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
