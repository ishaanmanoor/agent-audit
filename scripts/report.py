#!/usr/bin/env python3
"""Phase 6a: write security-report.md from findings.json, recon.json and tools.json.

Usage: python report.py [project_dir]
Optional: .security-audit/notes.md (written by the agent: scope, gaps, open questions)
is included verbatim under "Scope and limits".
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.common import (CONFIDENCES, SEVERITIES, configure_stdout, out_dir, read_json, read_text,  # noqa: E402
                        safe_which, write_text, GIT_SAFE_ARGS)


def commit(project):
    try:
        git = safe_which("git", project)
        if not git:
            return ""
        p = subprocess.run([git] + GIT_SAFE_ARGS + ["-C", project, "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=20)
        return p.stdout.strip() if p.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def loc_str(loc):
    s = loc["path"]
    if loc.get("start_line"):
        s += ":%d" % loc["start_line"]
        if loc.get("end_line") and loc["end_line"] != loc["start_line"]:
            s += "-%d" % loc["end_line"]
    return s


def esc(text):
    return (text or "").replace("|", "\\|").replace("\n", " ")


def scanner_only(findings_doc):
    """True when triage read only scanner and pack-script candidates (no agent*.json or live-*.json)."""
    inputs = findings_doc.get("inputs")
    if inputs is None:  # findings.json from before inputs were recorded
        return False
    return not any(n.startswith(("agent", "live-")) for n in inputs)


def render(project, findings_doc, recon, tools, notes):
    fs = findings_doc.get("findings", [])
    out = ["# Security report", ""]
    c = commit(project)
    out.append("Project: `%s`%s  " % (os.path.basename(project.rstrip("/\\")), " at commit `%s`" % c if c else ""))
    out.append("Generated: %s by agent-audit" % findings_doc.get("generated_at", "?"))
    out.append("")
    if scanner_only(findings_doc):
        out.append("> **Scanner-only run.** No agent review or live testing was supplied, so these results come from "
                   "pattern scanners and dependency checks alone. Logic flaws such as broken access control are "
                   "not covered, and a short list does not mean the project is secure.")
        out.append("")

    out += ["## Summary", ""]
    out.append("| Severity | Confirmed | Likely | Suspected | Total |")
    out.append("|---|---|---|---|---|")
    by = findings_doc.get("summary", {}).get("by_severity", {})
    for s in SEVERITIES:
        row = by.get(s, {})
        out.append("| %s | %s | %d |" % (s, " | ".join(str(row.get(cf, 0)) for cf in CONFIDENCES), sum(row.values())))
    out.append("")
    dropped = findings_doc.get("dropped", [])
    kinds = {}
    for d in dropped:
        kind = (d.get("reason") or "other").split(":")[0]
        kinds[kind] = kinds.get(kind, 0) + 1
    why = ", ".join("%d %s" % (n, k) for k, n in sorted(kinds.items(), key=lambda kv: -kv[1]))
    accepted = findings_doc.get("accepted", [])
    out.append("%d findings reported, %s%d dropped in triage%s." % (
        len(fs), "%d accepted as risks, " % len(accepted) if accepted else "", len(dropped), " (%s)" % why if why else ""))
    stale = [x for x in findings_doc.get("suppressions", []) if x.get("status") != "active"]
    if stale:
        out.append("")
        out.append("**%d suppression entries need attention** (see Accepted risks)." % len(stale))
    out.append("")

    if recon:
        out += ["## Stack", ""]
        for key in ("languages", "frameworks", "databases", "auth", "services", "mcp", "deploy"):
            val = recon.get(key)
            if val:
                val = ", ".join(val.keys()) if isinstance(val, dict) else ", ".join(val)
                out.append("- **%s:** %s" % (key.capitalize(), val))
        out.append("- **Packs:** " + "; ".join("%s (%s)" % (p["name"], p["reason"]) for p in recon.get("packs", [])))
        out.append("")

    if tools:
        out += ["## Scanners", "", "| Tool | Status | Findings | Notes |", "|---|---|---|---|"]
        for t in tools:
            note = t.get("note") or ("install: `%s`" % t["install"] if t.get("status") == "missing" else t.get("version", ""))
            out.append("| %s | %s | %s | %s |" % (t["name"], t["status"], t.get("findings", "-"), esc(note)))
        out.append("")

    if fs:
        out += ["## Findings", "", "| ID | Severity | Confidence | Area | Title | Location |", "|---|---|---|---|---|---|"]
        for f in fs:
            out.append("| [%s](#%s) | %s | %s | %s | %s | `%s` |" % (
                f["id"], f["id"].lower(), f["severity"], f["confidence"], f["area"], esc(f["title"]), loc_str(f["locations"][0])))
        out.append("")
        for f in fs:
            out += ["### %s" % f["id"], "", "**%s**" % f["title"], ""]
            out.append("- Severity: **%s**, confidence: **%s**, area: %s" % (f["severity"], f["confidence"], f["area"]))
            out.append("- Rule: `%s`%s" % (f["rule_id"], " (also: %s)" % ", ".join(f["merged_from"]) if f.get("merged_from") else ""))
            out.append("- Found by: %s%s" % (f.get("tool") or f["source"], ", pack %s" % f["pack"] if f.get("pack") else ""))
            if f.get("cwe"):
                out.append("- CWE: %s" % ", ".join(f["cwe"]))
            out.append("- Fingerprint: `%s`" % f["fingerprint"])
            out.append("- Location: " + ", ".join("`%s`" % loc_str(l) for l in f["locations"]))
            out.append("")
            out += [f["description"], ""]
            for label, key in (("Impact", "impact"), ("Reproduction", "reproduction"), ("Evidence", "evidence"), ("Fix", "fix")):
                if f.get(key):
                    out += ["**%s**" % label, "", f[key], ""]
            snippet = f["locations"][0].get("snippet")
            if snippet:
                out += ["```", snippet, "```", ""]
            if f.get("references"):
                out += ["References: " + ", ".join(f["references"]), ""]
    else:
        out += ["## Findings", "", "No findings survived triage.", ""]

    sups = findings_doc.get("suppressions", [])
    if accepted or sups:
        out += ["## Accepted risks", ""]
        if accepted:
            out += ["Left out of the findings above by `suppress` in audit.config.yml.", "",
                    "| Severity | Title | Location | Reason | Owner | Expires |", "|---|---|---|---|---|---|"]
            for a in accepted:
                out.append("| %s | %s | `%s%s` | %s | %s | %s |" % (
                    a.get("severity", "?"), esc(a["title"]), a["path"], ":%s" % a["line"] if a.get("line") else "",
                    esc(a["reason"].split(":", 1)[-1].strip()), esc(a.get("owner") or "-"), a.get("expires") or "never"))
            out.append("")
        problems = {"expired": "expired, the finding is reported again",
                    "unmatched": "matches no finding: fixed, or the code changed and the fingerprint moved",
                    "invalid": "not applied", "partial": "not applied"}
        for x in sups:
            if x.get("status") in problems:
                out.append("- Suppression #%d `%s` %s%s%s" % (
                    x["index"], x.get("fingerprint") or "?", problems[x["status"]],
                    " (expired %s)" % x["expires"] if x["status"] == "expired" else "",
                    ": %s" % x["problem"] if x.get("problem") else ""))
        if any(x.get("status") in problems for x in sups):
            out.append("")

    out += ["## Scope and limits", ""]
    out.append(notes.strip() if notes.strip() else "_The agent did not write notes.md for this run._")
    out.append("")
    if dropped:
        out += ["## Dropped in triage", "", "| Rule | Location | Reason |", "|---|---|---|"]
        for d in dropped[:100]:
            out.append("| `%s` | `%s%s` | %s |" % (d["rule_id"], d["path"], ":%s" % d["line"] if d.get("line") else "", esc(d["reason"])))
        out.append("")
    out += ["---", "", "Secrets in this report are redacted to their first 4 characters. Keep `.security-audit/` out of version control."]
    return "\n".join(out) + "\n"


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    od = out_dir(project)
    doc = read_json(os.path.join(od, "findings.json"))
    if doc is None:
        print("No findings.json. Run triage.py first.", file=sys.stderr)
        sys.exit(2)
    text = render(project, doc, read_json(os.path.join(od, "recon.json"), {}),
                  read_json(os.path.join(od, "tools.json"), []), read_text(os.path.join(od, "notes.md")))
    path = os.path.join(od, "security-report.md")
    write_text(path, text)
    print("Wrote %s (%d findings)" % (path, len(doc.get("findings", []))))


if __name__ == "__main__":
    main()
