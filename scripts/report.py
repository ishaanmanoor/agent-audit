#!/usr/bin/env python3
"""Phase 6a: write security-report.md from findings.json, recon.json and tools.json.

Usage: python report.py [project_dir]
Optional: .security-audit/notes.md (written by the agent: scope, gaps, open questions)
is included verbatim under "Scope and limits".
"""
import argparse
import glob
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import coverage, standards  # noqa: E402
from lib.common import (CONFIDENCES, SEVERITIES, configure_stdout, out_dir, read_json, read_text,  # noqa: E402
                        safe_which, write_json, write_text, GIT_SAFE_ARGS)
from lib.findings import redact  # noqa: E402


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
    return not any(n.startswith(("agent", "worker-", "live-")) for n in inputs)


def with_worker_marks(cov, folder):
    """The lead's coverage with the marks in candidates/worker-*.json put first, so the lead's win."""
    marks = []
    for path in sorted(glob.glob(os.path.join(folder, "worker-*.json"))):
        try:
            data = read_json(path)
        except ValueError:
            continue  # triage has already listed it as INVALID
        if isinstance(data, dict) and isinstance(data.get("entries"), list):
            marks += data["entries"]
    if not marks or cov is not None and not (isinstance(cov, dict) and isinstance(cov.get("entries"), list)):
        return cov
    return {"entries": marks + (cov or {"entries": []})["entries"]}


def inventory(recon, cov):
    """Merged entry point inventory for entry-points.json, or None when recon predates entries."""
    if not recon or "entries" not in recon:
        return None
    merged = coverage.merge(recon["entries"], cov)
    rows = merged["rows"]
    return {"discovered": recon.get("entries_total", len(recon["entries"])), "listed": len(recon["entries"]),
            "added_by_reviewer": sum(1 for r in rows if r["source"] == "reviewer"),
            "coverage_file": cov is not None, "problems": merged["problems"],
            "counts": coverage.counts(rows), "entries": rows, "spec_unmatched": recon.get("spec_unmatched")}


def coverage_section(inv):
    out = ["## Entry point coverage", ""]
    rows = inv["entries"]
    if not rows:
        return out + ["Static discovery found no entry points. It matches common route, action, RPC, job and "
                      "MCP tool patterns, so this does not mean the project has none.", ""]
    out.append("Static discovery found %d entry points%s; the reviewer added %d. Discovery is pattern based and "
               "misses dynamic or config-driven registration, so treat these counts as a floor, not a full list." % (
                   inv["discovered"], " (first %d listed)" % inv["listed"] if inv["listed"] < inv["discovered"] else "",
                   inv["added_by_reviewer"]))
    if not inv["coverage_file"]:
        out.append("")
        out.append("**No coverage.json for this run**, so every entry point is counted as not reviewed.")
    out += ["", "| Kind | Found | Reviewed | Excluded | Not reviewed |", "|---|---|---|---|---|"]
    for kind in coverage.KINDS:
        c = inv["counts"].get(kind)
        if c:
            out.append("| %s | %d | %d | %d | %d |" % (kind, sum(c.values()), c["reviewed"], c["excluded"], c["not-reviewed"]))
    out.append("")
    for status, title in (("not-reviewed", "Not reviewed"), ("excluded", "Excluded")):
        picked = [r for r in rows if r["status"] == status]
        if picked:
            out += ["%s (%d):" % (title, len(picked)), ""]
            for r in picked[:40]:
                out.append("- `%s:%d` %s %s%s" % (r["path"], r["line"], r["kind"], esc(r.get("label")),
                                                   ": %s" % esc(r["reason"]) if r.get("reason") else ""))
            if len(picked) > 40:
                out.append("- ... %d more in entry-points.json" % (len(picked) - 40))
            out.append("")
    spec = inv.get("spec_unmatched")
    if spec:
        for picked, title in ((["`%s:%d` %s" % (r["path"], r["line"], esc(r["label"])) for r in spec["routes"]],
                               "Routes the API spec does not mention"),
                              (["%s (`%s:%d`)" % (esc(o["op"]), o["path"], o["line"]) for o in spec["operations"]],
                               "Spec operations with no route found")):
            if picked:
                out += ["%s (%d):" % (title, len(picked)), ""] + ["- " + p for p in picked[:40]]
                out += ["- ... %d more in entry-points.json" % (len(picked) - 40)] if len(picked) > 40 else []
                out.append("")
    if inv["problems"]:
        out += ["coverage.json entries ignored: " + "; ".join(esc(p) for p in inv["problems"][:10]), ""]
    return out


FIX_CHECK = {"fixed": "verified fixed", "partially-fixed": "partially fixed", "moved": "moved, see findings",
             None: "not checked"}


def changes_section(changes, fs):
    """Compare with the previous run: what is new, what is still there, what disappeared and how it was checked."""
    if not changes:
        return []
    ids = {f["fingerprint"]: f["id"] for f in fs}
    fixed = changes.get("fixed") or []
    out = ["## Changes since last run", "",
           "Compared with the run from %s: %d new, %d still present, %d no longer found." % (
               changes.get("previous_generated_at") or "?", len(changes.get("new") or []),
               len(changes.get("persisting") or []), len(fixed)), ""]
    new = [ids[fp] for fp in changes.get("new") or [] if fp in ids]
    if new:
        out += ["New: " + ", ".join("[%s](#%s)" % (i, i.lower()) for i in new), ""]
    if fixed:
        out += ["| Previous ID | Severity | Title | Location | Fix check | Notes |", "|---|---|---|---|---|---|"]
        for x in fixed:
            out.append("| %s | %s | %s | `%s%s` | %s | %s |" % (
                x.get("previous_id") or "-", x.get("severity") or "?", esc(x.get("title") or ""), x.get("path") or "?",
                ":%s" % x["line"] if x.get("line") else "", FIX_CHECK.get(x.get("check"), x.get("check")),
                esc(x.get("reason") or "-")))
        out.append("")
        if any(not x.get("check") for x in fixed):
            out += ["A finding that is no longer found is not proof of a fix: the code may have moved or the check "
                    "may have missed it this time. Entries marked not checked still need review.", ""]
    return out


def standards_line(f):
    """'OWASP A03:2021; API8:2023; CWE Top 25 #2' for a finding, or '' when its CWEs map to nothing."""
    found = standards.lookup(f.get("cwe"))
    parts = [standards.short(c) for key, _t, _l in standards.LISTS for c in found.get(key, [])]
    if found.get("cwe_top25"):
        parts.append("CWE Top 25 2025: " + ", ".join(found["cwe_top25"]))
    return "; ".join(parts)


def standards_section(fs):
    """Findings per standard category. Labels only; severity and rank come from triage."""
    found = [standards.lookup(f.get("cwe")) for f in fs]
    rows = []
    for key, title, table in standards.LISTS:
        for cat in table:
            n = sum(1 for x in found if cat in x.get(key, []))
            if n:
                rows.append((title, cat, n))
    top25 = sum(1 for x in found if x.get("cwe_top25"))
    unmapped = sum(1 for x in found if not x)
    if not rows and not top25:
        return []
    out = ["## Standards", "", "Findings mapped from their CWE ids. This labels findings; it does not claim compliance "
           "with any standard, and a category with no findings was not necessarily tested.", "",
           "| Standard | Category | Findings |", "|---|---|---|"]
    for title, cat, n in rows:
        out.append("| %s | %s | %d |" % (title, cat, n))
    if top25:
        out.append("| CWE Top 25 2025 | any listed weakness | %d |" % top25)
    out.append("")
    if unmapped:
        out += ["%d %s no CWE that maps to these lists." % (unmapped, "finding has" if unmapped == 1 else "findings have"), ""]
    return out


DEPTH_NOTES = {
    "quick": "**Quick review, not a full audit.** Skipped: the variant search, the independent check of high and "
             "critical findings, and every entry point beyond the top few per area.",
    "standard": "**Standard review.** Large projects are read in priority order; entry point coverage shows what "
                "was not reviewed.",
    "deep": "**Deep review.** Asks for every entry point, the variant search, the independent check of high and "
            "critical findings, and CodeQL when installed. Entry point coverage and Scanners show what ran.",
}


POC_OUTCOMES = {"failed-as-expected": "fails as expected, so the bug is real",
                "passed": "**passes, so this finding is doubtful**", "not-run": "not run"}


def poc_results(folder, fingerprints):
    """({fingerprint: result}, problems) from the agent's poc/results.json."""
    path, good, problems = os.path.join(folder, "results.json"), {}, []
    if not os.path.isfile(path):
        return good, problems
    rows = read_json(path)
    if not isinstance(rows, list):
        return good, ["poc/results.json is not a list"]
    for i, r in enumerate(rows):
        r = r if isinstance(r, dict) else {}
        test = r.get("test")
        if r.get("fingerprint") not in fingerprints:
            problem = "names no finding in this report"
        elif r.get("outcome") not in POC_OUTCOMES:
            problem = "outcome must be one of %s" % ", ".join(POC_OUTCOMES)
        elif r["outcome"] != "not-run" and not (
                isinstance(test, str) and re.fullmatch(r"[\w.-]+", test) and os.path.isfile(os.path.join(folder, test))):
            problem = "test must name a file in .security-audit/poc/"
        else:
            good[r["fingerprint"]] = r
            continue
        problems.append("poc/results.json[%d]: %s" % (i, problem))
    return good, problems


def poc_line(r):
    ran = r["outcome"] != "not-run"
    return "- PoC test: %s%s%s" % ("[`poc/%s`](poc/%s) " % (r["test"], r["test"]) if ran else "", POC_OUTCOMES[r["outcome"]],
                                   ". " + esc(redact(str(r["reason"]))[:300]) if r.get("reason") else "")


def render(project, findings_doc, recon, tools, notes, inv=None, pocs=None):
    fs = findings_doc.get("findings", [])
    out = ["# Security report", ""]
    c = commit(project)
    out.append("Project: `%s`%s  " % (os.path.basename(project.rstrip("/\\")), " at commit `%s`" % c if c else ""))
    out.append("Generated: %s by agent-audit" % findings_doc.get("generated_at", "?"))
    out.append("")
    if findings_doc.get("diff"):
        d = findings_doc["diff"]
        out.append("> **Diff review.** Only what changed since %s (`%s`, %d files) was reviewed. Problems that "
                   "were already there are not listed; this is not a clean bill of health for the project."
                   % (esc(d["base_ref"]), d["base"][:10], d["files"]))
        out.append("")
    if (recon or {}).get("depth") in DEPTH_NOTES and not scanner_only(findings_doc):  # no review to grade
        out += ["> " + DEPTH_NOTES[recon["depth"]], ""]
    from_workers = [f for f in fs if f.get("tier") == "worker"]
    if from_workers:
        out += ["> **Worker agents** wrote %d of these findings (model asked for: %s). The lead reviewed %d of them." % (
            len(from_workers), "`%s`" % recon["agents"]["worker_model"] if ((recon or {}).get("agents") or {}).get("worker_model")
            else "the session model", sum(1 for f in from_workers if f.get("lead_reviewed"))), ""]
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

    out += changes_section(findings_doc.get("changes"), fs)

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
            if f["severity"] in ("critical", "high"):
                out.append("- Independently verified: %s" % ("yes" if f.get("independently_verified") else "**no**"))
            if f["fingerprint"] in (pocs or {}):
                out.append(poc_line(pocs[f["fingerprint"]]))
            out.append("- Rule: `%s`%s" % (f["rule_id"], " (also: %s)" % ", ".join(f["merged_from"]) if f.get("merged_from") else ""))
            out.append("- Found by: %s%s%s" % (
                f.get("tool") or f["source"], ", pack %s" % f["pack"] if f.get("pack") else "",
                ", worker agent; reviewed by the lead: %s" % ("yes" if f.get("lead_reviewed") else "**no**")
                if f.get("tier") == "worker" else ""))
            if f.get("cvss"):
                c = f["cvss"]
                out.append("- CVSS v4.0: %.1f %s (`%s`)" % (c["score"], c["rating"], c["vector"]))
                if c.get("review"):
                    out.append("  - **Review:** %s" % esc(c["review"]))
                for metric, why in (c.get("justification") or {}).items():
                    out.append("  - %s: %s" % (metric, esc(why)))
            if f.get("cwe"):
                out.append("- CWE: %s" % ", ".join(f["cwe"]))
                if standards_line(f):
                    out.append("- Standards: %s" % standards_line(f))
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
    out += standards_section(fs)

    sups = findings_doc.get("suppressions", [])
    lowered = [f for f in fs if f.get("accepted_risk")]
    if accepted or sups or lowered:
        out += ["## Accepted risks", ""]
        if lowered:
            out += ["Still in the findings above, at a lower severity set by `accepted_risks` in audit.config.yml.", "",
                    "| Finding | Was | Now | Reason | Owner | Expires |", "|---|---|---|---|---|---|"]
            for f in lowered:
                a = f["accepted_risk"]
                out.append("| %s %s | %s | %s | %s | %s | %s |" % (
                    f["id"], esc(f["title"]), a["lowered_from"], f["severity"], esc(a["reason"]),
                    esc(a.get("owner") or "-"), a.get("expires") or "never"))
            out.append("")
        if accepted:
            out += ["Left out of the findings above by `suppress` or `accepted_risks` in audit.config.yml.", "",
                    "| Severity | Title | Location | Reason | Owner | Expires |", "|---|---|---|---|---|---|"]
            for a in accepted:
                out.append("| %s | %s | `%s%s` | %s | %s | %s |" % (
                    a.get("severity", "?"), esc(a["title"]), a["path"], ":%s" % a["line"] if a.get("line") else "",
                    esc(a["reason"].split(":", 1)[-1].strip()), esc(a.get("owner") or "-"), a.get("expires") or "never"))
            out.append("")
        problems = {"expired": "expired, the finding is reported again",
                    "unmatched": "matches no finding: fixed, or the code changed and the fingerprint or path moved",
                    "invalid": "not applied", "partial": "not applied"}
        for x in sups:
            if x.get("status") in problems:
                what = " ".join("%s=%s" % kv for kv in sorted(x["scope"].items())) if x.get("scope") else x.get("fingerprint")
                out.append("- `%s` #%d `%s` %s%s%s" % (
                    x.get("list", "suppress"), x["index"], what or "?", problems[x["status"]],
                    " (expired %s)" % x["expires"] if x["status"] == "expired" else "",
                    ": %s" % x["problem"] if x.get("problem") else ""))
        if any(x.get("status") in problems for x in sups):
            out.append("")

    if inv is not None:
        out += coverage_section(inv)
    out += ["## Scope and limits", ""]
    out.append(redact(notes.strip()) if notes.strip() else "_The agent did not write notes.md for this run._")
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
    recon = read_json(os.path.join(od, "recon.json"), {})
    try:
        cov, bad = read_json(os.path.join(od, "coverage.json")), False
    except ValueError:
        cov, bad = {}, True  # count nothing as reviewed
    inv = inventory(recon, with_worker_marks(cov, os.path.join(od, "candidates")))
    if inv is not None and bad:
        inv["problems"] = ["coverage.json is not valid JSON"]
    if inv is not None:
        write_json(os.path.join(od, "entry-points.json"), inv)
    try:
        pocs, problems = poc_results(os.path.join(od, "poc"), {f["fingerprint"] for f in doc.get("findings", [])})
    except ValueError:
        pocs, problems = {}, ["poc/results.json is not valid JSON"]
    for problem in problems:
        print("POC IGNORED %s" % problem, file=sys.stderr)
    text = render(project, doc, recon, read_json(os.path.join(od, "tools.json"), []),
                  read_text(os.path.join(od, "notes.md")), inv, pocs)
    path = os.path.join(od, "security-report.md")
    write_text(path, text)
    print("Wrote %s (%d findings)" % (path, len(doc.get("findings", []))))


if __name__ == "__main__":
    main()
