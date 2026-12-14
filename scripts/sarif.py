#!/usr/bin/env python3
"""Export findings.json as SARIF 2.1.0 for GitHub code scanning and other SARIF tools.

Usage: python sarif.py [project_dir] [--out FILE] [--max-severity LEVEL]
Writes .security-audit/findings.sarif by default. Messages are re-redacted and code snippets,
evidence and reproduction steps are left out, so the file holds no secrets or exploit details.
Findings with no file location (live probes against URLs) are left out and counted.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.common import SEVERITIES, TOOLKIT_ROOT, configure_stdout, out_dir, read_json, write_text  # noqa: E402
from lib.findings import redact  # noqa: E402
from lib import standards  # noqa: E402

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub maps security-severity to its own levels: >= 9 critical, >= 7 high, >= 4 medium, else low
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def security_severity(f):
    """The computed CVSS v4 score when the finding has a vector, else a fixed value for its severity word."""
    c = f.get("cvss")
    return "%.1f" % c["score"] if isinstance(c, dict) and isinstance(c.get("score"), (int, float)) else SECURITY_SEVERITY[f["severity"]]


def version():
    meta = read_json(os.path.join(TOOLKIT_ROOT, ".claude-plugin", "plugin.json"), {})
    return meta.get("version", "0.0.0")


def file_locations(f):
    out = []
    for loc in f["locations"]:
        path = loc["path"].replace("\\", "/")
        if path.startswith("url:") or "://" in path or path.startswith("/") or ".." in path.split("/"):
            continue
        phys = {"artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"}}
        if loc.get("start_line"):
            region = {"startLine": loc["start_line"]}
            if loc.get("end_line") and loc["end_line"] >= loc["start_line"]:
                region["endLine"] = loc["end_line"]
            phys["region"] = region
        out.append({"physicalLocation": phys})
    return out


def text(f):
    parts = [f["description"]]
    if f.get("impact"):
        parts.append("Impact: " + f["impact"])
    if f.get("fix"):
        parts.append("Fix: " + f["fix"])
    return redact("\n\n".join(parts))


def build(doc, max_severity="critical"):
    allowed = SEVERITIES[SEVERITIES.index(max_severity):]
    rules, index, results, rule_severity = [], {}, [], {}
    skipped = {"no_file_location": 0, "above_max_severity": 0}
    for f in doc.get("findings", []):
        if f["severity"] not in allowed:
            skipped["above_max_severity"] += 1
            continue
        locs = file_locations(f)
        if not locs:
            skipped["no_file_location"] += 1
            continue
        rid = f["rule_id"]
        if rid not in index:
            index[rid] = len(rules)
            rule_severity[rid] = f["severity"]
            tags = (["security", f["area"]] + ["external/cwe/" + c.lower() for c in f.get("cwe", [])]
                    + standards.tags(f.get("cwe")))
            rules.append({
                "id": rid,
                "name": rid,
                "shortDescription": {"text": redact(f["title"])},
                "defaultConfiguration": {"level": LEVEL[f["severity"]]},
                "properties": {"tags": tags, "security-severity": security_severity(f)},
            })
        else:
            # a rule's security-severity is its worst finding
            r = rules[index[rid]]
            if float(security_severity(f)) > float(r["properties"]["security-severity"]):
                r["properties"]["security-severity"] = security_severity(f)
            if SEVERITIES.index(f["severity"]) < SEVERITIES.index(rule_severity[rid]):
                rule_severity[rid] = f["severity"]
                r["defaultConfiguration"]["level"] = LEVEL[f["severity"]]
        results.append({
            "ruleId": rid,
            "ruleIndex": index[rid],
            "level": LEVEL[f["severity"]],
            "message": {"text": redact("%s (%s, %s)\n\n%s" % (f["title"], f["severity"], f["confidence"], text(f)))},
            "locations": locs[:1],
            "relatedLocations": [dict(l, id=i) for i, l in enumerate(locs[1:], 1)] or None,
            "partialFingerprints": {"agentAuditFingerprint/v1": f["fingerprint"]},
            "properties": {"id": f.get("id"), "severity": f["severity"], "confidence": f["confidence"],
                           "area": f["area"], "source": f["source"]},
        })
        if results[-1]["relatedLocations"] is None:
            del results[-1]["relatedLocations"]
    sarif = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "agent-audit", "version": version(),
                                "informationUri": "https://github.com/ishaanmanoor/agent-audit", "rules": rules}},
            "automationDetails": {"id": "agent-audit/"},
            "results": results,
        }],
    }
    return sarif, skipped


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--out", help="output path (default .security-audit/findings.sarif)")
    ap.add_argument("--max-severity", choices=SEVERITIES, default="critical",
                    help="leave out findings above this level, e.g. high for a public repo")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    doc = read_json(os.path.join(out_dir(project), "findings.json"))
    if doc is None:
        print("No findings.json. Run triage.py first.", file=sys.stderr)
        sys.exit(2)
    sarif, skipped = build(doc, args.max_severity)
    path = args.out or os.path.join(out_dir(project), "findings.sarif")
    write_text(path, json.dumps(sarif, indent=2) + "\n")
    notes = ["%d %s" % (n, k.replace("_", " ")) for k, n in skipped.items() if n]
    print("Wrote %s (%d results%s)" % (path, len(sarif["runs"][0]["results"]),
                                       ", left out: " + ", ".join(notes) if notes else ""))


if __name__ == "__main__":
    main()
