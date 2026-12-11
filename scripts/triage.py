#!/usr/bin/env python3
"""Phase 5: validate, fingerprint, merge, filter and rank candidate findings.

Usage: python triage.py [project_dir] [--strict]
Reads every .security-audit/candidates/*.json (each a JSON array of findings) and the
optional .security-audit/verdicts.json (agent review of earlier triage output:
[{"fingerprint": "...", "verdict": "false-positive|confirmed|adjust", "severity": "...",
"confidence": "...", "reason": "..."}]). Writes .security-audit/findings.json.
"""
import argparse
import datetime
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.common import (CONFIDENCES, SEVERITIES, configure_stdout, eprint, load_config,  # noqa: E402
                        out_dir, read_json, write_json)
from lib.findings import fingerprint, redact_finding, validate  # noqa: E402

NEAR_LINES = 3


def load_candidates(cand_dir):
    found, invalid = [], []
    for path in sorted(glob.glob(os.path.join(cand_dir, "*.json"))):
        name = os.path.basename(path)
        try:
            with open(path, encoding="utf-8-sig") as fh:  # agents on Windows may write a BOM
                data = json.load(fh)
        except ValueError as exc:
            invalid.append((name, "-", ["not valid JSON: %s" % exc]))
            continue
        if isinstance(data, dict) and "findings" in data:
            data = data["findings"]
        if not isinstance(data, list):
            invalid.append((name, "-", ["expected a JSON array of findings"]))
            continue
        for i, f in enumerate(data):
            if not isinstance(f, dict):
                invalid.append((name, i, ["not an object"]))
                continue
            f.pop("id", None)
            f.pop("fingerprint", None)
            errs = validate(f)
            if errs:
                invalid.append((name, i, errs))
                continue
            for loc in f["locations"]:
                loc["path"] = loc["path"].replace("\\", "/")
                while loc["path"].startswith("./"):
                    loc["path"] = loc["path"][2:]
            found.append(f)
    return found, invalid


def rank(f):
    return (SEVERITIES.index(f["severity"]), CONFIDENCES.index(f["confidence"]))


def _lines(f):
    loc = f["locations"][0]
    start = loc.get("start_line")
    return (start, loc.get("end_line") or start) if start else (None, None)


def near(a, b):
    """Same place, same kind of problem, reported by different checks."""
    la, lb = a["locations"][0], b["locations"][0]
    if la["path"] != lb["path"]:
        return False
    (sa, ea), (sb, eb) = _lines(a), _lines(b)
    same_tool = a.get("tool") == b.get("tool") and a.get("source") == b.get("source")
    if same_tool and a["source"] == "scanner" and sa is not None and sb is not None:
        # one scanner, overlapping rules on the same lines; registry areas are unreliable
        return sa <= eb and sb <= ea
    if same_tool and a["rule_id"] != b["rule_id"]:
        return False  # one check script or reviewer, two rules: two distinct problems
    if a["area"] != b["area"]:
        return False
    if la.get("symbol") and la.get("symbol") == lb.get("symbol"):
        return True
    if sa is None or sb is None:
        return False
    if same_tool:
        return sa <= eb and sb <= ea
    return sa <= eb + NEAR_LINES and sb <= ea + NEAR_LINES


def merge_into(primary, other):
    if rank(other) < rank(primary):
        primary["severity"] = min(primary["severity"], other["severity"], key=SEVERITIES.index)
        primary["confidence"] = min(primary["confidence"], other["confidence"], key=CONFIDENCES.index)
    merged = primary.setdefault("merged_from", [])
    for rid in [other["rule_id"]] + other.get("merged_from", []):
        if rid != primary["rule_id"] and rid not in merged:
            merged.append(rid)
    for key in ("cwe", "references"):
        if other.get(key):
            vals = primary.setdefault(key, [])
            for v in other[key]:
                if v not in vals:
                    vals.append(v)
    for key in ("impact", "reproduction", "fix"):
        if not primary.get(key) and other.get(key):
            primary[key] = other[key]
    if other.get("evidence") and other["evidence"] not in (primary.get("evidence") or ""):
        primary["evidence"] = ((primary.get("evidence") or "") + "\n" + other["evidence"]).strip()
    if not primary["merged_from"]:
        del primary["merged_from"]


def triage(project, candidates, suppress, verdicts=None):
    for f in candidates:
        redact_finding(f)
        f["fingerprint"] = fingerprint(f, project)

    # best first, so the strongest report of a problem becomes the primary
    candidates.sort(key=lambda f: (rank(f), 0 if f["source"] in ("live", "agent") else 1))
    kept, dropped = [], []
    by_fp = {}
    aliases = {}
    for f in candidates:
        if f["fingerprint"] in by_fp:
            merge_into(by_fp[f["fingerprint"]], f)
            continue
        target = next((k for k in kept if near(k, f)), None)
        if target:
            merge_into(target, f)
            by_fp[f["fingerprint"]] = target
            aliases[id(target)].add(f["fingerprint"])
            continue
        by_fp[f["fingerprint"]] = f
        aliases[id(f)] = {f["fingerprint"]}
        kept.append(f)

    # agent verdicts on earlier triage output, keyed by any fingerprint in a merged group
    verdict_by_fp = {v.get("fingerprint"): v for v in (verdicts or []) if isinstance(v, dict)}
    reviewed = []
    for f in kept:
        v = next((verdict_by_fp[a] for a in sorted(aliases[id(f)]) if a in verdict_by_fp), None)
        if v and v.get("verdict") == "false-positive":
            dropped.append(_drop(f, "false positive: %s" % v.get("reason", "")))
            continue
        if v:
            if v.get("severity") in SEVERITIES:
                f["severity"] = v["severity"]
            if v.get("confidence") in CONFIDENCES:
                f["confidence"] = v["confidence"]
            if v.get("reason"):
                f["evidence"] = ((f.get("evidence") or "") + "\nReview: " + v["reason"]).strip()
        reviewed.append(f)
    kept = reviewed

    suppressed = {s.get("fingerprint"): s.get("reason", "") for s in suppress if isinstance(s, dict)}
    final = []
    for f in kept:
        if f["fingerprint"] in suppressed:
            dropped.append(_drop(f, "suppressed: %s" % suppressed[f["fingerprint"]]))
        elif f["confidence"] == "suspected" and f["severity"] == "low":
            dropped.append(_drop(f, "suspected low"))
        else:
            final.append(f)

    final.sort(key=lambda f: (rank(f), f["locations"][0]["path"], f["locations"][0].get("start_line") or 0))
    for i, f in enumerate(final, 1):
        f["id"] = "AA-%03d" % i
    return final, dropped


def _drop(f, reason):
    loc = f["locations"][0]
    return {"fingerprint": f["fingerprint"], "rule_id": f["rule_id"], "title": f["title"],
            "path": loc["path"], "line": loc.get("start_line"), "reason": reason}


def ordered(f):
    keys = ["id", "fingerprint", "rule_id", "title", "severity", "confidence", "area", "pack", "source",
            "tool", "cwe", "locations", "description", "impact", "reproduction", "fix", "evidence",
            "references", "merged_from"]
    return {k: f[k] for k in keys if k in f}


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any candidate is invalid")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    od = out_dir(project)
    cfg = load_config(project)
    candidates, invalid = load_candidates(os.path.join(od, "candidates"))
    for name, idx, errs in invalid:
        eprint("INVALID %s[%s]: %s" % (name, idx, "; ".join(errs[:4])))
    verdicts = read_json(os.path.join(od, "verdicts.json"), [])
    final, dropped = triage(project, candidates, cfg.get("suppress") or [], verdicts)

    counts = {s: {c: 0 for c in CONFIDENCES} for s in SEVERITIES}
    for f in final:
        counts[f["severity"]][f["confidence"]] += 1
    out = {
        "tool": "agent-audit",
        "schema": "schema/finding.json",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "project": project,
        "summary": {"total": len(final), "by_severity": counts, "dropped": len(dropped),
                    "invalid_candidates": len(invalid)},
        "findings": [ordered(f) for f in final],
        "dropped": dropped,
    }
    write_json(os.path.join(od, "findings.json"), out)

    print("%d findings (%d dropped, %d invalid candidates)" % (len(final), len(dropped), len(invalid)))
    for f in final:
        loc = f["locations"][0]
        print("  %s %-8s %-9s %s  [%s%s]" % (f["id"], f["severity"], f["confidence"], f["title"][:70],
                                             loc["path"], ":%s" % loc["start_line"] if loc.get("start_line") else ""))
    if invalid:
        print("Fix the INVALID candidates listed on stderr and re-run triage.")
        if args.strict:
            sys.exit(1)


if __name__ == "__main__":
    main()
