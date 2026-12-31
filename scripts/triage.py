#!/usr/bin/env python3
"""Phase 5: validate, fingerprint, merge, filter and rank candidate findings.

Usage: python triage.py [project_dir] [--strict]
Reads every .security-audit/candidates/*.json (each a JSON array of findings) and the
optional .security-audit/verdicts.json (agent review of earlier triage output:
[{"fingerprint": "...", "verdict": "false-positive|confirmed|adjust", "severity": "...",
"confidence": "...", "reason": "..."}], plus fixed|partially-fixed|moved for findings of the
previous run that are gone). Writes .security-audit/findings.json, with a `changes` block
comparing it to .security-audit/previous/findings.json when a previous run is archived.
A verdict that names no finding is reported on stderr; --strict exits 1 for those and for invalid candidates.
Config `suppress` entries (fingerprint, reason, optional owner and expires: YYYY-MM-DD) move
matching findings to an accepted-risks list until they expire. Config `accepted_risks` entries
(rule_id and/or path glob, reason, optional owner, expires and lower_to) do the same for a whole
class of findings; with lower_to the finding stays in the report at that lower severity.
"""
import argparse
import datetime
import fnmatch
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import cvss  # noqa: E402
from lib.common import (CONFIDENCES, SEVERITIES, configure_stdout, eprint, is_excluded,  # noqa: E402
                        load_config, out_dir, read_json, write_json)
from lib import diff  # noqa: E402
from lib.findings import (fingerprint, needs_lead_review, redact, redact_finding, redact_tree,  # noqa: E402
                          untrusted, validate, worker_settings)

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
        clean = redact_tree(data)
        if clean != data:  # an agent wrote a secret out in full; don't leave it on disk
            write_json(path, clean)
            data = clean
        worker = name.startswith("worker-")
        for key in ("findings", "candidates"):
            if isinstance(data, dict) and key in data:
                data = data[key]
        if not isinstance(data, list):
            invalid.append((name, "-", ["expected a JSON array of findings"]))
            continue
        for i, f in enumerate(data):
            if not isinstance(f, dict):
                invalid.append((name, i, ["not an object"]))
                continue
            f.pop("id", None)
            f.pop("fingerprint", None)
            f.pop("lead_reviewed", None)
            f.pop("tier", None)  # from the file name, so a worker can't pass its finding off as the lead's
            if f.get("source") == "agent" or worker:
                f["tier"] = "worker" if worker else "lead"
            errs = validate(f) or (cvss.problems(f["cvss"]) if "cvss" in f else [])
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
    if same_tool and a.get("tool") == "gitleaks" and la.get("symbol") != lb.get("symbol"):
        return False  # different secrets: a rotated key sat on the same line in another commit
    if same_tool and a["source"] == "scanner" and sa is not None and sb is not None:
        # one scanner, overlapping rules on the same lines; registry areas are unreliable
        return sa <= eb and sb <= ea
    if same_tool and a["rule_id"] != b["rule_id"]:
        return False  # one check script or reviewer, two rules: two distinct problems
    if a["area"] != b["area"]:
        return False
    if la.get("symbol") and la.get("symbol") == lb.get("symbol"):
        return True
    if a["area"] == "dependencies" and la.get("symbol") and lb.get("symbol"):
        return False  # neighbouring manifest lines are different packages
    if sa is None or sb is None:
        return False
    if same_tool:
        return sa <= eb and sb <= ea
    return sa <= eb + NEAR_LINES and sb <= ea + NEAR_LINES


def merge_into(primary, other):
    if rank(other) < rank(primary):
        primary["severity"] = min(primary["severity"], other["severity"], key=SEVERITIES.index)
        primary["confidence"] = min(primary["confidence"], other["confidence"], key=CONFIDENCES.index)
    if primary.get("tier") and other.get("tier") == "lead":
        primary["tier"] = "lead"  # the lead reported the same thing itself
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
    for key in ("impact", "reproduction", "fix", "cvss"):
        if not primary.get(key) and other.get(key):
            primary[key] = other[key]
    if other.get("evidence") and other["evidence"] not in (primary.get("evidence") or ""):
        primary["evidence"] = ((primary.get("evidence") or "") + "\n" + other["evidence"]).strip()
    if not primary["merged_from"]:
        del primary["merged_from"]


def triage(project, candidates, suppress, verdicts=None, today=None, info=None, accepted_risks=None, changes=None):
    """changes: recon.json "diff". Findings off the changed lines are dropped unless marked introduced."""
    for f in candidates:
        redact_finding(f)
        f.pop("independently_verified", None)  # only a verdict sets it
        f["fingerprint"] = fingerprint(f, project)
        if f.get("cvss"):  # the number is always computed here, never taken from the agent
            f["cvss"] = {k: v for k, v in f["cvss"].items() if k not in ("score", "rating", "review")}
            f["cvss"]["score"] = cvss.score(f["cvss"]["vector"])
            f["cvss"]["rating"] = cvss.rating(f["cvss"]["score"])

    # reasons end up in evidence and dropped, and a reviewer quoting the code may quote a secret
    verdicts = [dict(v, reason=redact(str(v.get("reason") or ""))) for v in (verdicts or [])
                if isinstance(v, dict) and v.get("fingerprint")]
    kept, dropped = [], []
    introduced = {f["fingerprint"] for f in candidates if f.get("introduced_by_change")}
    introduced |= {v["fingerprint"] for v in verdicts if v.get("verdict") == "introduced"}

    # false positives are removed per candidate, before merging, so a scanner false positive can't
    # take a real finding next to it down with it. Scanner and pack-script repeats of the same hit go
    # too; agent and live findings only go when their own fingerprint is named.
    fp_reason = {v["fingerprint"]: v.get("reason", "") for v in verdicts if v.get("verdict") == "false-positive"}
    refuted = {v["fingerprint"] for v in verdicts if v.get("verdict") == "false-positive" and v.get("independent") is True}
    named = [f for f in candidates if f["fingerprint"] in fp_reason]
    remaining = []
    for f in candidates:
        if f["fingerprint"] in fp_reason:
            continue
        twin = next((d for d in named if f["source"] in ("scanner", "pack-script") and (near(d, f) or near(f, d))), None)
        if twin:
            fp_reason.setdefault(f["fingerprint"], "same hit as %s: %s" % (twin["fingerprint"], fp_reason[twin["fingerprint"]]))
            named.append(f)
            continue
        remaining.append(f)
    seen = set()
    for f in named:
        if f["fingerprint"] not in seen:
            seen.add(f["fingerprint"])
            why = "rejected on verification" if f["fingerprint"] in refuted else "false positive"
            dropped.append(_drop(f, "%s: %s" % (why, fp_reason[f["fingerprint"]])))
    candidates = remaining

    # best first, so the strongest report of a problem becomes the primary
    candidates.sort(key=lambda f: (rank(f), 0 if f["source"] in ("live", "agent") else 1))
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

    # duplicate verdicts fold one group into another; other verdicts adjust a whole group
    def group_of(fp):
        return next((k for k in kept if fp in aliases[id(k)]), None)

    for v in verdicts:
        if v.get("verdict") != "duplicate":
            continue
        dup, target = group_of(v["fingerprint"]), group_of(v.get("of", ""))
        if dup is not None and target is not None and dup is not target:
            merge_into(target, dup)
            aliases[id(target)] |= aliases[id(dup)]
            kept.remove(dup)

    adjusting = [v for v in verdicts
                 if v.get("verdict") not in ("false-positive", "duplicate", "introduced") + FIX_VERDICTS]
    for f in kept:
        # file order, so a later check refines an earlier review; the finding's own verdicts go last,
        # so one aimed at a hit merged into it cannot override them
        for v in sorted(adjusting, key=lambda v: v["fingerprint"] == f["fingerprint"]):
            if v["fingerprint"] not in aliases[id(f)]:
                continue
            if v.get("severity") in SEVERITIES:
                f["severity"] = v["severity"]
            if v.get("confidence") in CONFIDENCES:
                f["confidence"] = v["confidence"]
            if v.get("independent") is True and v["fingerprint"] == f["fingerprint"]:  # a check of this finding
                f["independently_verified"] = True
            elif f.get("tier") == "worker" and v["fingerprint"] == f["fingerprint"]:
                f["lead_reviewed"] = True
            if v.get("reason"):
                f["evidence"] = ((f.get("evidence") or "") + "\nReview: " + v["reason"]).strip()

    rules, status = check_suppressions(suppress, today)
    scoped, scoped_status = check_suppressions(accepted_risks, today, scoped=True)
    final = []
    for f in kept:
        # only the group's own fingerprint suppresses it: a fingerprint merged into a bigger finding
        # must not hide the rest of the group, so that is flagged for attention instead
        hit = next((s for s in rules if s["fingerprint"] == f["fingerprint"]), None)
        for s in rules:
            if s is not hit and s["status"] == "active" and s["fingerprint"] in aliases[id(f)]:
                s.update(status="partial", problem="matches a merged part of %s (%s); suppress %s to accept "
                                                   "the whole finding" % (f["rule_id"], f["severity"], f["fingerprint"]))
        if hit:
            hit["matched"] = True
        else:
            hit = next((s for s in scoped if in_scope(s["scope"], f)), None)
            if hit:
                hit["matched"] = True
        if hit and hit["status"] == "active" and hit.get("lower_to"):
            if SEVERITIES.index(hit["lower_to"]) > SEVERITIES.index(f["severity"]):
                f["accepted_risk"] = {"reason": hit["reason"], "owner": hit.get("owner"),
                                      "expires": hit.get("expires"), "lowered_from": f["severity"]}
                f["severity"] = hit["lower_to"]
            final.append(f)
        elif hit and hit["status"] == "active":
            d = _drop(f, "accepted risk: %s" % hit["reason"])
            d.update(kind="accepted", severity=f["severity"], confidence=f["confidence"],
                     owner=hit.get("owner"), expires=hit.get("expires"))
            dropped.append(d)
        elif changes and not (aliases[id(f)] & introduced or any(diff.touches(changes, x) for x in f["locations"])):
            dropped.append(_drop(f, "outside the diff"))
        elif f["confidence"] == "suspected" and f["severity"] == "low":
            dropped.append(_drop(f, "suspected low"))
        else:
            final.append(f)

    final.sort(key=lambda f: (rank(f), f["locations"][0]["path"], f["locations"][0].get("start_line") or 0))
    for i, f in enumerate(final, 1):
        f["id"] = "AA-%03d" % i
        flag_cvss_gap(f)
    for s in rules + scoped:
        if s["status"] == "active" and not s.pop("matched", False) and not changes:  # a diff run sees little
            s["status"] = "unmatched"
        s.pop("matched", None)
    if info is not None:
        info["suppressions"] = status + rules + scoped_status + scoped
    return final, dropped


def flag_cvss_gap(f):
    """Ask for a second look when the CVSS score and the severity word are two or more bands apart."""
    c = f.get("cvss")
    if c and cvss.band_gap(c["score"], f["severity"]) >= 2:
        c["review"] = "CVSS %.1f is %s but the severity is %s; check the vector or the severity" % (
            c["score"], c["rating"], f["severity"])


def in_scope(scope, f):
    """True when the finding's rule matches scope.rule_id and every location is under scope.path."""
    if scope.get("rule_id") and not fnmatch.fnmatchcase(f["rule_id"], scope["rule_id"]):
        return False
    return not scope.get("path") or all(is_excluded(loc["path"], [scope["path"]]) for loc in f["locations"])


def check_suppressions(suppress, today=None, scoped=False):
    """Split config suppress (or, with scoped, accepted_risks) entries into usable rules and invalid ones.

    active: applies. expired: past its date, finding shows again. invalid: no fingerprint (no rule_id
    or path when scoped) or reason, or a bad date or lower_to. Reasons and owners are redacted before
    they reach any output.
    """
    today = today or datetime.date.today()
    name = "accepted_risks" if scoped else "suppress"
    rules, bad = [], []
    for i, s in enumerate(suppress or []):
        if not isinstance(s, dict):
            bad.append({"index": i, "list": name, "status": "invalid", "problem": "not a mapping"})
            continue
        entry = {"index": i, "list": name, "reason": redact(str(s.get("reason") or "").strip())}
        if s.get("owner"):
            entry["owner"] = redact(str(s["owner"]))
        problem = None
        if scoped:
            entry["scope"] = {k: str(s[k]).strip() for k in ("rule_id", "path") if s.get(k)}
            if not entry["scope"]:
                problem = "no scope; name a rule_id or a path"
            elif s.get("lower_to") and s["lower_to"] not in SEVERITIES:
                problem = "lower_to must be one of %s" % ", ".join(SEVERITIES)
            elif s.get("lower_to"):
                entry["lower_to"] = s["lower_to"]
        else:
            entry["fingerprint"] = str(s.get("fingerprint") or "").strip()
            problem = None if entry["fingerprint"] else "no fingerprint"
        if not problem and not entry["reason"]:
            problem = "no reason; say why this risk is accepted"
        expires = None
        if s.get("expires"):
            entry["expires"] = str(s["expires"])
            try:
                expires = datetime.date.fromisoformat(entry["expires"])
            except ValueError:
                problem = problem or "expires must be YYYY-MM-DD"
        if problem:
            entry.update(status="invalid", problem=problem)
            bad.append(entry)
        else:
            entry["status"] = "expired" if expires and expires < today else "active"
            rules.append(entry)
    return rules, bad


FIX_VERDICTS = ("fixed", "partially-fixed", "moved")


def compare(previous, final, seen, verdicts):
    """Label this run against the archived previous run, by fingerprint.

    new: reported now, not before. persisting: reported both times. fixed: reported before and found by
    nothing this run (a fingerprint that is now merged, dropped or accepted is not counted as fixed).
    Each fixed entry carries the agent's fix check from verdicts.json, if any. None without a previous run."""
    if not isinstance(previous, dict):
        return None
    prev = {f["fingerprint"]: f for f in previous.get("findings") or [] if f.get("fingerprint")}
    checks = {v["fingerprint"]: v for v in verdicts or []
              if isinstance(v, dict) and v.get("verdict") in FIX_VERDICTS and v.get("fingerprint")}
    fixed = []
    for fp, f in prev.items():
        if fp in seen:
            continue
        loc = (f.get("locations") or [{}])[0]
        entry = {"fingerprint": fp, "previous_id": f.get("id"), "rule_id": f.get("rule_id"), "title": f.get("title"),
                 "severity": f.get("severity"), "path": loc.get("path"), "line": loc.get("start_line"),
                 "check": None}
        if fp in checks:
            entry["check"] = checks[fp]["verdict"]
            entry["reason"] = redact(str(checks[fp].get("reason") or ""))
        fixed.append(entry)
    return {"previous_generated_at": previous.get("generated_at"),
            "new": [f["fingerprint"] for f in final if f["fingerprint"] not in prev],
            "persisting": [f["fingerprint"] for f in final if f["fingerprint"] in prev],
            "fixed": fixed}


def known_fingerprints(doc):
    """Every fingerprint a findings.json has seen, including ones since merged, dropped or gone."""
    if not isinstance(doc, dict):
        return set()
    known = {fp for fp in doc.get("fingerprints") or [] if isinstance(fp, str)}
    for key in ("findings", "accepted", "dropped"):
        known |= {f.get("fingerprint") for f in doc.get(key) or [] if isinstance(f, dict)}
    return known - {None}


def verdict_problems(verdicts, known):
    """[(index, problem)] for verdicts that cannot apply because they name nothing in this or the previous run."""
    if not isinstance(verdicts, list):
        return [("-", "verdicts.json must be a list")]
    problems = []
    for i, v in enumerate(verdicts):
        if not isinstance(v, dict):
            problems.append((i, "not an object"))
            continue
        for key in ("fingerprint", "of") if v.get("verdict") == "duplicate" else ("fingerprint",):
            if not v.get(key):
                problems.append((i, "no `%s`" % key))
            elif str(v[key]) not in known:
                problems.append((i, "`%s` %s matches no finding" % (key, untrusted(v[key]))))
    return problems


def _drop(f, reason):
    loc = f["locations"][0]
    return {"fingerprint": f["fingerprint"], "rule_id": f["rule_id"], "title": f["title"],
            "path": loc["path"], "line": loc.get("start_line"), "reason": reason}


def ordered(f):
    keys = ["id", "fingerprint", "rule_id", "title", "severity", "confidence", "area", "pack", "source",
            "tool", "cwe", "locations", "description", "impact", "reproduction", "fix", "evidence",
            "references", "cvss", "merged_from", "accepted_risk", "independently_verified", "tier", "lead_reviewed"]
    return {k: f[k] for k in keys if k in f}


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--strict", action="store_true", help="exit 1 if a candidate is invalid or a verdict names no finding")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    od = out_dir(project)
    cfg = load_config(project)
    candidates, invalid = load_candidates(os.path.join(od, "candidates"))
    for name, idx, errs in invalid:
        eprint("INVALID %s[%s]: %s" % (name, idx, "; ".join(errs[:4])))
    verdicts = read_json(os.path.join(od, "verdicts.json"), [])
    info = {}
    recon = read_json(os.path.join(od, "recon.json")) or {}
    changes = recon.get("diff")
    final, dropped = triage(project, candidates, cfg.get("suppress") or [], verdicts, info=info,
                            accepted_risks=cfg.get("accepted_risks") or [], changes=changes)
    accepted = [d for d in dropped if d.get("kind") == "accepted"]
    dropped = [d for d in dropped if d.get("kind") != "accepted"]
    sup = info["suppressions"]

    counts = {s: {c: 0 for c in CONFIDENCES} for s in SEVERITIES}
    for f in final:
        counts[f["severity"]][f["confidence"]] += 1
    out = {
        "tool": "agent-audit",
        "schema": "schema/finding.json",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "project": project,
        "inputs": sorted(os.path.basename(x) for x in glob.glob(os.path.join(od, "candidates", "*.json"))),
        "summary": {"total": len(final), "by_severity": counts, "dropped": len(dropped),
                    "accepted": len(accepted), "invalid_candidates": len(invalid)},
        "findings": [ordered(f) for f in final],
        "accepted": accepted,
        "suppressions": sup,
        "dropped": dropped,
    }
    if changes:
        out["diff"] = {"base": changes["base"], "base_ref": changes["base_ref"], "files": len(changes["files"])}
    previous = read_json(os.path.join(od, "previous", "findings.json"), None)
    if changes or (previous or {}).get("diff"):
        previous = None  # a diff run covers part of the project: nothing outside it was "fixed"
    changes = compare(previous, final, {f["fingerprint"] for f in candidates}, verdicts)
    if changes is not None:
        out["changes"] = changes
    # same run, earlier triage: a verdict on a candidate that has since gone is old, not a typo
    seen = {f["fingerprint"] for f in candidates} | known_fingerprints(read_json(os.path.join(od, "findings.json"), None))
    out["fingerprints"] = sorted(seen)
    unmatched = verdict_problems(verdicts, seen | known_fingerprints(read_json(os.path.join(od, "previous", "findings.json"), None)))
    write_json(os.path.join(od, "findings.json"), out)

    print("%d findings (%d accepted risks, %d dropped, %d invalid candidates)" % (
        len(final), len(accepted), len(dropped), len(invalid)))
    for s in sup:
        if s["status"] != "active":
            eprint("SUPPRESSION %s #%d %s: %s" % (s["status"].upper(), s["index"], s.get("fingerprint", ""),
                                                  s.get("problem") or ("expired %s" % s["expires"] if s["status"] == "expired"
                                                                       else "matches no finding; fixed, or the code changed")))
    if changes is not None:
        print("Since the previous run: %d new, %d still present, %d no longer found" % (
            len(changes["new"]), len(changes["persisting"]), len(changes["fixed"])))
        for x in changes["fixed"]:
            if not x["check"]:
                print("FIX CHECK needed: %s %s %s  [%s%s]" % (x["fingerprint"], x["severity"], untrusted(x["title"], 60),
                                                              x["path"], ":%s" % x["line"] if x.get("line") else ""))
    for f in final:
        loc = f["locations"][0]
        print("  %s %-8s %-9s %s  [%s%s]" % (f["id"], f["severity"], f["confidence"], untrusted(f["title"]),
                                             loc["path"], ":%s" % loc["start_line"] if loc.get("start_line") else ""))
    for f in final if recon.get("depth") != "quick" else ():  # quick runs skip the verification pass
        if f["severity"] in SEVERITIES[:2] and not f.get("independently_verified"):
            print("VERIFY: %s %s %s is %s and has no independent check" % (f["id"], f["fingerprint"],
                                                                        untrusted(f["title"], 60), f["severity"]))
    review = worker_settings(cfg)[0]["review"]
    for f in final:
        if needs_lead_review(f, review):
            print("LEAD REVIEW: %s %s %s came from a worker; read the code and give it a verdict" % (
                f["id"], f["fingerprint"], untrusted(f["title"], 60)))
    for idx, problem in unmatched:
        eprint("VERDICT IGNORED verdicts.json[%s]: %s" % (idx, problem))
    if invalid:
        print("Fix the INVALID candidates listed on stderr and re-run triage.")
    if unmatched:
        print("%d verdict problems, listed on stderr. Correct the fingerprints and re-run triage." % len(unmatched))
    if args.strict and (invalid or unmatched):
        sys.exit(1)


if __name__ == "__main__":
    main()
