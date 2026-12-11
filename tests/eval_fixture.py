#!/usr/bin/env python3
"""Score an audit's findings.json against a fixture answer key.

Usage: python eval_fixture.py <findings.json> <tests/expected/<fixture>.json> [--json]
Exit 0 when every planted bug is found and no decoy is flagged.
"""
import argparse
import json
import sys

SEV = ["low", "medium", "high", "critical"]
SLACK = 3


def lines_of(loc):
    s = loc.get("start_line")
    return (s, loc.get("end_line") or s) if s else (None, None)


def distance(finding, item):
    """Lines between the finding and the planted range (0 when they overlap)."""
    lo, hi = item["lines"]
    best = None
    for loc in finding["locations"]:
        s, e = lines_of(loc)
        if s is None or loc["path"].replace("\\", "/") != item["path"]:
            continue
        d = max(0, lo - e, s - hi)
        best = d if best is None else min(best, d)
    return best if best is not None else 10 ** 6


def hits(finding, item, slack):
    lo, hi = item["lines"]
    for loc in finding["locations"]:
        if loc["path"].replace("\\", "/") != item["path"]:
            continue
        s, e = lines_of(loc)
        if s is None:
            continue
        if s <= hi + slack and e >= lo - slack:
            return True
    return False


def evaluate(findings, expected):
    found, missed, weak, decoys = [], [], [], []
    used, assigned = set(), set()
    for item in expected["must_find"]:
        match = [f for f in findings if hits(f, item, SLACK)]
        good = [f for f in match if not item.get("area") or f["area"] in item["area"]]
        if not good:
            if not item.get("optional"):
                missed.append({"id": item["id"], "near": [f["id"] + " " + f["area"] for f in match]})
            continue
        # one finding per planted bug where possible: unclaimed first, then closest, then most severe
        best = min(good, key=lambda f: (f["id"] in assigned, distance(f, item), -SEV.index(f["severity"])))
        assigned.add(best["id"])
        used.update(f["id"] for f in good)  # any match to a planted bug is not a decoy
        entry = {"id": item["id"], "finding": best["id"], "severity": best["severity"], "confidence": best["confidence"],
                 "optional": bool(item.get("optional"))}
        if SEV.index(best["severity"]) < SEV.index(item.get("min_severity", "low")):
            weak.append(entry)
        found.append(entry)
    for item in expected.get("must_not_flag", []):
        for f in findings:
            if f["id"] in used:
                continue
            for loc in f["locations"]:
                s, _ = lines_of(loc)
                if loc["path"].replace("\\", "/") == item["path"] and s is not None and item["lines"][0] <= s <= item["lines"][1]:
                    decoys.append({"decoy": item["id"], "finding": f["id"], "title": f["title"]})
    extra = [{"id": f["id"], "severity": f["severity"], "confidence": f["confidence"], "title": f["title"],
              "at": "%s:%s" % (f["locations"][0]["path"], f["locations"][0].get("start_line", ""))}
             for f in findings if f["id"] not in used and not any(d["finding"] == f["id"] for d in decoys)]
    return {"planted": len([i for i in expected["must_find"] if not i.get("optional")]), "found": found, "missed": missed, "under_rated": weak,
            "decoys_flagged": decoys, "other_findings": extra}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("findings")
    ap.add_argument("expected")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    with open(args.findings, encoding="utf-8") as fh:
        doc = json.load(fh)
    with open(args.expected, encoding="utf-8") as fh:
        expected = json.load(fh)
    res = evaluate(doc.get("findings", doc), expected)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        req = [f for f in res["found"] if not f.get("optional")]
        opt = len(res["found"]) - len(req)
        print("Planted bugs found: %d/%d%s" % (len(req), res["planted"], " (+%d optional)" % opt if opt else ""))
        for f in res["found"]:
            print("  ok     %-28s %s %s/%s" % (f["id"], f["finding"], f["severity"], f["confidence"]))
        for m in res["missed"]:
            print("  MISSED %-28s %s" % (m["id"], ("(nearby: %s)" % ", ".join(m["near"])) if m["near"] else ""))
        for w in res["under_rated"]:
            print("  LOW SEVERITY %s rated %s" % (w["id"], w["severity"]))
        print("Decoys flagged: %d" % len(res["decoys_flagged"]))
        for d in res["decoys_flagged"]:
            print("  FALSE POSITIVE on %s: %s %s" % (d["decoy"], d["finding"], d["title"]))
        print("Other findings (review by hand): %d" % len(res["other_findings"]))
        for o in res["other_findings"]:
            print("  %s %s/%s %s [%s]" % (o["id"], o["severity"], o["confidence"], o["title"][:70], o["at"]))
    ok = not res["missed"] and not res["decoys_flagged"]
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
