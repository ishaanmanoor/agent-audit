#!/usr/bin/env python3
"""Score an audit's findings.json against a fixture answer key.

Usage: python eval_fixture.py <findings.json> <tests/expected/<fixture>.json> [--strict] [--json | --score]

Default: exit 0 when every required planted bug is found and no decoy is flagged; severity
and confidence calibration is reported but does not fail the run.
--strict: also fail when a found bug is rated outside its fair severity band or below its
minimum confidence. Optional (judgment-call) items never fail a run.

Answer key items: {"id", "path", "lines": [lo, hi], "area": [...], "min_severity", "max_severity",
"min_confidence", "optional"}. max_severity defaults to one level above min_severity, so rating
everything critical is marked over-rated instead of rewarded.
"""
import argparse
import json
import sys

SEV = ["low", "medium", "high", "critical"]
CONF = ["suspected", "likely", "confirmed"]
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


def band(item):
    lo = SEV.index(item.get("min_severity", "low"))
    hi = SEV.index(item["max_severity"]) if item.get("max_severity") else min(lo + 1, len(SEV) - 1)
    return lo, hi


def evaluate(findings, expected):
    found, missed, under, over, unsure, decoys = [], [], [], [], [], []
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
        lo, hi = band(item)
        sev = SEV.index(best["severity"])
        if sev < lo:
            under.append(dict(entry, expected="%s-%s" % (SEV[lo], SEV[hi])))
        elif sev > hi:
            over.append(dict(entry, expected="%s-%s" % (SEV[lo], SEV[hi])))
        if item.get("min_confidence") and CONF.index(best["confidence"]) < CONF.index(item["min_confidence"]):
            unsure.append(dict(entry, expected=item["min_confidence"]))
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
    res = {"planted": len([i for i in expected["must_find"] if not i.get("optional")]), "found": found,
           "missed": missed, "under_rated": under, "over_rated": over, "under_confident": unsure,
           "decoys_flagged": decoys, "other_findings": extra}
    res["score"] = score(res, expected)
    return res


def score(res, expected):
    """Compact numbers for comparing agents and releases. Calibration counts required items only."""
    req = [f for f in res["found"] if not f["optional"]]
    req_ids = {f["id"] for f in req}

    def n(key):
        return len([e for e in res[key] if e["id"] in req_ids])

    decoys = len({d["decoy"] for d in res["decoys_flagged"]})
    calibrated = len([f for f in req if not any(f["id"] == e["id"] for k in ("under_rated", "over_rated", "under_confident")
                                                for e in res[k])])
    passed = not res["missed"] and not decoys
    return {
        "fixture": expected.get("fixture"),
        "required_found": len(req), "required": res["planted"],
        "optional_found": len(res["found"]) - len(req),
        "decoys_flagged": decoys, "decoys": len(expected.get("must_not_flag", [])),
        "under_rated": n("under_rated"), "over_rated": n("over_rated"), "under_confident": n("under_confident"),
        "calibrated": calibrated,
        "passed": passed,
        "passed_strict": passed and calibrated == len(req),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("findings")
    ap.add_argument("expected")
    ap.add_argument("--strict", action="store_true", help="fail on severity or confidence outside the answer key")
    out = ap.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="full result as JSON")
    out.add_argument("--score", action="store_true", help="one line of JSON with the score only")
    args = ap.parse_args()
    with open(args.findings, encoding="utf-8-sig") as fh:
        doc = json.load(fh)
    with open(args.expected, encoding="utf-8") as fh:
        expected = json.load(fh)
    res = evaluate(doc.get("findings", doc) if isinstance(doc, dict) else doc, expected)
    sc = res["score"]
    if args.json:
        print(json.dumps(res, indent=2))
    elif args.score:
        print(json.dumps(sc, sort_keys=True))
    else:
        opt = sc["optional_found"]
        print("Planted bugs found: %d/%d%s" % (sc["required_found"], sc["required"], " (+%d optional)" % opt if opt else ""))
        for f in res["found"]:
            print("  ok     %-28s %s %s/%s" % (f["id"], f["finding"], f["severity"], f["confidence"]))
        for m in res["missed"]:
            print("  MISSED %-28s %s" % (m["id"], ("(nearby: %s)" % ", ".join(m["near"])) if m["near"] else ""))
        for key, label in (("under_rated", "LOW SEVERITY"), ("over_rated", "HIGH SEVERITY")):
            for w in res[key]:
                print("  %s %s rated %s, fair range %s" % (label, w["id"], w["severity"], w["expected"]))
        for w in res["under_confident"]:
            print("  LOW CONFIDENCE %s rated %s, expected at least %s" % (w["id"], w["confidence"], w["expected"]))
        print("Decoys flagged: %d" % len(res["decoys_flagged"]))
        for d in res["decoys_flagged"]:
            print("  FALSE POSITIVE on %s: %s %s" % (d["decoy"], d["finding"], d["title"]))
        print("Calibrated: %d/%d required findings within severity and confidence" % (sc["calibrated"], sc["required_found"]))
        print("Other findings (review by hand): %d" % len(res["other_findings"]))
        for o in res["other_findings"]:
            print("  %s %s/%s %s [%s]" % (o["id"], o["severity"], o["confidence"], o["title"][:70], o["at"]))
    sys.exit(0 if (sc["passed_strict"] if args.strict else sc["passed"]) else 1)


if __name__ == "__main__":
    main()
