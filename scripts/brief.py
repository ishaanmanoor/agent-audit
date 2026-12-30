#!/usr/bin/env python3
"""What one reviewer needs for one area: its entry points and triaged findings, one line each.

Usage: python brief.py [project_dir] --area access-control [--limit N]
Run after recon.py, scan.py and triage.py. Reads .security-audit/recon.json and findings.json and
writes nothing. A finding listed alone ends with its fingerprint, for verdicts.json.
Entry points are ordered for the area; the order is a guess from names and methods, not a review.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import digest  # noqa: E402
from lib.common import TOOLKIT_ROOT, configure_stdout, eprint, out_dir, read_json  # noqa: E402
from lib.findings import untrusted  # noqa: E402

def areas():
    with open(os.path.join(TOOLKIT_ROOT, "schema", "finding.json"), encoding="utf-8") as fh:
        return json.load(fh)["properties"]["area"]["enum"]


CHANGES_STATE = re.compile(r"\b(POST|PUT|PATCH|DELETE|ANY|ALL)\b")
ID_PARAM = r"[:{<\[]\.{0,3}\w"  # :id, {id}, <int:pk>, [...slug]
# area: (what counts most, what counts next, weight of a state-changing method); both match "label file"
AREA_HINTS = {
    "auth": (r"auth|log-?(?:in|out)|sign-?(?:in|up|out)|register|password|session|token|oauth|sso|otp|mfa|2fa|"
             r"verify|reset|callback", r"admin|invite|/me\b", 1),
    "access-control": (ID_PARAM, r"admin|role|member|owner", 2),
    "injection": (r"search|query|filter|sort|export|import|upload|download|files?\b|preview|fetch|render|report|"
                  r"exec|run|sql|rule|url|webhook", ID_PARAM, 1),
    "data-exposure": (r"admin|users?\b|profile|/me\b|export|download|report|search|debug|logs?\b", ID_PARAM, 0),
    "abuse": (r"log-?in|sign-?up|register|password|otp|transfer|withdraw|redeem|coupon|pay|checkout|charge|credit|"
              r"invite|join|approve|vote|send|email|upload|export", r"webhook|fetch|import", 1),
}
STATIC_PAGE = re.compile(r"(?:GET|HEAD|ANY) /(?:terms|privacy|about|cookies|legal|imprint|faq|pricing|robots\.txt|"
                         r"sitemap\.xml|favicon\.ico)/?", re.I)


def score(entry, area):
    first, second, state = AREA_HINTS[area]
    # an id is a property of the URL: a file named [id].js says so in its label too
    text = entry["label"] if first == ID_PARAM else "%s %s" % (entry["label"], entry["path"])
    return (3 * bool(re.search(first, text, re.I)) + bool(re.search(second, text, re.I))
            + state * bool(CHANGES_STATE.search(entry["label"])))


def entry_lines(recon, flagged, area, limit):
    entries = recon.get("entries") or []
    total = recon.get("entries_total", len(entries))
    if area not in AREA_HINTS:
        return ["Entry points: %d, none listed: %s is reviewed by file" % (total, area)]
    static = [e for e in entries if e["path"] not in flagged and STATIC_PAGE.fullmatch(e["label"])]
    ranked = sorted((e for e in entries if e not in static),  # stable: ties keep recon's order
                    key=lambda e: (e["path"] not in flagged, -score(e, area)))
    out = ["Entry points: %d (%sthen likely %s matters first)" % (
        total, "files with findings above first, " if flagged else "", area)]
    out += ["  %-13s %s:%s  %s" % (e["kind"], digest.place(e["path"]), e["line"], untrusted(e["label"]))
            for e in ranked[:limit]]
    if static:
        out.append("  Static pages (%d), check only if they read input: %s" % (
            len(static), untrusted(", ".join(e["label"].split()[-1] for e in static), 160)))
    if len(ranked) > limit:
        out.append("  Left out: %d over --limit %d, ranked lowest for %s; raise --limit to list them"
                   % (len(ranked) - limit, limit, area))
    if total > len(entries):
        out.append("  Left out: %d past the number recon records; no --limit lists them" % (total - len(entries)))
    return out


def brief(recon, findings, area, limit):
    mine = [f for f in findings if f["area"] == area]
    out = ["Findings in %s: %d" % (area, len(mine))] + digest.grouped(mine, limit)
    return out + entry_lines(recon, {f["locations"][0]["path"] for f in mine}, area, limit)


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--area", required=True, choices=areas())
    ap.add_argument("--limit", type=int, default=40, help="most lines per list (default 40)")
    args = ap.parse_args()
    od = out_dir(os.path.abspath(args.project))
    recon, triaged = (read_json(os.path.join(od, name)) for name in ("recon.json", "findings.json"))
    if not recon or triaged is None:
        eprint("Run recon.py, scan.py and triage.py on this project first.")
        sys.exit(1)
    print("\n".join(brief(recon, triaged["findings"], args.area, max(args.limit, 1))))


if __name__ == "__main__":
    main()
