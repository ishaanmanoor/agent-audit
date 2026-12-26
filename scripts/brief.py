#!/usr/bin/env python3
"""What one reviewer needs for one area: its entry points and triaged findings, one line each.

Usage: python brief.py [project_dir] --area access-control [--limit N]
Run after recon.py, scan.py and triage.py. Reads .security-audit/recon.json and findings.json and
writes nothing. A finding listed alone ends with its fingerprint, for verdicts.json.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import digest  # noqa: E402
from lib.common import TOOLKIT_ROOT, configure_stdout, eprint, out_dir, read_json  # noqa: E402
from lib.findings import untrusted  # noqa: E402

NO_ENTRY_POINTS = ("secrets", "dependencies", "config")  # reviewed by file, not by who can call what


def areas():
    with open(os.path.join(TOOLKIT_ROOT, "schema", "finding.json"), encoding="utf-8") as fh:
        return json.load(fh)["properties"]["area"]["enum"]


def brief(recon, findings, area, limit):
    mine = [f for f in findings if f["area"] == area]
    out = ["Findings in %s: %d" % (area, len(mine))] + digest.grouped(mine, limit)
    if area in NO_ENTRY_POINTS:
        return out
    flagged = {f["locations"][0]["path"] for f in mine}
    entries = sorted(recon.get("entries") or [], key=lambda e: e["path"] not in flagged)  # stable: recon's order
    out.append("Entry points: %d%s" % (recon.get("entries_total", len(entries)),
                                       " (files with findings above first)" if flagged else ""))
    out += ["  %-13s %s:%s  %s" % (e["kind"], digest.place(e["path"]), e["line"], untrusted(e["label"]))
            for e in entries[:limit]]
    if len(entries) > limit:
        out.append("  ... %d more; raise --limit to list them" % (len(entries) - limit))
    return out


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
