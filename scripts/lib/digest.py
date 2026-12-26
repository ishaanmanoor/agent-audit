"""Short console views of recon entries and findings, so agents need not read the JSON files.

Everything from the project is redacted, kept to one line and capped before it is printed."""
from .common import CONFIDENCES, SEVERITIES
from .findings import redact, untrusted

MAX_LINES_SHOWN = 6  # line numbers listed per group


def place(path):
    return " ".join(redact(str(path)).split())[:160]


def _more(items, limit, what):
    return ["  ... %d more %s" % (len(items) - limit, what)] if len(items) > limit else []


def entry_counts(entries):
    kinds = {}
    for e in entries:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
    return ", ".join("%s %d" % kv for kv in sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0])))


def top_files(entries, limit=8):
    files = {}
    for e in entries:
        files[e["path"]] = files.get(e["path"], 0) + 1
    ranked = sorted(files.items(), key=lambda kv: (-kv[1], kv[0]))
    return ["  %4d  %s" % (n, place(p)) for p, n in ranked[:limit]] + _more(ranked, limit, "files")


def area_counts(findings):
    """One line per area: how many findings of each severity."""
    areas = {}
    for f in findings:
        row = areas.setdefault(f["area"], dict.fromkeys(SEVERITIES, 0))
        row[f["severity"]] += 1
    ranked = sorted(areas.items(), key=lambda kv: ([-kv[1][s] for s in SEVERITIES], kv[0]))
    return ["  %-15s %s" % (area, ", ".join("%d %s" % (row[s], s) for s in SEVERITIES if row[s]))
            for area, row in ranked]


def grouped(findings, limit):
    """One line per rule and file, worst first, however many times the rule matched there."""
    groups = {}
    for f in findings:
        groups.setdefault((f["rule_id"], f["locations"][0]["path"]), []).append(f)

    def rank(item):
        return min((SEVERITIES.index(f["severity"]), CONFIDENCES.index(f["confidence"])) for f in item[1]), item[0]

    ranked, out = sorted(groups.items(), key=rank), []
    for (rule, path), hits in ranked[:limit]:
        worst = min(hits, key=lambda f: SEVERITIES.index(f["severity"]))
        lines = sorted({f["locations"][0]["start_line"] for f in hits if f["locations"][0].get("start_line")})
        where = place(path) + (":" + ",".join(map(str, lines[:MAX_LINES_SHOWN])) if lines else "")
        where += ",..." if len(lines) > MAX_LINES_SHOWN else ""
        count = " x%d" % len(hits) if len(hits) > 1 else ""
        ident = " " + worst["fingerprint"] if len(hits) == 1 and worst.get("fingerprint") else ""
        out.append("  %-8s %s%s  %s  %s%s" % (worst["severity"], place(rule), count, where, untrusted(worst["title"]), ident))
    return out + _more(ranked, limit, "rule and file groups")
