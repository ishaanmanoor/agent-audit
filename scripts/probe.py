#!/usr/bin/env python3
"""Run phase 4 live probes from a plan, against targets listed in audit.config.yml only.

Usage:
  python probe.py <project> [--plan FILE] [--send]       run .security-audit/live/plan.json
  python probe.py <project> --mcp TARGET [--path /mcp] [--send]
                                                        check an MCP endpoint without credentials
  python probe.py <project> --draft TARGET               write plan.json from the routes recon found and the
                                                        `records` of each test account; sends nothing

Without --send it prints what it would do and sends nothing.
"""
import argparse
import difflib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.common import configure_stdout, eprint, load_config, out_dir, read_json, write_json  # noqa: E402
from lib import specs  # noqa: E402
from lib.findings import redact, untrusted  # noqa: E402
from lib.live import READ_METHODS, LiveClient, Refused, env_names, evidence, is_production, resolve_env  # noqa: E402

DENIED = {401, 403, 404}
SIMILAR = 0.9  # share of lines that must match for two replies to count as the same object
EMPTY = {"", "[]", "{}", "null"}
TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?")


def account_headers(cfg, name):
    if not name:
        return {}
    for acct in (cfg.get("live") or {}).get("accounts") or []:
        if acct.get("name") == name:
            headers = {k: resolve_env(v) for k, v in (acct.get("headers") or {}).items()}
            token = resolve_env(acct.get("token"))
            if token:
                headers["Authorization"] = "Bearer " + token
            if not any(headers.values()):
                raise Refused("account %s has no token or headers set (check its env: variables)" % name)
            return headers
    raise Refused("account %r is not in live.accounts" % name)


def verdict(expect, status):
    if status == 0:
        return "error"
    if expect == "denied":
        return "vulnerable" if 200 <= status < 300 else "protected" if status in DENIED else "inconclusive"
    if expect == "allowed":
        return "ok" if 200 <= status < 300 else "baseline-failed"
    return "observed"


def live_finding(item, resp):
    loc = item.get("location") or {}
    if not loc.get("path"):
        return None
    return {
        "rule_id": item.get("rule_id", "live.access-control"),
        "title": item.get("title") or "Live probe %s reached data it should not" % item["id"],
        "severity": item.get("severity", "high"), "confidence": "confirmed",
        "area": item.get("area", "access-control"), "source": "live", "tool": "probe",
        "locations": [{"path": loc["path"], "start_line": int(loc.get("start_line") or 1),
                       "symbol": loc.get("symbol") or item["id"]}],
        "description": item.get("note") or "A request that should have been refused succeeded.",
        "reproduction": "%s %s as %s returned HTTP %s" % (item["method"], item["path"], item.get("as") or "anonymous",
                                                          resp["status"]),
        "evidence": evidence(resp),
    }


def race_probe(client, cfg, item):
    """One "copies" item: parallel copies of a write that should take effect once. Returns (result, finding)."""
    headers = account_headers(cfg, item.get("as"))
    replies = client.race(item["target"], item.get("method", "POST"), item["path"], item.get("copies"),
                          headers=headers, body=item.get("body"), purpose=item.get("id", ""))
    statuses = [r["status"] for r in replies]
    successes = sum(200 <= s < 300 for s in statuses)
    result = {"id": item.get("id"), "statuses": statuses, "successes": successes,
              # one success is not "protected": the copies may simply not have overlapped
              "result": "vulnerable" if successes > 1 else "not-shown" if successes == 1 else "inconclusive",
              "evidence": evidence(replies[0], 200)}
    if successes < 2:
        return result, None
    finding = live_finding(dict(item, method=item.get("method", "POST"),
                                rule_id=item.get("rule_id", "core.abuse.non-atomic-state-change"),
                                area=item.get("area", "abuse"),
                                title=item.get("title") or "Parallel copies of one request all succeed"),
                           replies[0])
    if finding:
        # a 2xx is not proof of a second effect (a handler can answer "already done" with 200)
        finding.update(confidence="likely",
                       description=item.get("note") or "A write that should take effect once succeeded more than once.",
                       reproduction="%d parallel copies of %s %s as %s: %d returned 2xx"
                       % (len(statuses), method_of(item), item["path"], item.get("as") or "anonymous", successes),
                       evidence="statuses %s; %s" % (", ".join(map(str, statuses)), finding["evidence"]))
    return result, finding


def method_of(item):
    return str(item.get("method", "POST")).upper()


def normalise(body):
    """A reply with key order, layout and timestamps taken out, one value to a line."""
    try:
        body = json.dumps(json.loads(body), sort_keys=True, indent=1)
    except ValueError:
        pass
    return TIMESTAMP.sub("<time>", body[:20000]).strip()


def similarity(a, b):
    return 1.0 if a == b else difflib.SequenceMatcher(None, a.splitlines(), b.splitlines(), autojunk=False).ratio()


def compare_probe(client, cfg, item):
    """One "owner" item: read the owner's object, then ask for it as every other account and as nobody."""
    owner, path = item["owner"], item["path"]
    threshold = float(item.get("similarity", SIMILAR))

    def get(name):
        return client.request(item["target"], "GET", path, headers=account_headers(cfg, name), purpose=item["id"])

    others = [a.get("name") for a in (cfg.get("live") or {}).get("accounts") or [] if a.get("name") != owner]
    if not others:
        raise Refused("comparing needs a second account in live.accounts")
    mine = get(owner)
    wanted = normalise(mine["body"])
    result = {"id": item["id"], "status": mine["status"], "evidence": evidence(mine, 200), "others": {}}
    if not 200 <= mine["status"] < 300 or wanted in EMPTY:
        result["result"] = "baseline-failed"  # nothing of the owner's to recognise
        return result, None
    same = {}
    for name in others + [None]:
        resp = get(name)
        ratio = similarity(wanted, normalise(resp["body"])) if 200 <= resp["status"] < 300 else 0.0
        result["others"][name or "anonymous"] = {"status": resp["status"], "similarity": round(ratio, 2)}
        if ratio >= threshold:
            same[name or "anonymous"] = resp
    result["result"] = "vulnerable" if same else "protected"
    if not same:
        return result, None
    open_to_all = "anonymous" in same
    who, resp = next(iter((n, r) for n, r in same.items() if n == "anonymous" or not open_to_all))
    finding = live_finding(dict(item, method="GET", rule_id=item.get("rule_id") or
                                ("core.authz.missing-auth" if open_to_all else "core.authz.idor"),
                                title=item.get("title") or "Another caller can read %s's record" % owner), resp)
    if finding:
        # alike is not proof: a shared page or a public record looks the same to everyone
        finding.update(confidence="likely",
                       description=item.get("note") or "A record belonging to one account was returned to another caller.",
                       reproduction="GET %s as %s returned what %s gets" % (path, ", ".join(same), owner))
    return result, finding


def replay_probe(client, cfg, item):
    """One "owner" item with a write: send it as nobody and as every other account, then as the owner.

    The owner goes last: a delete that works once would make everyone after them look refused."""
    owner, method, path = item["owner"], method_of(item), item["path"]
    names = [a.get("name") for a in (cfg.get("live") or {}).get("accounts") or [] if a.get("name") != owner]
    if not names:
        raise Refused("comparing needs a second account in live.accounts")
    # everything that can be refused is, before the first write
    callers = [(name or "anonymous", account_headers(cfg, name)) for name in [None] + names + [owner]]
    if client.sent + len(callers) > client.budget:
        raise Refused("request budget of %d is too small for %d more requests (live.max_requests)" % (client.budget, len(callers)))
    replies = [(who, client.write(item["target"], method, path, headers=headers, body=item.get("body"), purpose=item["id"]))
               for who, headers in callers]
    mine = replies.pop()[1]
    worked = 200 <= mine["status"] < 300
    result = {"id": item["id"], "method": method, "status": mine["status"], "evidence": evidence(mine, 200), "others": {}}
    passed = {}
    for who, resp in replies:
        result["others"][who] = {"status": resp["status"]}
        if not 200 <= resp["status"] < 300:
            continue
        if worked:  # a 200 can still say no, so it has to look like the owner's
            ratio = similarity(normalise(mine["body"]), normalise(resp["body"]))
            result["others"][who]["similarity"] = round(ratio, 2)
            if ratio < float(item.get("similarity", SIMILAR)):
                continue
        passed[who] = resp
    if not passed:
        denied = all(r["status"] in DENIED for _, r in replies)
        result["result"] = "baseline-failed" if not worked else "protected" if denied else "inconclusive"
        return result, None
    result["result"] = "vulnerable"
    open_to_all = "anonymous" in passed
    finding = live_finding(dict(item, method=method, rule_id=item.get("rule_id") or
                                ("core.authz.missing-auth" if open_to_all else "core.authz.idor"),
                                title=item.get("title") or "Another caller can change %s's record" % owner),
                           next(iter(passed.values())))
    if finding:
        # a 2xx is not proof of an effect: a handler can match no row and still answer 200
        finding.update(confidence="likely",
                       description=item.get("note") or "A write to one account's record was accepted from another caller.",
                       reproduction="%s %s as %s returned 2xx; then as %s: HTTP %s" % (
                           method, path, ", ".join(passed), owner, mine["status"]))
    return result, finding


def draft(entries, live, target):
    """Owner comparisons for every account's `records`. Returns (requests, problems, routes with an id and no record).

    A record is the path of something only that account may read, such as /api/notes/7."""
    routes = []
    for e in entries:
        m = re.match(r"(?:([A-Z,]+) )?(/\S*)", e.get("label") or "")
        if e.get("kind") != "route" or not m or not {"GET", "ANY", "ALL"} & set((m.group(1) or "ANY").split(",")):
            continue
        full = [o["op"].split(" ", 1)[1] for o in e.get("spec") or [] if o["op"].startswith("GET ")]
        routes.append((e, [specs.segments(p) for p in full or [m.group(2)]], bool(full)))

    def match(path):
        """The one route that serves path. A full match beats one without its prefix, then longer, then more literal."""
        parts, best = tuple(s for s in path.split("?")[0].strip("/").split("/") if s), {}
        for i, (e, shapes, exact) in enumerate(routes):
            for shape in shapes:
                tail = parts[len(parts) - len(shape):] if len(shape) <= len(parts) else ()
                literal = sum(s != "{}" for s in shape)
                if len(tail) != len(shape) or not all(s in ("{}", t) for s, t in zip(shape, tail)):
                    continue
                # a route seen without its mount prefix: "/:id" alone would match everything, so then the part
                # before it has to name the file, as in /expenses/7 and routes/expenses.py
                before = parts[len(parts) - len(shape) - 1].lower() if len(shape) < len(parts) else None
                named = before in re.split(r"[^a-z0-9]+", e["path"].lower())
                if before is None or not exact and (literal or named):
                    best.setdefault((before is None, len(shape), literal, named), set()).add(i)
        top = best[max(best)] if best else ()
        return next(iter(top)) if len(top) == 1 else None

    requests, problems, used = [], [], set()
    for account in live.get("accounts") or []:
        for path in account.get("records") or []:
            path = str(path)
            i = match(path) if path.startswith("/") else None
            if i is None:
                problems.append("%s: %s matches no single GET route recon found; add it to the plan by hand" % (
                    account.get("name"), path))
                continue
            used.add(i)
            e = routes[i][0]
            requests.append({"id": "C%d" % (len(requests) + 1), "target": target, "path": path, "owner": account.get("name"),
                             "location": {"path": e["path"], "start_line": e["line"], "symbol": e["label"]}})
    return requests, problems, [e for i, (e, shapes, _) in enumerate(routes) if i not in used and any("{}" in s for s in shapes)]


def write_draft(project, live, target, plan_path):
    if target not in [t.get("name") for t in live.get("targets") or []]:
        raise Refused("target %r is not in live.targets" % target)
    if os.path.exists(plan_path):
        raise Refused("%s already exists; move it away first" % plan_path)
    recon = read_json(os.path.join(project, ".security-audit", "recon.json"))
    if not recon:
        raise Refused("no recon.json; run recon.py first")
    requests, problems, untested = draft(recon.get("entries") or [], live, target)
    for problem in problems:
        eprint("NO ROUTE %s" % untrusted(problem, 200))
    for e in untested:
        print("no record for: %s  [%s:%s]" % (untrusted(e["label"]), e["path"], e["line"]))
    if not requests:
        raise Refused("nothing to compare; list paths under `records` for a test account in audit.config.yml")
    write_json(plan_path, {"requests": requests})
    print("Wrote %d comparisons to %s. Nothing was sent. Check it, then do the dry run." % (len(requests), plan_path))


def run_plan(project, cfg, plan, send):
    client = LiveClient(project, cfg)
    items = plan.get("requests") or []
    results, findings = [], []
    for item in items:
        line = "%-6s %-6s %-7s %s%s as %s, expect %s" % (
            item.get("id"), item.get("target"), item.get("method", "GET"), "", item.get("path"),
            item.get("as") or "anonymous", item.get("expect", "observe"))
        if "copies" in item:
            line = "%-6s %-6s %s parallel copies of %s %s as %s, body %s" % (
                item.get("id"), item.get("target"), item["copies"], method_of(item), item.get("path"),
                item.get("as") or "anonymous", redact(json.dumps(item.get("body")))[:200])
        writes = str(item.get("method", "GET")).upper() not in READ_METHODS
        if "owner" in item:
            line = "%-6s %-6s GET     %s as %s, then every other account and anonymous" % (
                item.get("id"), item.get("target"), item.get("path"), item["owner"])
            if writes:
                line = "%-6s %-6s %-7s %s as anonymous and every other account, then %s, body %s" % (
                    item.get("id"), item.get("target"), method_of(item), item.get("path"), item["owner"],
                    redact(json.dumps(item.get("body")))[:200])
        if not send:
            print("would send:", line)
            continue
        try:
            if "copies" in item:
                result, f = race_probe(client, cfg, item)
                print("%-12s %d of %d succeeded  %s" % (result["result"], result["successes"], len(result["statuses"]), line))
                results.append(result)
                if f:
                    findings.append(f)
                continue
            if "owner" in item:
                result, f = (replay_probe if writes else compare_probe)(client, cfg, item)
                print("%-12s HTTP %s  %s" % (result["result"], result["status"], line))
                results.append(result)
                if f:
                    findings.append(f)
                continue
            headers = account_headers(cfg, item.get("as"))
            resp = client.request(item["target"], item.get("method", "GET"), item["path"], headers=headers,
                                  purpose=item.get("id", ""))
        except Refused as e:
            print("REFUSED", line, "-", e)
            results.append({"id": item.get("id"), "result": "refused", "reason": str(e)})
            if "budget" in str(e):
                break
            continue
        result = verdict(item.get("expect"), resp["status"])
        print("%-12s HTTP %s  %s" % (result, resp["status"], line))
        results.append({"id": item.get("id"), "result": result, "status": resp["status"],
                        "evidence": evidence(resp, 200)})
        if result == "vulnerable":
            f = live_finding(item, resp)
            if f:
                findings.append(f)
    if send:
        client.save_log()
    return results, findings


def mcp_entry(project):
    inv = read_json(os.path.join(project, ".security-audit", "mcp-inventory.json")) or {}
    files = inv.get("remote_transport") or []
    return files[0] if files else "audit.config.yml"


def mcp_probe(project, cfg, target, path, send):
    client = LiveClient(project, cfg)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "agent-audit-probe", "version": "0.1"}}}
    listing = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    if not send:
        print("would send: POST %s initialize and tools/list to %s without credentials" % (path, target))
        return [], []
    results, findings = [], []
    for body in (init, listing):
        resp = client.request(target, "POST", path, body=body, purpose="mcp " + body["method"])
        open_ = 200 <= resp["status"] < 300 and '"error"' not in resp["body"][:200]
        results.append({"id": "mcp-" + body["method"], "status": resp["status"],
                        "result": "vulnerable" if open_ else "protected" if resp["status"] in DENIED else "inconclusive",
                        "evidence": evidence(resp, 200)})
        print("%-12s HTTP %s  POST %s %s without credentials" % (results[-1]["result"], resp["status"], path,
                                                                 body["method"]))
    client.save_log()
    if any(r["result"] == "vulnerable" for r in results):
        findings.append({
            "rule_id": "mcp.auth.per-tool", "title": "MCP endpoint answers tools/list without credentials",
            "severity": "high", "confidence": "confirmed", "area": "access-control", "source": "live",
            "tool": "probe", "pack": "mcp-server",
            "locations": [{"path": mcp_entry(project), "start_line": 1, "symbol": "endpoint " + path}],
            "description": "The live MCP endpoint accepted initialize and tools/list with no token.",
            "reproduction": "POST %s with a JSON-RPC tools/list body and no Authorization header" % path,
            "evidence": results[-1]["evidence"]})
    return results, findings


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project")
    ap.add_argument("--plan")
    ap.add_argument("--mcp", metavar="TARGET")
    ap.add_argument("--draft", metavar="TARGET", help="write a plan of cross-user reads; sends nothing")
    ap.add_argument("--path", default="/mcp")
    ap.add_argument("--config")
    ap.add_argument("--send", action="store_true", help="actually send requests")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    cfg = load_config(project, args.config)
    live = cfg.get("live") or {}
    targets = live.get("targets") or []
    if not targets:
        sys.exit("No live.targets in audit.config.yml. Live testing needs targets the user listed.")
    print("Targets (only these hosts can be contacted):")
    for t in targets:
        print("  %-10s %s%s" % (t.get("name"), t.get("base_url"),
                                "  [production]" if is_production(t, live) else ""))
    print("Limits: %s req/s, %s requests max" % (live.get("rate_limit_per_second", 2), live.get("max_requests", 200)))
    print("Environment variables read: %s\n" % (", ".join(env_names(cfg)) or "none"))

    try:
        if args.draft:
            write_draft(project, live, args.draft,
                        args.plan or os.path.join(out_dir(project, "live"), "plan.json"))
            return
        if args.mcp:
            results, findings = mcp_probe(project, cfg, args.mcp, args.path, args.send)
        else:
            plan_path = args.plan or os.path.join(project, ".security-audit", "live", "plan.json")
            plan = read_json(plan_path)
            if not plan:
                sys.exit("No plan at %s" % plan_path)
            results, findings = run_plan(project, cfg, plan, args.send)
    except Refused as e:
        sys.exit("Refused: %s" % e)
    if not args.send:
        print("\nDry run. Nothing was sent. Show this to the user and rerun with --send once they agree.")
        return
    if any("statuses" in r or "method" in r for r in results):
        eprint("Writes may have changed data on the target; check the test accounts.")
    name = "mcp" if args.mcp else "plan"
    write_json(os.path.join(out_dir(project, "live"), "results-%s.json" % name), results)
    write_json(os.path.join(out_dir(project, "candidates"), "live-%s.json" % name), findings)
    eprint("%d probes, %d confirmed findings. Log: .security-audit/live/requests.json" % (len(results), len(findings)))


if __name__ == "__main__":
    main()
