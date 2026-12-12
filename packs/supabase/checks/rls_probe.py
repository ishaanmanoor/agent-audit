#!/usr/bin/env python3
"""Probe a staging Supabase project's tables as anon and as test accounts. Reads only.

Usage: python rls_probe.py <project> [--send]

Needs live.supabase.url and live.supabase.anon_key in audit.config.yml, and the same URL
listed in live.targets (as any name). Accounts in live.accounts with email and password are
signed in with the password grant. Without --send it prints the plan and sends nothing.
"""
import argparse
import json
import os
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, HERE)
from lib.common import configure_stdout, eprint, load_config, out_dir, write_json  # noqa: E402
from lib.live import LiveClient, Refused, env_names, evidence, resolve_env  # noqa: E402
import rls_audit  # noqa: E402

OWNER_COLS = ("user_id", "owner_id", "owner", "author_id", "created_by", "profile_id", "sender_id", "account_id")


def target_for(cfg, url):
    want = urllib.parse.urlsplit(url).netloc.lower()
    for t in (cfg.get("live") or {}).get("targets") or []:
        if urllib.parse.urlsplit(t.get("base_url", "")).netloc.lower() == want:
            return t["name"]
    raise Refused("live.supabase.url (%s) must also be listed in live.targets" % want)


def rows(resp):
    if not 200 <= resp["status"] < 300:
        return None
    try:
        data = json.loads(resp["body"] or "null")
    except ValueError:
        return None
    return data if isinstance(data, list) else None


def owner_of(row, user_id, table):
    for col in OWNER_COLS:
        if col in row:
            return str(row[col])
    if table == "profiles" and "id" in row:
        return str(row["id"])
    return None


def intended_public(schema, t):
    for pol in schema.policies.values():
        if pol["table"] != (t["schema"], t["name"]) or pol.get("cmd") not in ("select", "all"):
            continue
        roles = [r.lower() for r in pol.get("roles") or ["public"]]
        if ("anon" in roles or "public" in roles) and (pol.get("using") or "").strip("() \n").lower() == "true":
            return True
    return False


def finding(rule, title, sev, table, desc, resp, repro):
    return {"rule_id": rule, "title": title[:120], "severity": sev, "confidence": "confirmed",
            "area": "access-control", "pack": "supabase", "source": "live", "tool": "rls_probe",
            "locations": [{"path": table["path"], "start_line": table["line"],
                           "symbol": "%s.%s" % (table["schema"], table["name"])}],
            "description": desc, "reproduction": repro, "evidence": evidence(resp, 200)}


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project")
    ap.add_argument("--config")
    ap.add_argument("--send", action="store_true")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    cfg = load_config(project, args.config)
    sb = (cfg.get("live") or {}).get("supabase") or {}
    try:
        url, anon = sb.get("url"), resolve_env(sb.get("anon_key"))
        if not url or not anon:
            sys.exit("live.supabase.url and live.supabase.anon_key are required (staging project only).")
        target = target_for(cfg, url)
    except Refused as e:
        sys.exit("Refused: %s" % e)

    _, schema = rls_audit.load_schema(project)
    exposed = rls_audit.exposed_schemas(rls_audit.config_findings(project)[0])
    tables = [{"schema": k[0], "name": k[1], "path": v["path"], "line": v["line"]}
              for k, v in sorted(schema.tables.items()) if k[0] in exposed]
    accounts = [a for a in (cfg.get("live") or {}).get("accounts") or [] if a.get("email") and a.get("password")]
    print("Supabase target %s (%s): %d tables, roles: anon%s" % (
        target, url, len(tables), "".join(", " + a["name"] for a in accounts)))
    print("Environment variables read: %s" % (", ".join(env_names(cfg)) or "none"))
    if not args.send:
        for t in tables:
            print("would read: GET /rest/v1/%s?select=*&limit=5 (schema %s)" % (t["name"], t["schema"]))
        print("\nDry run. Nothing was sent. Show this to the user and rerun with --send once they agree.")
        return

    client = LiveClient(project, cfg)
    base_headers = {"apikey": anon}
    sessions = [("anon", None, {"Authorization": "Bearer " + anon})]
    try:
        for acct in accounts:
            resp = client.request(target, "POST", "/auth/v1/token?grant_type=password", headers=base_headers,
                                  body={"_login": True, "email": resolve_env(acct["email"]),
                                        "password": resolve_env(acct["password"])}, purpose="sign in " + acct["name"])
            try:
                tok = json.loads(resp["body"])
            except ValueError:
                tok = {}
            if resp["status"] != 200 or not tok.get("access_token"):
                print("sign-in failed for %s (HTTP %s), skipping that account" % (acct["name"], resp["status"]))
                continue
            sessions.append((acct["name"], (tok.get("user") or {}).get("id"),
                             {"Authorization": "Bearer " + tok["access_token"]}))

        findings, results = [], []
        for t in tables:
            prof = {"Accept-Profile": t["schema"]} if t["schema"] != "public" else {}
            for role, uid, auth in sessions:
                resp = client.request(target, "GET", "/rest/v1/%s?select=*&limit=5" % urllib.parse.quote(t["name"]),
                                      headers=dict(base_headers, **auth, **prof), purpose="%s reads %s" % (role, t["name"]))
                got = rows(resp)
                results.append({"table": t["name"], "role": role, "status": resp["status"],
                                "rows": None if got is None else len(got)})
                print("%-6s %-20s HTTP %s rows=%s" % (role, t["name"], resp["status"], "-" if got is None else len(got)))
                if not got:
                    continue
                repro = "GET %s/rest/v1/%s?select=*&limit=5 as %s" % (url.rstrip("/"), t["name"], role)
                if role == "anon":
                    sensitive = rls_audit.SENSITIVE.search(t["name"])
                    if intended_public(schema, t) and not sensitive:
                        continue  # e.g. a product catalog with an explicit public read policy
                    findings.append(finding(
                        "supabase.rls.disabled" if not schema.tables[(t["schema"], t["name"])]["rls"]
                        else "supabase.rls.permissive-policy",
                        "Anyone with the anon key can read %s.%s" % (t["schema"], t["name"]),
                        "critical" if sensitive else "high", t,
                        "The live staging project returned rows from this table to the anon role.", resp, repro))
                elif uid:
                    others = {o for o in (owner_of(r, uid, t["name"]) for r in got) if o and o != uid}
                    if others:
                        findings.append(finding(
                            "supabase.rls.permissive-policy",
                            "Signed-in users can read other users' rows in %s.%s" % (t["schema"], t["name"]), "high", t,
                            "Test account %s received rows owned by %d other user(s)." % (role, len(others)), resp, repro))
    except Refused as e:
        print("Refused: %s" % e)
        findings = locals().get("findings", [])
        results = locals().get("results", [])
    client.save_log()
    write_json(os.path.join(out_dir(project, "live"), "results-supabase.json"), results)
    write_json(os.path.join(out_dir(project, "candidates"), "live-supabase.json"), findings)
    eprint("rls_probe: %d requests, %d confirmed findings" % (client.sent, len(findings)))


if __name__ == "__main__":
    main()
