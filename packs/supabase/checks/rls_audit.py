#!/usr/bin/env python3
"""Offline Supabase audit: RLS coverage, policies, security definer RPC, views, storage,
auth config, edge function auth, and service role keys in source.

Usage: python rls_audit.py <project> [--schema-dump FILE ...] [--out FILE] [--state FILE]
Writes a JSON array of findings (schema/finding.json). --state also writes the replayed
schema (tables, policies, functions) for the live probe.
"""
import argparse
import base64
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.common import configure_stdout, inside, iter_files, read_text, rel, write_json  # noqa: E402
from lib.findings import redact  # noqa: E402

SENSITIVE = re.compile(
    r"user|profile|account|payment|order|invoice|message|note|token|secret|subscription|customer|"
    r"billing|address|session|document|file|private|transaction|chat|email|phone|contact|member|"
    r"employee|patient|health|card|bank|wallet|credential|key|log|audit|report|export|backup", re.I)
SENSITIVE_BUCKET = re.compile(
    r"invoice|document|private|export|backup|receipt|contract|report|statement|passport|kyc|"
    r"license|medical|tax|payslip|upload", re.I)
NAME = r'(?:"[^"]+"|[\w$]+)(?:\s*\.\s*(?:"[^"]+"|[\w$]+))?'


# ---------- SQL splitting ----------

def split_sql(text):
    """Yield (statement, start_line). Handles comments, quotes and dollar-quoted bodies."""
    i, n = 0, len(text)
    buf, start_line, line = [], None, 1
    while i < n:
        ch = text[i]
        if text.startswith("--", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            line += text.count("\n", i, j)
            i = j
            buf.append(" ")
            continue
        if start_line is None and not ch.isspace() and ch != ";":
            start_line = line
        if ch == "'":
            j = i + 1
            while j < n:
                if text[j] == "'" and text.startswith("''", j):
                    j += 2
                    continue
                if text[j] == "'":
                    break
                j += 1
            buf.append(text[i:j + 1])
            line += text.count("\n", i, j + 1)
            i = j + 1
            continue
        m = re.match(r"\$([A-Za-z_]\w*)?\$", text[i:i + 64])
        if m:
            tag = m.group(0)
            j = text.find(tag, i + len(tag))
            j = n if j == -1 else j + len(tag)
            buf.append(text[i:j])
            line += text.count("\n", i, j)
            i = j
            continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                yield stmt, start_line or line
            buf, start_line = [], None
            i += 1
            continue
        if ch == "\n":
            line += 1
        buf.append(ch)
        i += 1
    stmt = "".join(buf).strip()
    if stmt:
        yield stmt, start_line or line


def norm_name(raw):
    parts = [p.strip().strip('"').lower() for p in re.split(r"\s*\.\s*", raw.strip())]
    return ("public", parts[0]) if len(parts) == 1 else (parts[0], parts[1])


def flat(stmt):
    return re.sub(r"\s+", " ", stmt).strip()


def paren_expr(text, start):
    """Return the balanced (...) expression starting at text[start] == '('."""
    depth, i = 0, start
    while i < len(text):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i].strip()
        elif text[i] == "'":
            i = text.find("'", i + 1)
            if i == -1:
                break
        i += 1
    return text[start + 1:].strip()


def without_bodies(stmt):
    return re.sub(r"\$(\w*)\$[\s\S]*?\$\1\$", " ", stmt)


def body_of(stmt):
    m = re.search(r"\$(\w*)\$([\s\S]*?)\$\1\$", stmt)
    if m:
        return m.group(2)
    m = re.search(r"\bas\s+'([\s\S]*)'", stmt, re.I)
    return m.group(1) if m else ""


# ---------- schema replay ----------

class Schema:
    def __init__(self):
        self.tables = {}     # (schema, name) -> {rls, path, line, revoked:set}
        self.policies = {}   # (schema, table, policy) -> {...}
        self.functions = {}  # (schema, name) -> {...}
        self.views = {}
        self.buckets = {}    # id -> {public, path, line}

    def apply(self, stmt, path, line):
        f = flat(stmt)
        low = f.lower()
        m = re.match(r"create\s+(?:unlogged\s+|temp\s+|temporary\s+)?table\s+(?:if\s+not\s+exists\s+)?(%s)" % NAME, f, re.I)
        if m:
            if re.match(r"create\s+(temp|temporary)\b", f, re.I):
                return
            key = norm_name(m.group(1))
            self.tables.setdefault(key, {"rls": False, "path": path, "line": line, "revoked": set()})
            return
        m = re.match(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(%s)\s+(enable|disable)\s+row\s+level\s+security" % NAME, f, re.I)
        if m:
            key = norm_name(m.group(1))
            t = self.tables.setdefault(key, {"rls": False, "path": path, "line": line, "revoked": set()})
            t["rls"] = m.group(2).lower() == "enable"
            t["rls_path"], t["rls_line"] = path, line
            return
        m = re.match(r"drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+cascade|\s+restrict)?$", f, re.I)
        if m:
            for raw in m.group(1).split(","):
                key = norm_name(raw)
                self.tables.pop(key, None)
                for pk in [k for k in self.policies if k[:2] == key]:
                    del self.policies[pk]
            return
        m = re.match(r'create\s+policy\s+("[^"]+"|\w+)\s+on\s+(%s)(.*)$' % NAME, f, re.I | re.S)
        if m:
            schema, table = norm_name(m.group(2))
            rest = m.group(3)
            pol = {"name": m.group(1).strip('"'), "table": (schema, table), "path": path, "line": line,
                   "permissive": not re.search(r"\bas\s+restrictive\b", rest, re.I)}
            cm = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", rest, re.I)
            pol["cmd"] = cm.group(1).lower() if cm else "all"
            rm = re.search(r"\bto\s+(.+?)(?=\busing\b|\bwith\s+check\b|$)", rest, re.I)
            pol["roles"] = [r.strip().strip('"').lower() for r in rm.group(1).split(",")] if rm else ["public"]
            um = re.search(r"\busing\s*\(", rest, re.I)
            pol["using"] = paren_expr(rest, um.end() - 1) if um else None
            wm = re.search(r"\bwith\s+check\s*\(", rest, re.I)
            pol["check"] = paren_expr(rest, wm.end() - 1) if wm else None
            self.policies[(schema, table, pol["name"].lower())] = pol
            return
        m = re.match(r'drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\w+)\s+on\s+(%s)' % NAME, f, re.I)
        if m:
            schema, table = norm_name(m.group(2))
            self.policies.pop((schema, table, m.group(1).strip('"').lower()), None)
            return
        m = re.match(r"create\s+(?:or\s+replace\s+)?function\s+(%s)\s*\(" % NAME, stmt.strip(), re.I)
        if m:
            key = norm_name(m.group(1))
            header = without_bodies(stmt)
            body = body_of(stmt)
            self.functions[key] = {
                "definer": bool(re.search(r"\bsecurity\s+definer\b", header, re.I)),
                "search_path": bool(re.search(r"\bset\s+search_path\b", header, re.I)),
                "trigger": bool(re.search(r"\breturns\s+(event_)?trigger\b", header, re.I)),
                "auth_check": bool(re.search(r"auth\.(uid|jwt|role)\s*\(|current_setting\s*\(\s*'request\.jwt", body, re.I)),
                "revoked": set(), "path": path, "line": line,
            }
            return
        m = re.match(r"revoke\s+.+?\s+on\s+function\s+(%s)\s*(?:\([^)]*\))?\s+from\s+(.+)$" % NAME, f, re.I)
        if m:
            fn = self.functions.get(norm_name(m.group(1)))
            if fn is not None:
                fn["revoked"].update(r.strip().lower() for r in m.group(2).split(","))
            return
        m = re.match(r"revoke\s+.+?\s+on\s+(?:table\s+)?(%s)\s+from\s+(.+)$" % NAME, f, re.I)
        if m and "function" not in low.split(" from ")[0]:
            t = self.tables.get(norm_name(m.group(1)))
            if t is not None:
                t["revoked"].update(r.strip().lower() for r in m.group(2).split(","))
            return
        m = re.match(r"create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+(%s)(.*)$" % NAME, f, re.I)
        if m:
            self.views[norm_name(m.group(1))] = {
                "invoker": bool(re.search(r"security_invoker\s*=\s*(true|on)", m.group(2), re.I)),
                "path": path, "line": line}
            return
        m = re.match(r"alter\s+view\s+(%s)\s+set\s*\(\s*security_invoker\s*=\s*(true|on)" % NAME, f, re.I)
        if m and norm_name(m.group(1)) in self.views:
            self.views[norm_name(m.group(1))]["invoker"] = True
            return
        m = re.match(r"insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*(.+)$", f, re.I)
        if m:
            cols = [c.strip().strip('"').lower() for c in m.group(1).split(",")]
            for tup in re.findall(r"\(([^()]*)\)", m.group(2)):
                vals = [v.strip().strip("'").lower() for v in tup.split(",")]
                row = dict(zip(cols, vals))
                bid = row.get("id") or row.get("name")
                if bid:
                    self.buckets[bid] = {"public": row.get("public") in ("true", "t"), "path": path, "line": line}


# ---------- findings ----------

def finding(rule, title, sev, conf, area, path, line, symbol, desc, fix, impact=None, cwe=None, evidence=None):
    f = {"rule_id": rule, "title": title[:120], "severity": sev, "confidence": conf, "area": area,
         "pack": "supabase", "source": "pack-script", "tool": "rls_audit",
         "locations": [{"path": path, "start_line": line, "symbol": symbol}],
         "description": desc, "fix": fix}
    if impact:
        f["impact"] = impact
    if cwe:
        f["cwe"] = cwe
    if evidence:
        f["evidence"] = evidence
    return f


def always_true(expr):
    if expr is None:
        return False
    e = re.sub(r"[\s()]", "", expr.lower())
    return e in ("true", "1=1") or e in ("auth.role()='authenticated'", "auth.uid()isnotnull", "(selectauth.uid())isnotnull")


def schema_findings(s, exposed):
    out = []
    for (schema, name), t in sorted(s.tables.items()):
        if schema not in exposed:
            continue
        api_roles = {"anon", "authenticated", "public"}
        if t["rls"] or api_roles <= t["revoked"] or {"anon", "authenticated"} <= t["revoked"]:
            continue
        sens = bool(SENSITIVE.search(name))
        out.append(finding(
            "supabase.rls.disabled", "RLS is off on %s.%s, readable and writable with the anon key" % (schema, name),
            "critical" if sens else "high", "likely", "access-control", t["path"], t["line"], "%s.%s" % (schema, name),
            "Table %s.%s is in an exposed schema and row level security is never enabled for it, so the "
            "Supabase REST API serves it to anyone holding the anon key, which ships in every client." % (schema, name),
            "alter table %s.%s enable row level security; then add policies scoped to auth.uid()." % (schema, name),
            impact="Anyone can read, insert, update and delete every row through /rest/v1/%s." % name, cwe=["CWE-862"]))

    for key, p in sorted(s.policies.items()):
        schema, table = p["table"]
        if schema not in exposed and schema != "storage":
            continue
        if not p["permissive"]:
            continue
        expr = p["using"] if p["cmd"] in ("select", "delete") else (p["check"] if p["cmd"] == "insert" else (p["using"] or p["check"]))
        if not (always_true(p["using"]) or always_true(p["check"])) or (expr is not None and not always_true(expr)):
            continue
        roles = set(p["roles"])
        anon = bool(roles & {"anon", "public"})
        write = p["cmd"] in ("all", "update", "delete", "insert")
        sens = bool(SENSITIVE.search(table))
        if schema == "storage":
            if not write:
                continue
            sev, conf = ("critical" if anon else "high"), "likely"
            rule, area = "supabase.storage.public-bucket", "data-exposure"
        elif write and p["cmd"] != "insert":
            sev, conf, rule, area = ("critical" if anon else "high"), "likely", "supabase.rls.permissive-policy", "access-control"
        elif p["cmd"] == "insert":
            sev, conf, rule, area = ("high" if anon else "medium"), "suspected", "supabase.rls.permissive-policy", "access-control"
        elif sens:
            sev, conf, rule, area = ("critical" if anon else "high"), "likely", "supabase.rls.permissive-policy", "access-control"
        else:
            sev, conf, rule, area = "low", "suspected", "supabase.rls.permissive-policy", "access-control"
        who = "anyone with the anon key" if anon else "every signed-in user"
        out.append(finding(
            rule, "Policy %s lets %s %s all rows of %s" % (p["name"], who, "change" if write else "read", table),
            sev, conf, area, p["path"], p["line"], "policy %s on %s.%s" % (p["name"], schema, table),
            "Policy \"%s\" on %s.%s is permissive, applies to %s for %s, and its condition is always true (%s)."
            % (p["name"], schema, table, ", ".join(sorted(roles)), p["cmd"].upper(), p["using"] or p["check"]),
            "Replace the condition with an ownership check such as (select auth.uid()) = user_id, and add with check on insert/update.",
            cwe=["CWE-284"]))

    for (schema, name), fn in sorted(s.functions.items()):
        if schema not in exposed or not fn["definer"] or fn["trigger"]:
            continue
        if {"anon", "authenticated"} <= fn["revoked"] or ({"public", "anon", "authenticated"} & fn["revoked"]) >= {"public", "anon", "authenticated"}:
            continue
        if not fn["auth_check"]:
            out.append(finding(
                "supabase.rpc.security-definer", "security definer function %s() is callable via RPC without an auth check" % name,
                "high", "likely", "access-control", fn["path"], fn["line"], "%s.%s()" % (schema, name),
                "%s.%s runs with its owner's privileges (bypassing RLS), lives in an exposed schema so it is callable at "
                "/rest/v1/rpc/%s, and its body never checks auth.uid() or the JWT." % (schema, name, name),
                "Make it security invoker, or check auth.uid() inside it, set search_path = '', and revoke execute from anon.",
                cwe=["CWE-862"]))
        elif not fn["search_path"]:
            out.append(finding(
                "supabase.rpc.security-definer", "security definer function %s() has no fixed search_path" % name,
                "medium", "likely", "access-control", fn["path"], fn["line"], "%s.%s()" % (schema, name),
                "security definer functions without set search_path can be hijacked by objects created in a schema earlier on the path.",
                "Add set search_path = '' and schema-qualify every reference.", cwe=["CWE-426"]))

    for (schema, name), v in sorted(s.views.items()):
        if schema in exposed and not v["invoker"]:
            out.append(finding(
                "supabase.view.bypasses-rls", "View %s.%s runs as its owner and skips RLS" % (schema, name),
                "medium", "suspected", "access-control", v["path"], v["line"], "%s.%s" % (schema, name),
                "Views in exposed schemas run with the owner's rights unless created with security_invoker = true, so RLS on the underlying tables does not apply.",
                "create view ... with (security_invoker = true), or move the view out of the exposed schema."))

    for bid, b in sorted(s.buckets.items()):
        if b["public"] and SENSITIVE_BUCKET.search(bid):
            out.append(finding(
                "supabase.storage.public-bucket", "Storage bucket '%s' is public" % bid, "high", "likely", "data-exposure",
                b["path"], b["line"], "bucket %s" % bid,
                "Bucket '%s' is created with public = true, so every file in it can be downloaded by URL without auth. "
                "The name suggests private documents." % bid,
                "Make the bucket private and serve files with signed URLs after an ownership check.", cwe=["CWE-552"]))
    return out


# ---------- config.toml ----------

def parse_toml(text):
    try:
        import tomllib
        return tomllib.loads(text)
    except ImportError:
        pass
    data, cur = {}, None
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^\[([^\]]+)\]$", line)
        if m:
            cur = data
            for part in m.group(1).split("."):
                cur = cur.setdefault(part.strip().strip('"'), {})
            continue
        m = re.match(r'^([\w-]+)\s*=\s*(.+)$', line)
        if m and cur is not None:
            raw = m.group(2).strip()
            if raw.startswith("["):
                val = re.findall(r'"([^"]*)"', raw)
            elif raw in ("true", "false"):
                val = raw == "true"
            elif re.fullmatch(r"-?\d+", raw):
                val = int(raw)
            else:
                val = raw.strip('"')
            cur[m.group(1)] = val
    return data


def line_of(text, pattern):
    m = re.search(pattern, text, re.M)
    return text.count("\n", 0, m.start()) + 1 if m else 1


def config_findings(project):
    path = os.path.join(project, "supabase", "config.toml")
    if not os.path.isfile(path):
        return {}, []
    text = read_text(path)
    try:
        cfg = parse_toml(text)
    except Exception:  # noqa: BLE001 - a broken config shouldn't stop the audit
        return {}, []
    rp = "supabase/config.toml"
    out = []
    auth = cfg.get("auth", {}) or {}
    email = auth.get("email", {}) or {}
    if email.get("enable_confirmations") is False and auth.get("enable_signup", True) is not False:
        out.append(finding(
            "supabase.auth.settings", "Email confirmation is disabled for sign-ups", "medium", "suspected", "auth",
            rp, line_of(text, r"^\s*enable_confirmations\s*=\s*false"), "auth.email.enable_confirmations",
            "Users can sign up and get a session with an email address they don't own, so anything that trusts the email "
            "(invites, domain-based access, notifications) can be abused. config.toml drives the local stack and `supabase config "
            "push`; the hosted project's Auth settings may differ, so check them.",
            "Set enable_confirmations = true (and check the hosted project's Auth settings).", cwe=["CWE-287"]))
    for url in auth.get("additional_redirect_urls", []) or []:
        host = re.sub(r"^\w+://", "", url).split("/")[0]
        if "*" in host and not re.match(r"^(localhost|127\.0\.0\.1)", host):
            out.append(finding(
                "supabase.auth.settings", "Wildcard auth redirect URL %s" % url[:60], "medium", "likely", "auth",
                rp, line_of(text, re.escape(url)), "auth.additional_redirect_urls",
                "Redirect URL %s matches hosts the project doesn't control (for example any app on a shared hosting domain), "
                "so magic-link and OAuth tokens can be sent to an attacker's site." % url,
                "List exact redirect URLs; avoid wildcards on shared domains.", cwe=["CWE-601"]))
    mpl = auth.get("minimum_password_length")
    if isinstance(mpl, int) and mpl < 8:
        out.append(finding(
            "supabase.auth.settings", "Minimum password length is %d" % mpl, "low", "likely", "auth", rp,
            line_of(text, r"^\s*minimum_password_length"), "auth.minimum_password_length",
            "Short passwords are easy to guess.", "Set minimum_password_length to at least 8.", cwe=["CWE-521"]))
    return cfg, out


AUTH_IN_FN = re.compile(r"auth\.getUser\s*\(|getClaims\s*\(|jwtVerify\s*\(|verify\w*\s*\(|constructEvent|"
                        r"timingSafeEqual|x-hub-signature|stripe-signature|svix|webhook[_-]?secret", re.I)


def function_findings(project, cfg):
    out = []
    fns = (cfg.get("functions") or {}) if cfg else {}
    for name, conf in sorted(fns.items()):
        if not isinstance(conf, dict) or conf.get("verify_jwt") is not False:
            continue
        files = glob.glob(os.path.join(project, "supabase", "functions", name, "*.ts")) + \
            glob.glob(os.path.join(project, "supabase", "functions", name, "*.js"))
        files = [p for p in files if inside(project, p)]
        code = "\n".join(read_text(p) for p in files)
        if not files or AUTH_IN_FN.search(code):
            continue
        service = bool(re.search(r"SERVICE_ROLE", code))
        entry = rel(project, files[0])
        line = line_of(code, r"(Deno\.serve|serve\s*\()") if files else 1
        out.append(finding(
            "supabase.functions.no-auth", "Edge function %s has verify_jwt = false and no auth check" % name,
            "high" if service else "medium", "likely", "access-control", entry, line, "function %s" % name,
            "config.toml turns off JWT verification for %s and the function code never checks the caller%s, "
            "so anyone on the internet can invoke it." % (name, " while using the service role key" if service else ""),
            "Remove verify_jwt = false, or verify the caller inside the function (supabase.auth.getUser or a webhook signature).",
            cwe=["CWE-306"]))
    return out


# ---------- keys in source ----------

JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}")
PUBLIC_ENV = re.compile(r"\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|PUBLIC|NUXT_PUBLIC|GATSBY)_[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*")
CLIENT_PATH = re.compile(r"(^|/)(components|app|pages|src|public|static|client|frontend|web|lib|hooks|views|screens)/", re.I)
SERVER_HINT = re.compile(r"(^|/)(api|server|functions|supabase/functions|scripts|backend|edge)/|\.server\.|route\.(t|j)s$|middleware\.", re.I)


def is_client(rpath, text):
    if re.search(r"""^\s*['"]use client['"]""", text, re.M):
        return True
    if SERVER_HINT.search(rpath) or re.search(r"""^\s*['"]use server['"]|import\s+['"]server-only['"]""", text, re.M):
        return False
    return bool(CLIENT_PATH.search(rpath)) or rpath.endswith((".jsx", ".tsx", ".vue", ".svelte", ".html"))


def key_findings(project, excludes):
    out = []
    for rpath, apath in iter_files(project, excludes, source_only=True, max_bytes=500_000):
        text = read_text(apath)
        client = is_client(rpath, text)
        for m in JWT.finditer(text):
            payload = m.group(1)
            try:
                claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            except (ValueError, TypeError):
                continue
            if not isinstance(claims, dict) or claims.get("role") != "service_role":
                continue
            line = text.count("\n", 0, m.start()) + 1
            out.append(finding(
                "supabase.keys.service-role-exposed",
                "Supabase service role key %s %s" % ("in client code" if client else "committed in", rpath)[:120],
                "critical" if client or rpath.startswith(".env") else "high", "confirmed" if client else "likely", "secrets",
                rpath, line, "service_role key",
                "A JWT with role service_role (project ref %s) is hardcoded here. It bypasses every RLS policy."
                % claims.get("ref", "?"),
                "Rotate the service role key in the Supabase dashboard now, then load it only from a server-side env var.",
                impact="Full read/write access to every table and storage bucket, as admin.", cwe=["CWE-798"],
                evidence="decoded JWT payload: role=service_role, ref=%s; snippet %s" % (claims.get("ref", "?"), redact(m.group(0)))))
        for m in re.finditer(r"\bsb_secret_[A-Za-z0-9_-]{10,}", text):
            line = text.count("\n", 0, m.start()) + 1
            out.append(finding(
                "supabase.keys.service-role-exposed", "Supabase secret key in %s" % rpath, "critical" if client else "high",
                "likely", "secrets", rpath, line, "sb_secret key", "An sb_secret_ API key is hardcoded here. It bypasses RLS.",
                "Rotate it in the dashboard and keep it server-side.", cwe=["CWE-798"]))
        for m in PUBLIC_ENV.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            out.append(finding(
                "supabase.keys.service-role-exposed", "Service role key exposed through public env var %s" % m.group(0)[:60],
                "critical", "likely", "secrets", rpath, line, m.group(0),
                "%s has a public prefix, so the bundler inlines its value into client JavaScript." % m.group(0),
                "Rename it without the public prefix, use it only on the server, and rotate the key.", cwe=["CWE-200"]))
    return out


def exposed_schemas(cfg):
    api = (cfg.get("api") or {}) if cfg else {}
    schemas = api.get("schemas") or ["public", "graphql_public"]
    return {s.lower() for s in schemas} - {"storage", "auth", "graphql_public"}


def load_schema(project, dumps=()):
    """Replay migrations (and any schema dumps) into a Schema."""
    sql_files = sorted(p for p in glob.glob(os.path.join(project, "supabase", "migrations", "*.sql"))
                       if inside(project, p))
    for rpath, apath in iter_files(project, [], max_bytes=5_000_000):
        if rpath.endswith(".sql") and apath not in sql_files and "/migrations/" not in "/" + rpath:
            sql_files.append(apath)
    sql_files += [os.path.abspath(p) for p in dumps]
    schema = Schema()
    for path in sql_files:
        rp = rel(project, path) if os.path.abspath(path).startswith(project) else os.path.basename(path)
        for stmt, line in split_sql(read_text(path, limit=20_000_000)):
            schema.apply(stmt, rp, line)
    return sql_files, schema


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project")
    ap.add_argument("--schema-dump", action="append", default=[])
    ap.add_argument("--out")
    ap.add_argument("--state", help="also write the replayed schema as JSON (used by rls_probe.py)")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    sql_files, schema = load_schema(project, args.schema_dump)

    cfg, findings = config_findings(project)
    findings = schema_findings(schema, exposed_schemas(cfg)) + findings
    findings += function_findings(project, cfg)
    findings += key_findings(project, [])

    if args.state:
        write_json(args.state, {
            "exposed_schemas": sorted(exposed_schemas(cfg)),
            "tables": [{"schema": k[0], "name": k[1], "rls": v["rls"], "path": v["path"], "line": v["line"]}
                       for k, v in sorted(schema.tables.items())],
            "policies": [{"table": "%s.%s" % p["table"], "name": p["name"], "cmd": p["cmd"], "roles": p["roles"],
                          "using": p["using"], "check": p["check"]} for p in schema.policies.values()],
            "functions": [{"schema": k[0], "name": k[1], "definer": v["definer"]} for k, v in sorted(schema.functions.items())],
        })
    if args.out:
        write_json(args.out, findings)
    else:
        print(json.dumps(findings, indent=2))
    print("rls_audit: %d SQL files, %d tables, %d policies, %d functions -> %d findings" % (
        len(sql_files), len(schema.tables), len(schema.policies), len(schema.functions), len(findings)), file=sys.stderr)


if __name__ == "__main__":
    main()
