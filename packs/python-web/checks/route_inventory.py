#!/usr/bin/env python3
"""Inventory FastAPI, Flask and DRF routes; flag missing auth, raw dict bodies, unlimited logins.

Usage: python route_inventory.py <project> [--out FILE]
Writes findings (schema/finding.json) to --out and the route table to
<project>/.security-audit/routes.json. Parses with the ast module; never imports project code.
"""
import argparse
import ast
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.common import configure_stdout, iter_files, out_dir, read_text, write_json  # noqa: E402

ROUTE_ATTRS = {"get", "post", "put", "patch", "delete", "head", "options", "api_route", "route", "websocket"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
AUTH_NAME = re.compile(r"auth|user|login|token|session|admin|manager|permission|role|current|verify|jwt|principal|"
                       r"account|owner|scope|require", re.I)
AUTH_DECORATOR = re.compile(r"login_required|jwt_required|auth|require|permission|roles?_required|admin|token_required",
                            re.I)
LIMIT_NAME = re.compile(r"limit|throttl", re.I)
LIMIT_CALL = re.compile(r"\b\w*(?:limit|throttl)\w*\.(?:hit|check|consume|limit|test)\(|\b(?:rate_?limit|throttle|check_rate)\w*\(",
                        re.I)
# app-wide limits that cover every route
GLOBAL_LIMIT = re.compile(r"default_limits\s*=\s*\[\s*\S|AxesMiddleware|AxesBackend|AxesStandaloneBackend|"
                          r"DEFAULT_THROTTLE_RATES")
SENSITIVE = re.compile(r"login|signin|sign_in|token|password|passwd|reset|forgot|otp|mfa|2fa|verify_code|"
                       r"signup|sign_up|register|magic_link", re.I)
NOT_SENSITIVE = re.compile(r"logout|refresh", re.I)
PUBLIC = re.compile(r"login|signin|sign_in|signup|sign_up|register|logout|health|ready|live|status|ping|webhook|"
                    r"callback|oauth|reset|forgot|verify|confirm|docs|openapi|public|metrics|token|refresh|version",
                    re.I)


def name_of(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return name_of(node.value) + "." + node.attr
    if isinstance(node, ast.Call):
        return name_of(node.func)
    return ""


def auth_depends(node):
    """True if node contains Depends(x)/Security(x) where x looks like an auth dependency."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and name_of(sub.func).split(".")[-1] in ("Depends", "Security"):
            target = name_of(sub.args[0]) if sub.args else ""
            if name_of(sub.func).endswith("Security") or AUTH_NAME.search(target):
                return True
    return False


def router_deps(tree):
    """Module-level routers created with auth dependencies: {var name}."""
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if name_of(node.value.func).split(".")[-1] in ("APIRouter", "FastAPI"):
                for kw in node.value.keywords:
                    if kw.arg == "dependencies" and auth_depends(kw.value):
                        out.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return out


def included_with_auth(trees):
    """Modules mounted with include_router(..., dependencies=[auth]) anywhere: {module name}."""
    out = set()
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and name_of(node.func).endswith("include_router") and node.args:
                if any(kw.arg == "dependencies" and auth_depends(kw.value) for kw in node.keywords):
                    out.add(name_of(node.args[0]).split(".")[0])
    return out


def literal(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def routes_in(tree, text, rpath, mounted_auth):
    module = os.path.splitext(os.path.basename(rpath))[0]
    authed_routers = router_deps(tree)
    found = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        route = None
        auth = False
        limited = False
        for dec in fn.decorator_list:
            if LIMIT_NAME.search(name_of(dec)):
                limited = True
            dname = name_of(dec)
            attr = dname.split(".")[-1]
            if isinstance(dec, ast.Call) and attr in ROUTE_ATTRS and "." in dname:
                obj = dname.split(".")[0]
                path = literal(dec.args[0]) if dec.args else None
                methods = [attr.upper()] if attr not in ("route", "api_route") else ["GET"]
                for kw in dec.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        methods = [str(literal(e) or "").upper() for e in kw.value.elts]
                    if kw.arg == "dependencies" and auth_depends(kw.value):
                        auth = True
                if obj in authed_routers or module in mounted_auth:
                    auth = True
                route = {"path": path or "?", "methods": methods}
            elif attr == "api_view":
                route = route or {"path": "?", "methods": [str(literal(e) or "").upper() for e in
                                                          (dec.args[0].elts if dec.args and isinstance(dec.args[0], ast.List) else [])] or ["GET"]}
            elif attr == "permission_classes":
                auth = auth or "AllowAny" not in ast.unparse(dec)
            elif AUTH_DECORATOR.search(dname):
                auth = True
        if not route:
            continue
        args = fn.args.args + fn.args.kwonlyargs
        defaults = fn.args.defaults + [d for d in fn.args.kw_defaults if d is not None]
        if any(auth_depends(d) for d in defaults) or any(a.annotation is not None and auth_depends(a.annotation) for a in args):
            auth = True
        body_src = ast.get_source_segment(text, fn) or ""
        if not auth and re.search(r"\b(require_\w+|check_auth|verify_\w*token|get_current_user|current_user)\s*\(", body_src):
            auth = True
        # pair each parameter with its default, so injected dependencies aren't taken for bodies
        pos = fn.args.args
        default_of = dict(zip([a.arg for a in pos[len(pos) - len(fn.args.defaults):]], fn.args.defaults))
        default_of.update({a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults) if d is not None})

        def injected(a):
            d = default_of.get(a.arg)
            return isinstance(d, ast.Call) and name_of(d.func).split(".")[-1] in ("Depends", "Security")

        limited = limited or LIMIT_CALL.search(body_src) is not None or any(
            isinstance(sub, ast.Call) and name_of(sub.func).split(".")[-1] in ("Depends", "Security") and sub.args
            and LIMIT_NAME.search(name_of(sub.args[0])) for d in defaults for sub in ast.walk(d))
        dict_body = [a.arg for a in args if a.annotation is not None and not injected(a) and
                     re.match(r"^(dict|Dict|typing\.Dict)\b", ast.unparse(a.annotation))]
        found.append({"path": rpath, "line": fn.lineno, "function": fn.name, "route": route["path"],
                      "methods": route["methods"], "auth": auth, "rate_limited": bool(limited),
                      "dict_body": dict_body})
    return found


def finding(rule, title, sev, conf, area, r, desc, fix, cwe):
    return {"rule_id": rule, "title": title[:120], "severity": sev, "confidence": conf, "area": area,
            "pack": "python-web", "source": "pack-script", "tool": "route_inventory", "cwe": [cwe],
            "locations": [{"path": r["path"], "start_line": r["line"],
                           "symbol": "%s %s" % ("/".join(r["methods"]), r["route"])}],
            "description": desc, "fix": fix}


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project")
    ap.add_argument("--out")
    args = ap.parse_args()
    project = os.path.abspath(args.project)

    parsed = []
    for rpath, apath in iter_files(project, [], source_only=True, max_bytes=800_000):
        if not rpath.endswith(".py"):
            continue
        text = read_text(apath)
        try:
            parsed.append((rpath, text, ast.parse(text)))
        except (SyntaxError, ValueError):
            continue
    mounted = included_with_auth([t for _, _, t in parsed])
    global_limit = next((rpath for rpath, text, _ in parsed if GLOBAL_LIMIT.search(text)), None)
    routes = []
    for rpath, text, tree in parsed:
        routes += routes_in(tree, text, rpath, mounted)

    findings = []
    by_file = {}
    for r in routes:
        by_file.setdefault(r["path"], []).append(r)
    for path, rs in by_file.items():
        authed = [r for r in rs if r["auth"]]
        for r in rs:
            public = PUBLIC.search(r["function"]) or PUBLIC.search(r["route"])
            if authed and not r["auth"] and not public:
                findings.append(finding(
                    "python-web.routes.missing-auth",
                    "%s %s has no auth check, unlike %d other routes in %s" % (
                        "/".join(r["methods"]), r["route"], len(authed), os.path.basename(path)),
                    "high", "likely", "access-control", r,
                    "Other routes in this file require an authenticated user (dependency or decorator); this one "
                    "does not, so anyone who can reach the app can call it.",
                    "Add the same auth dependency or decorator, then scope the data to the caller.", "CWE-862"))
            name = r["function"] + " " + r["route"]
            if (SENSITIVE.search(name) and not NOT_SENSITIVE.search(name) and not r["auth"]
                    and set(r["methods"]) & WRITE_METHODS and not r["rate_limited"] and not global_limit):
                findings.append(finding(
                    "python-web.abuse.no-rate-limit",
                    "%s %s has no visible rate limit" % ("/".join(r["methods"]), r["route"]),
                    "medium", "suspected", "abuse", r,
                    "This credential or account endpoint has no limiter decorator, dependency or call, and no "
                    "app-wide limit was found, so passwords, codes or reset requests can be tried without pause. "
                    "A limit at a gateway, proxy or WAF may already cover it; check the deploy config.",
                    "Limit attempts per account and per IP (slowapi, Flask-Limiter, django-axes or "
                    "django-ratelimit), or document the upstream limit.", "CWE-307"))
            if r["dict_body"] and set(r["methods"]) & WRITE_METHODS:
                findings.append(finding(
                    "python-web.mass-assignment",
                    "%s %s accepts an unvalidated dict body (%s)" % ("/".join(r["methods"]), r["route"],
                                                                      ", ".join(r["dict_body"])),
                    "high", "suspected", "access-control", r,
                    "The handler takes a plain dict, so the caller chooses every key. If the keys reach a model "
                    "or an UPDATE, a user can set fields such as role or owner.",
                    "Accept a Pydantic model that lists only the fields a caller may change.", "CWE-915"))

    write_json(os.path.join(out_dir(project), "routes.json"), routes)
    if args.out:
        write_json(args.out, findings)
    else:
        print(json.dumps(findings, indent=2))
    print("route_inventory: %d routes (%d with auth), %d findings" % (
        len(routes), sum(r["auth"] for r in routes), len(findings)), file=sys.stderr)


if __name__ == "__main__":
    main()
