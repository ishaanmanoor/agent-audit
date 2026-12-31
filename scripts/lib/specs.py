"""API specs: what each operation says it requires, linked to the routes recon found.

Reads OpenAPI/Swagger files, GraphQL schemas with auth directives and protobuf services with auth options.
Specs come from the audited project: they say what the owner promised, never that the code does it.
"""
import json
import re

from . import miniyaml

METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
MAX_OPERATIONS = 2000
_OPENAPI = re.compile(r"\b(?:openapi|swagger)[\"']?\s*:\s*[\"']?[23]\.")
_AUTH = re.compile(r"auth|role|permission|scope|access|guard|login|signed|public|policy|admin", re.I)
_ROUTE = re.compile(r"^(?:([A-Z,]+) )?(/\S*)")


def _requires(security, inherited):
    """What an OpenAPI `security` list asks for, in words. "" when the spec does not say."""
    if security is None:
        security = inherited
    if not isinstance(security, list):
        return ""
    if not security:
        return "public"
    options = []
    for option in security:
        if not isinstance(option, dict) or not option:
            options.append("anonymous")
            continue
        options.append(" and ".join(
            "%s (%s)" % (name, ", ".join(map(str, scopes))) if isinstance(scopes, list) and scopes else str(name)
            for name, scopes in option.items()))
    return " or ".join(options)


def _openapi(path, text):
    doc = json.loads(text) if path.lower().endswith(".json") else miniyaml.loads(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        return None
    base = doc.get("basePath")
    servers = doc.get("servers")
    if not base and isinstance(servers, list) and servers and isinstance(servers[0], dict):
        base = re.sub(r"^[a-z][a-z0-9+.-]*://[^/]*", "", str(servers[0].get("url") or ""))
    base = "/" + str(base or "").strip("/")
    lines = {}
    for n, line in enumerate(text.splitlines(), 1):
        key = line.strip().lstrip("\"'")
        if key.startswith("/"):
            lines.setdefault(re.split(r"[\"']?\s*:(?:\s|$)", key, maxsplit=1)[0], n)
    ops, elsewhere = [], 0
    for route, item in doc["paths"].items():
        if not isinstance(item, dict):
            continue
        elsewhere += "$ref" in item
        for method in METHODS:
            op = item.get(method)
            if isinstance(op, dict):
                full = (base.rstrip("/") + "/" + str(route).strip("/")).rstrip("/") or "/"
                ops.append({"op": "%s %s" % (method.upper(), full), "line": lines.get(str(route), 1),
                            "requires": _requires(op.get("security"), doc.get("security")), "base": base})
    spec = {"kind": "openapi", "operations": ops}
    if elsewhere:
        spec["note"] = "%d paths are defined in other files and were not read" % elsewhere
    return spec


def _graphql(text):
    """Query, Mutation and Subscription fields with their auth directives; None when the schema has none."""
    text = re.sub(r'"""[\s\S]*?"""', lambda m: "\n" * m.group(0).count("\n"), text)
    ops, kind, inherited, depth, field = [], None, [], 0, ""
    start = 0
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].rstrip()
        if kind is None:
            m = re.match(r"\s*(?:extend\s+)?type\s+(Query|Mutation|Subscription)\b([^{]*)\{", line)
            if m:
                kind, inherited = m.group(1), _directives(m.group(2))
            continue
        if depth == 0 and re.match(r"\s*(?:\w+\s*[(:]|\})", line):  # a new field, or the end of the type
            m = re.match(r"\s*(\w+)", field)
            if m:
                ops.append({"op": "%s.%s" % (kind, m.group(1)), "line": start,
                            "requires": " and ".join(_directives(field) or inherited)})
            field, start = "", n
            if line.lstrip().startswith("}"):
                kind = None
                continue
        field += " " + line
        depth = max(0, depth + line.count("(") - line.count(")"))
    return {"kind": "graphql", "operations": ops} if any(o["requires"] for o in ops) else None


def _directives(text):
    return [d for d in re.findall(r"@(\w+(?:\([^()]*\))?)", text) if _AUTH.search(d)]


def _proto(text):
    """RPC methods with their auth options; None when no method has one."""
    text = re.sub(r"//[^\n]*", "", text)
    ops, service = [], ""
    for m in re.finditer(r"\bservice\s+(\w+)|\brpc\s+(\w+)\s*\([^()]*\)\s*returns\s*\([^()]*\)\s*([{;])", text):
        if m.group(1):
            service = m.group(1)
            continue
        body = ""
        if m.group(3) == "{":
            depth, end = 1, m.end()
            while end < len(text) and depth and end - m.end() < 5000:
                depth += {"{": 1, "}": -1}.get(text[end], 0)
                end += 1
            body = text[m.end():end]
        found = [" ".join(("%s = %s" % (name, value)).split())
                 for name, value in re.findall(r"\boption\s*(\([\w.]+\)[\w.]*)\s*=\s*([^;]*);", body) if _AUTH.search(name)]
        ops.append({"op": "%s.%s" % (service, m.group(2)), "line": text.count("\n", 0, m.start()) + 1,
                    "requires": " and ".join(found)})
    return {"kind": "protobuf", "operations": ops} if any(o["requires"] for o in ops) else None


def find(texts):
    """[{path, kind, operations, note?}] for every API spec among (path, text) pairs."""
    out = []
    for path, text in texts:
        ext = path[path.rfind("."):].lower()
        try:
            if ext in (".json", ".yml", ".yaml") and _OPENAPI.search(text):
                spec = _openapi(path, text)
            elif ext in (".graphql", ".gql"):
                spec = _graphql(text)
            elif ext == ".proto":
                spec = _proto(text)
            else:
                spec = None
        except Exception as exc:  # hostile or unusual YAML must not stop recon
            spec = {"kind": "openapi", "operations": [], "note": "could not be read: %s" % type(exc).__name__}
        if spec:
            spec["operations"] = spec["operations"][:MAX_OPERATIONS]
            out.append(dict(spec, path=path))
    return out


def _segments(path):
    """/notes/:id, /notes/{id}, /notes/<int:id> and /notes/[id] all become ("notes", "{}")."""
    return tuple("{}" if s[:1] in (":", "*") or re.search(r"[{<\[]", s) else s
                 for s in path.split("?")[0].strip("/").split("/") if s)


def link(entries, specs):
    """Add `spec` to each route entry whose operation is documented. Returns what has no partner:
    {"operations": [...], "routes": [...]}, or None when there is no OpenAPI file to compare with."""
    ops = []
    for spec in specs:
        if spec["kind"] == "openapi":
            for o in spec["operations"]:
                method, _, path = o["op"].partition(" ")
                full = _segments(path)
                ops.append((method, full, full[len(_segments(o["base"])):], dict(
                    path=spec["path"], line=o["line"], op=o["op"], requires=o["requires"])))
    if not ops:
        return None
    used, routes = set(), []
    for e in entries:
        m = _ROUTE.match(e["label"]) if e["kind"] in ("route", "webhook") else None
        if not m:
            continue
        verbs = set((m.group(1) or "ANY").split(","))
        route = _segments(m.group(2))
        same = [i for i, o in enumerate(ops) if o[0] in verbs or verbs & {"ANY", "ALL"}]
        hits = [i for i in same if route in (ops[i][1], ops[i][2])]
        if not hits:  # a router mounted under a prefix that discovery can't see
            tails = [i for i in same if len(route) < len(ops[i][1]) and ops[i][1][len(ops[i][1]) - len(route):] == route]
            words = set(re.split(r"[^A-Za-z0-9]+", e["path"].lower()))
            named = [i for i in tails if ops[i][1][len(ops[i][1]) - len(route) - 1].lower() in words]
            paths = {ops[i][1] for i in named} or ({ops[i][1] for i in tails} if set(route) - {"{}"} else set())
            hits = [i for i in tails if ops[i][1] in paths] if len(paths) == 1 else []
        if hits:
            used.update(hits)
            e["spec"] = [ops[i][3] for i in hits]
        else:
            routes.append({"path": e["path"], "line": e["line"], "label": e["label"]})
    return {"operations": [o[3] for i, o in enumerate(ops) if i not in used], "routes": routes}
