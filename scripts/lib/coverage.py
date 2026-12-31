"""Entry point inventory: static discovery (recon) and review coverage (report).

recon.py calls discover() per source file. The reviewer writes coverage.json with a status per
entry; report.py calls merge() so any entry the reviewer did not mark counts as not reviewed.
Discovery is pattern based: dynamic registration, plugins and config-driven routes are missed.
"""
import re

KINDS = ("route", "webhook", "server-action", "rpc", "job", "mcp-tool", "other")
STATUSES = ("reviewed", "excluded", "not-reviewed")
MAX_ENTRIES = 2000

_JS_ROUTE = re.compile(
    r"\b(?:app|api|server|fastify|hono|\w*[rR]outer|\w*[aA]pp)\.(get|post|put|patch|delete|all|head|options)"
    r"\s*\(\s*['\"`]([^'\"`]*)")
# const tickets = Router(): any name can hold a router
_JS_ROUTER = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:new\s+)?(?:express\.)?(?:Router|Hono|express|[fF]astify)\s*\(")
_PY_ROUTE = re.compile(r"^\s*@\w+\.(route|get|post|put|patch|delete|api_route|websocket)\(\s*['\"]([^'\"]*)")
_PY_METHODS = re.compile(r"methods\s*=\s*[\[(]([^\])]*)")
_DJANGO = re.compile(r"\b(?:re_)?path\(\s*r?['\"]([^'\"]*)['\"]\s*,\s*(?!include\b)([\w.]+)")
_EXPORT_METHOD = re.compile(r"^\s*export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
_EXPORT_DEFAULT = re.compile(r"^\s*export\s+default\b")
_EXPORT_FN = re.compile(r"^\s*export\s+(?:async\s+function\s+|function\s+|const\s+)(\w+)")
_USE_SERVER = re.compile(r"""^\s*['"]use server['"]""")
_FN_NAME = re.compile(r"(?:function\s+(\w+)|(?:const|let)\s+(\w+)\s*=)")
_TRPC = re.compile(r"^\s*(\w+)\s*:\s*\w*[pP]rocedure\b")
_SQL_FN = re.compile(r"\bcreate\s+(?:or\s+replace\s+)?function\s+([\w.\"]+)", re.I)
_EDGE = re.compile(r"^\s*(?:Deno\.serve|serve)\s*\(")
_MCP_JS = re.compile(r"\.(?:tool|registerTool)\s*\(\s*['\"`]([^'\"`]+)")
_MCP_PY = re.compile(r"^\s*@\w+\.tool\b")
_PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)")
_JOBS = [
    (re.compile(r"\bcron\.schedule\s*\(\s*['\"`]([^'\"`]+)"), "cron %s"),
    (re.compile(r"\bnew\s+Worker\s*\(\s*['\"`]([^'\"`]+)"), "worker %s"),
    (re.compile(r"\b\w*[qQ]ueue\.process\s*\(\s*['\"`]?([\w:-]*)"), "queue %s"),
    (re.compile(r"\binngest\.createFunction\s*\(\s*\{\s*id\s*:\s*['\"`]([^'\"`]+)"), "inngest %s"),
    (re.compile(r"^\s*(?:async\s+)?scheduled\s*\(()"), "scheduled handler%s"),
    (re.compile(r"^\s*@(?:\w+\.)?(?:shared_task|task|scheduled_job|periodic_task)\b()"), "task%s"),
]
_PAGES_FN = re.compile(r"\bexport\s+(?:(?:async\s+)?function\s*\*?\s*|(?:const|let|var)\s+)onRequest"
                       r"(Get|Post|Put|Patch|Delete|Head|Options)?\b")
_WORKER = re.compile(r"^[ \t]*export\s+default\s*\{", re.M)
_WORKER_FETCH = re.compile(r"(?:^|[{,])[ \t]*(?:async\s+)?fetch\s*(?:\([^)]*\)\s*(?::[^{;]{1,80})?\{|[:,}])", re.M)
_IPC = re.compile(r"\bipcMain\.(?:handle|handleOnce|on|once)\s*\(\s*['\"`]?([\w:./-]+)")
# a link that opens a mobile app: any page or app can send one
_JS_LINK = re.compile(r"\bLinking\.(?:addEventListener|getInitialURL)\s*\(|\buse(?:Linking)?URL\s*\(\s*\)")
_DART_LINK = re.compile(r"\b(?:uriLinkStream|allUriLinkStream|linkStream|getInitialLink|getInitialUri)\b")
_JS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
# the path must start with "/", which leaves out r.Header.Get("Accept") and http.Get("https://...")
_GO_ROUTE = re.compile(r"\b\w+\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Get|Post|Put|Patch|Delete|Head|Options|All)"
                       r"\(\s*\"(/[^\"]*)\"\s*,")
_GO_HANDLE = re.compile(r"\.(?:HandleFunc|Handle)\(\s*\"(?:([A-Z]+) )?([^\" /]*/[^\"]*)\"")  # net/http, gorilla

_JAVA_ROUTE = re.compile(r"^\s*@(Get|Post|Put|Patch|Delete|Request)Mapping\b(?:\s*\((.*))?")
_JAVA_PATH = re.compile(r"(?:^|\b(?:value|path)\s*=)\s*(?:(?:\{|\[|arrayOf\()\s*)?\"([^\"]*)\"")
_JAVA_VERB = re.compile(r"\bRequestMethod\.([A-Z]+)")
_JAVA_TYPE = re.compile(r"\b(?:class|interface)\s+\w")
_JAVA_FN = re.compile(r"^[^@(\n]*\b(\w+)\(")
_JAVA_JOB = re.compile(r"^\s*@(Scheduled|KafkaListener|RabbitListener|JmsListener|SqsListener)\b")


def _java_mapping(lines, i):
    """(verb, path, on_type) of the Spring mapping annotation at lines[i], else None."""
    m = _JAVA_ROUTE.match(lines[i])
    if not m:
        return None
    args = m.group(2) or ""
    if m.group(2) is not None and ")" not in args:  # arguments on the next lines
        args = " ".join([args] + lines[i + 1:i + 6])
    path = _JAVA_PATH.search(args)
    verbs = _JAVA_VERB.findall(args) if m.group(1) == "Request" else [m.group(1).upper()]
    target = next((l for l in lines[i + 1:i + 12] if _JAVA_TYPE.search(l) or l.rstrip().endswith(("{", ";"))), "")
    on_type = m.group(1) == "Request" and bool(_JAVA_TYPE.search(lines[i] + target))
    return ",".join(verbs) or "ANY", path.group(1) if path else "", on_type


def _route_path(rpath):
    """URL path implied by file-system routing (Next.js, SvelteKit), else None."""
    for rx in (r"(?:^|/)app(/.*)?/route\.[jt]sx?$", r"(?:^|/)pages(/api/.*?)(?:/index)?\.[jt]sx?$",
               r"(?:^|/)routes(/.*)?/\+server\.[jt]s$"):
        m = re.search(rx, rpath)
        if m:
            return m.group(1) or "/"
    return None


def _pages_path(rpath):
    """URL path of a Cloudflare Pages Function: functions/api/[id].js -> /api/:id, else None."""
    m = re.search(r"(?:^|/)functions/(.+)\.[cm]?[jt]sx?$", rpath)
    if not m or re.search(r"(?:^|/)supabase/functions/", rpath):
        return None
    parts = m.group(1).split("/")
    if parts[-1] == "index":
        parts.pop()
    elif parts[-1] == "_middleware":
        parts[-1] = "* (middleware)"
    return "/" + "/".join(re.sub(r"^\[(\w+)\]$", r":\1", re.sub(r"^\[\[(\w+)\]\]$", r":\1*", p)) for p in parts)


def _comment(line):
    s = line.lstrip()
    return s.startswith(("//", "#", "*", "/*", "--"))


def _kind(label):
    return "webhook" if "webhook" in label.lower() or "/hooks/" in label.lower() else "route"


def discover(rpath, text):
    """Return [{kind, path, line, label}] for entry points found in one file."""
    lines = text.splitlines()
    out = []

    def add(kind, i, label):
        out.append({"kind": kind, "path": rpath, "line": i + 1, "label": label.strip()[:120]})

    ext = rpath[rpath.rfind("."):].lower() if "." in rpath else ""
    is_js, is_py, is_sql = ext in _JS_EXTS, ext == ".py", ext == ".sql"
    is_go = ext == ".go" and not rpath.endswith("_test.go")
    is_java = ext in (".java", ".kt") and not re.search(r"(?:^|/)src/\w*[tT]est/", rpath)
    prefix = ""  # path of the Spring controller the current method belongs to
    fs_route = _route_path(rpath) if is_js else None
    first = next((l for l in lines if l.strip() and not _comment(l)), "")
    actions_file = is_js and bool(_USE_SERVER.match(first))
    edge_fn = re.search(r"(?:^|/)supabase/functions/([^/]+)/index\.[jt]s$", rpath)
    pages_fn = _pages_path(rpath) if is_js else None
    routers = sorted(set(_JS_ROUTER.findall(text))) if is_js else []
    named_route = re.compile(r"\b(?:%s)\.(get|post|put|patch|delete|all|head|options)\s*\(\s*['\"`]([^'\"`]*)"
                             % "|".join(routers)) if routers else _JS_ROUTE
    worker = _WORKER.search(text) if is_js else None
    if worker:
        m = _WORKER_FETCH.search(text, worker.end() - 1)
        if m:
            line = text.count("\n", 0, text.index("fetch", m.start()))
            if not _comment(lines[line]):
                add("route", line, "worker fetch")
    pages_api = fs_route is not None and "/pages/api" in "/" + rpath

    for i, line in enumerate(lines):
        if _comment(line):
            continue
        if is_js:
            m = _JS_ROUTE.search(line) or named_route.search(line)
            if m:
                label = "%s %s" % (m.group(1).upper(), m.group(2))
                add(_kind(label), i, label)
            m = _EXPORT_METHOD.match(line)
            if m and (fs_route or not actions_file):
                label = "%s %s" % (m.group(1), fs_route or rpath)
                add(_kind(label), i, label)
            if pages_api and _EXPORT_DEFAULT.match(line):
                add(_kind(fs_route), i, "ANY %s" % fs_route)
            if actions_file:
                m = _EXPORT_FN.match(line)
                if m and not _EXPORT_METHOD.match(line):
                    add("server-action", i, m.group(1))
            elif _USE_SERVER.match(line):
                name = next((n for j in range(i - 1, max(i - 6, -1), -1)
                             for n in [_FN_NAME.search(lines[j])] if n), None)
                add("server-action", i, (name.group(1) or name.group(2)) if name else "inline action")
            m = _PAGES_FN.search(line) if pages_fn else None
            if m:
                label = "%s %s" % ((m.group(1) or "any").upper(), pages_fn)
                add(_kind(label), i, label)
            m = _IPC.search(line)
            if m:
                add("rpc", i, "ipc %s" % m.group(1))
            if _JS_LINK.search(line):
                add("other", i, "app link")
            m = _TRPC.match(line)
            if m:
                add("rpc", i, "procedure %s" % m.group(1))
            if edge_fn and _EDGE.match(line):
                add(_kind(edge_fn.group(1)), i, "edge function %s" % edge_fn.group(1))
            m = _MCP_JS.search(line)
            if m:
                add("mcp-tool", i, m.group(1))
        elif is_py:
            m = _PY_ROUTE.match(line)
            if m:
                verb = m.group(1)
                if verb in ("route", "api_route"):
                    mm = _PY_METHODS.search(line)
                    verb = ",".join(re.findall(r"\w+", mm.group(1))).upper() if mm else "GET"
                label = "%s %s" % (verb.upper(), m.group(2))
                add(_kind(label), i, label)
            if _MCP_PY.match(line):
                name = next((d.group(1) for d in map(_PY_DEF.match, lines[i + 1:i + 6]) if d), "tool")
                add("mcp-tool", i, name)
            if rpath.endswith("urls.py"):
                m = _DJANGO.search(line)
                if m:
                    label = "/%s -> %s" % (m.group(1).lstrip("^/"), m.group(2))
                    add(_kind(label), i, label)
        elif is_go:
            m = _GO_ROUTE.search(line) or _GO_HANDLE.search(line)
            if m:
                label = "%s %s" % ((m.group(1) or "any").upper(), m.group(2))
                add(_kind(label), i, label)
        elif is_java:
            m = _java_mapping(lines, i)
            if m and m[2]:
                prefix = m[1]
            elif m:
                label = "%s /%s" % (m[0], "/".join(p.strip("/") for p in (prefix, m[1]) if p.strip("/")))
                add(_kind(label), i, label)
            m = _JAVA_JOB.match(line)
            if m:
                name = next((d.group(1) for d in map(_JAVA_FN.search, lines[i + 1:i + 6]) if d), "")
                add("job", i, "%s %s" % (m.group(1), name))
        elif ext == ".dart":
            if _DART_LINK.search(line):
                add("other", i, "app link")
        elif is_sql:
            m = _SQL_FN.search(line)
            if m:
                add("rpc", i, "function %s" % m.group(1).replace('"', ""))
        if is_js or is_py:
            for rx, fmt in _JOBS:
                m = rx.search(line)
                if m:
                    add("job", i, fmt % (" " + m.group(1) if m.group(1) else ""))
                    break
    return out


def is_pages_function(entry):
    return _pages_path(entry["path"]) is not None and entry["kind"] in ("route", "webhook")


def _norm(path):
    p = str(path).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def merge(entries, coverage):
    """Combine discovered entries with the reviewer's coverage.json.

    coverage: {"entries": [{path, line?, status, reason?, kind?, label?}]} or None.
    A mark with a line matches the discovered entry at that path and line, or adds a new
    entry the reviewer found. A mark without a line applies to every discovered entry in
    that file that has no line-specific mark. Unmarked entries are not reviewed.
    Returns {"rows": [...], "problems": [...]}.
    """
    rows = [dict(e, status="not-reviewed", source="recon") for e in entries]
    problems = []
    marks = (coverage or {}).get("entries") if isinstance(coverage, dict) else None
    if coverage is not None and not isinstance(marks, list):
        problems.append("coverage.json has no entries list")
        marks = []
    by_line = {(r["path"], r["line"]): r for r in rows}
    file_marks = {}
    for n, m in enumerate(marks or []):
        if not isinstance(m, dict) or not isinstance(m.get("path"), str) or not m["path"].strip():
            problems.append("entry %d: needs a path" % n)
            continue
        status = m.get("status")
        if status not in STATUSES:
            problems.append("entry %d (%s): status must be one of %s" % (n, m["path"], ", ".join(STATUSES)))
            continue
        reason = m.get("reason") if isinstance(m.get("reason"), str) else ""
        if status == "excluded" and not reason.strip():
            problems.append("entry %d (%s): excluded needs a reason" % (n, m["path"]))
            continue
        path = _norm(m["path"])
        line = m.get("line")
        if line is None:
            file_marks[path] = (status, reason)
            continue
        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            problems.append("entry %d (%s): line must be a positive integer" % (n, path))
            continue
        row = by_line.get((path, line))
        if row is None:
            kind = m.get("kind") if m.get("kind") in KINDS else "other"
            label = m.get("label") if isinstance(m.get("label"), str) else ""
            row = {"kind": kind, "path": path, "line": line, "label": label[:120], "source": "reviewer"}
            rows.append(row)
            by_line[(path, line)] = row
        row["status"], row["marked"] = status, True
        if reason:
            row["reason"] = reason[:300]
    for row in rows:
        if not row.pop("marked", False) and row["path"] in file_marks:
            row["status"], reason = file_marks[row["path"]]
            if reason:
                row["reason"] = reason[:300]
    return {"rows": rows, "problems": problems}


def counts(rows):
    out = {}
    for r in rows:
        k = out.setdefault(r["kind"], {s: 0 for s in STATUSES})
        k[r["status"]] += 1
    return out
