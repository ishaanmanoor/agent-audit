"""What manifests ask for directly, and what lockfiles record about it. Read as data; nothing is run.

sbom.py lists every locked package and version. This module answers the narrower questions the
supply-chain check asks: which direct dependencies, which sources, and does the lockfile know them.
"""
import json
import re
from urllib.parse import unquote

SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")


def load_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def load_jsonc(text):
    """JSON with trailing commas; strings are matched first so a comma inside one is kept."""
    return load_json(re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', lambda m: m.group(1) or "", text))


def pnpm_json(text):
    """pnpm-lock.yaml v13 holds JSON, after a YAML document that lists only pnpm itself. {} for older files."""
    m = re.search(r"^\{$", text, re.M)
    return load_jsonc(text[m.start():]) if m else {}


def _merged(entry, sections=SECTIONS):
    out = {}
    for section in sections:
        out.update(entry[section] if isinstance(entry.get(section), dict) else {})
    return out


# ---------- npm, pnpm, yarn, bun ----------

class JsLock:
    def __init__(self):
        self.importers = {}      # workspace folder ("" is the root) -> {name: range it was locked for}
        self.descriptors = None  # yarn records no folders, only the set of "name@range" it resolved
        self.overridden = set()  # names whose recorded range is an override, not package.json's
        self.builds = set()      # packages marked as running an install script
        self.resolved = []       # (text to locate it by, name, url)


def _package_lock(text, lock):
    packages = load_json(text).get("packages")
    for key, meta in (packages.items() if isinstance(packages, dict) else ()):
        if not isinstance(meta, dict):
            continue
        if "node_modules/" not in key:
            lock.importers[key] = _merged(meta)
            continue
        if meta.get("hasInstallScript") and key.count("node_modules/") == 1 and key.startswith("node_modules/"):
            lock.builds.add(key[len("node_modules/"):])
        if isinstance(meta.get("resolved"), str):
            lock.resolved.append(('"%s"' % key, key.rsplit("node_modules/", 1)[1], meta["resolved"]))


def _bun_lock(text, lock):
    data = load_jsonc(text)
    workspaces, packages = data.get("workspaces"), data.get("packages")
    for key, meta in (workspaces.items() if isinstance(workspaces, dict) else ()):
        if isinstance(meta, dict):
            lock.importers[key] = _merged(meta)
    for key, item in (packages.items() if isinstance(packages, dict) else ()):
        if isinstance(item, list) and len(item) > 1 and all(isinstance(i, str) for i in item[:2]) and item[1]:
            lock.resolved.append(('"%s": [' % key, item[0][:item[0].rfind("@")] or key, item[1]))


def _yaml_entries(text):
    """(path of keys, value, line) for the plain block mappings pnpm writes."""
    stack = []
    for line in text.splitlines():
        m = re.match(r"^( *)([^\s#-].*?):(?: +(.*))?$", line)
        if not m:
            continue
        depth = len(m.group(1))
        while stack and stack[-1][0] >= depth:
            stack.pop()
        stack.append((depth, m.group(2).strip("'\"")))
        yield tuple(k for _, k in stack), (m.group(3) or "").strip().strip("'\""), line


PNPM_KEY = r"/?((?:@[^/@]+/)?[^@/(]+)[@/]\d"


def _pnpm_json_lock(data, lock):
    settings, projects, packages = (data.get(k) if isinstance(data.get(k), dict) else {}
                                    for k in ("settings", "projects", "packages"))
    lock.overridden = {_overridden_name(k) for k in _merged(settings, ("overrides",))}
    for folder, meta in projects.items():
        if isinstance(meta, dict):
            lock.importers["" if folder == "." else folder] = {
                n: v.get("specifier") if isinstance(v, dict) else v  # a bare string is both range and version
                for n, v in _merged(meta).items()}
    for key, meta in packages.items():
        m = re.match(PNPM_KEY, key)
        if m and isinstance(meta, dict) and isinstance(meta.get("tarball"), str):
            lock.resolved.append(('"%s"' % key, m.group(1), meta["tarball"]))


def _pnpm_lock(text, lock):
    data = pnpm_json(text)
    if data:
        return _pnpm_json_lock(data, lock)
    for path, value, line in _yaml_entries(text):
        if path[0] == "overrides" and len(path) == 2:
            lock.overridden.add(_overridden_name(path[1]))
        elif path[0] == "packages" and len(path) == 3:
            m = re.match(PNPM_KEY, path[1])
            if m and path[2] == "requiresBuild" and value == "true":
                lock.builds.add(m.group(1))
            url = re.search(r"\btarball: *['\"]?(https?://[^\s,}'\"]+)", value) if path[2] == "resolution" else None
            if m and url:
                lock.resolved.append((path[1], m.group(1), url.group(1)))
        else:
            folder, rest = (path[1], path[2:]) if path[0] == "importers" and len(path) > 1 else (".", path)
            if len(rest) == 2 and rest[0] == "specifiers":                     # lockfile v5
                name = rest[1]
            elif len(rest) == 3 and rest[0] in SECTIONS and rest[2] == "specifier":  # v6 and later
                name = rest[1]
            else:
                continue
            lock.importers.setdefault("" if folder == "." else folder, {})[name] = value


def _yarn_lock(text, lock):
    lock.descriptors = set()
    for block in re.split(r"\n(?=\S)", text):
        head = block.split("\n", 1)[0]
        if not head.endswith(":") or head.startswith(("#", "__metadata")):
            continue
        wanted = [d.strip() for d in head[:-1].replace('"', "").split(",")]
        lock.descriptors.update(wanted)
        name, _, spec = wanted[0][1:].partition("@")
        name = wanted[0][0] + name
        if re.search(r"[:/]", spec[4:] if spec.startswith("npm:") else spec):
            continue  # a repository or URL reference, which the manifest check covers
        url = re.search(r'^\s+resolved "(https?://[^"#]+)', block, re.M)
        archive = re.search(r'^\s+resolution: .*::__archiveUrl=([^"&\s]+)', block, re.M)
        if url or archive:
            lock.resolved.append((head, name, url.group(1) if url else unquote(archive.group(1))))


JS_LOCKS = {"package-lock.json": _package_lock, "npm-shrinkwrap.json": _package_lock,
            "pnpm-lock.yaml": _pnpm_lock, "yarn.lock": _yarn_lock, "bun.lock": _bun_lock}


def js_lock(filename, text):
    lock = JsLock()
    if filename in JS_LOCKS:
        JS_LOCKS[filename](text, lock)
    return lock


def _overridden_name(key):
    """The package an override key ends at: "a>@s/b@^1" and "a/**/@s/b" both name @s/b."""
    m = re.search(r"((?:@[^/@>]+/)?[^/@>]+)(?:@[^>]*)?$", key)
    return m.group(1) if m else key


def _yarn_member(root, here):
    """Is folder `here` the lockfile's own folder or one of the root manifest's workspaces?"""
    globs = root.get("workspaces")
    globs = globs.get("packages") if isinstance(globs, dict) else globs
    for glob in globs if isinstance(globs, list) else ():
        glob = re.sub(r"^\./|/$", "", str(glob))
        pattern = "".join({"**": ".*", "*": "[^/]*"}.get(p, re.escape(p)) for p in re.split(r"(\*\*|\*)", glob))
        if re.fullmatch(pattern, here):
            return True
    return not here


def js_stale(lock, deps, here, root, local):
    """Direct dependencies whose current range the lockfile was not made for.

    here: the manifest's folder relative to the lockfile. root: the manifest beside the lockfile.
    local: names of the project's own packages, which yarn leaves out."""
    if lock.descriptors is None:
        locked = lock.importers.get(here)
        return [] if locked is None else sorted(
            n for n, spec in deps.items()
            if locked.get(n) != spec and n not in lock.overridden and not spec.startswith("link:"))
    if not lock.descriptors or not _yarn_member(root, here):
        return []
    skip = local | {_overridden_name(k) for k in _merged(root, ("resolutions",))}
    return sorted(n for n, spec in deps.items() if n not in skip and spec and not re.search(r"[:/]", spec)
                  and not {"%s@%s" % (n, spec), "%s@npm:%s" % (n, spec)} & lock.descriptors)


# ---------- TOML manifests (Python 3.9 has no tomllib) ----------

def _toml_lines(text):
    """(table, line without its comment, raw line)"""
    table, depth = "", 0
    for raw in text.splitlines():
        line = re.sub(r"""("[^"]*"|'[^']*')|#.*""", lambda m: m.group(1) or "", raw).strip()
        m = re.match(r"^\[\[?([^\[\]]+)\]\]?$", line)
        if m and depth <= 0:
            table, depth = m.group(1).strip().replace('"', ""), 0
            continue
        bare = re.sub(r"\"[^\"]*\"|'[^']*'", "", line)
        depth += bare.count("[") - bare.count("]")
        if line:
            yield table, line, raw


def toml_name(text, table):
    """The name a manifest gives its own package."""
    for where, line, _ in _toml_lines(text):
        m = re.match(r"""name\s*=\s*["']([^"']+)["']""", line)
        if m and where == table:
            return m.group(1)
    return None


def python_direct(text):
    """(name, version constraint, raw line) from pyproject.toml or Pipfile."""
    out, inside = [], False
    for table, line, raw in _toml_lines(text):
        if table in ("packages", "dev-packages") or re.fullmatch(r"tool\.poetry\.(.+\.)?(dev-)?dependencies", table):
            m = re.match(r"""["']?([A-Za-z0-9][\w.-]*)["']?\s*=\s*(.*)""", line)
            if m and m.group(1) != "python":
                out.append((m.group(1), m.group(2).strip("\"'"), raw))
            continue
        listed = (table == "project" and re.match(r"dependencies\s*=", line)
                  or table == "tool.uv" and re.match(r"dev-dependencies\s*=", line)
                  or table in ("project.optional-dependencies", "dependency-groups") and re.match(r"[^\[{]+=\s*\[", line))
        if not (inside or listed):
            continue
        value = re.sub(r"\{[^}]*\}", "", line if inside else line.split("=", 1)[1])
        for quoted in re.findall(r"\"([^\"]*)\"|'([^']*)'", value):
            m = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)", quoted[0] or quoted[1])
            if m:
                out.append((m.group(1), m.group(2).strip(), raw))
        inside = "]" not in re.sub(r"\"[^\"]*\"|'[^']*'", "", value)
    return out


def cargo_direct(text):
    """(crate name or None when the workspace decides it, spec, raw line)"""
    out, tables = [], {}
    for table, line, raw in _toml_lines(text):
        m = re.match(r"^(?:(workspace|target\..+)\.)?(?:dev-|build-)?dependencies(?:\.([\w-]+))?$", table)
        if not m:
            continue
        if m.group(2):  # [dependencies.name]
            tables.setdefault((table, m.group(1), m.group(2)), []).append((line, raw))
            continue
        entry = re.match(r"([\w-]+)\s*(\.workspace)?\s*=\s*(.*)", line)
        if entry:
            spec = "workspace = true" if entry.group(2) else entry.group(3)
            out.append((m.group(1), entry.group(1), spec, raw))
    for (_, scope, name), lines in tables.items():
        out.append((scope, name, "\n".join(l for l, _ in lines), lines[0][1]))
    result = []
    for scope, name, spec, raw in out:
        renamed = re.search(r'\bpackage\s*=\s*"([^"]+)"', spec)
        unknown = scope == "workspace" or re.search(r"\bworkspace\s*=\s*true", spec)
        result.append((None if unknown else renamed.group(1) if renamed else name, spec, raw))
    return result


# ---------- Ruby, PHP, Go ----------

def gemfile_direct(text):
    """(gem, options, raw line); a gem call may continue over lines ending in a comma."""
    out, lines = [], text.splitlines()
    for i, raw in enumerate(lines):
        m = re.match(r"""\s*gem[\s(]+["']([\w.-]+)["'](.*)""", raw)
        if not m:
            continue
        rest = m.group(2)
        while rest.rstrip().endswith(",") and i + 1 < len(lines):
            i += 1
            rest = rest.rstrip() + " " + lines[i].strip()
        out.append((m.group(1), rest, raw))
    return out


def gemfile_locked(text):
    block = re.search(r"^DEPENDENCIES\n((?:  .*\n?)*)", text, re.M)
    return {re.match(r"  ([^\s(!]*)", line).group(1) for line in block.group(1).splitlines()} if block else set()


def composer_direct(data):
    return {n: v for n, v in _merged(data, ("require", "require-dev")).items() if "/" in n and isinstance(v, str)}


def composer_locked(text):
    data, names = load_json(text), set()
    for section in ("packages", "packages-dev"):
        for p in data[section] if isinstance(data.get(section), list) else ():
            if isinstance(p, dict):
                names.add(str(p.get("name")).lower())
                names.update(n.lower() for n in _merged(p, ("replace", "provide")))
    return names


def go_direct(text):
    """(module, version, raw line) for requirements that go.sum must cover: not excluded, not replaced."""
    text = re.sub(r"^exclude\s*(\([^)]*\)|.*)", "", text, flags=re.M)
    replaced = set(re.findall(r"^\s*(?:replace\s+)?(\S+)(?:\s+v\S+)?\s+=>", text, re.M))
    found = re.finditer(r"^\s*(?:require\s+)?([\w.-]+\.[a-z]{2,}/\S+)\s+(v\d\S*)\s*(?://.*)?$", text, re.M)
    return [(m.group(1), m.group(2), m.group(0).strip("\n")) for m in found if m.group(1) not in replaced]
