#!/usr/bin/env python3
"""Supply-chain risks that exist before an advisory does, read from manifests and lockfiles.

Dependencies taken from git or a URL, missing or stale lockfiles, unpinned packages with install
scripts, names one edit from a popular package, and dependency-confusion setups.

Usage: python supply_chain.py <project> [--out FILE]
Writes findings (schema/finding.json) to --out. Offline; runs nothing from the project.
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib.common import configure_stdout, iter_files, load_config, read_text, write_json  # noqa: E402
from lib.findings import redact  # noqa: E402
from lib import manifests, sbom  # noqa: E402
from lib.manifests import SECTIONS, load_json  # noqa: E402

LIMIT = 20_000_000  # lockfiles are often far above the usual source-file limit
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
PY_LOCKS = {"Pipfile": ("Pipfile.lock",), "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "pylock.toml")}
PUBLIC_REGISTRIES = ("registry.npmjs.org", "registry.yarnpkg.com")
REPO_HOSTS = ("codeload.github.com", "github.com", "gitlab.com", "bitbucket.org")  # not registries
REGISTRY_FILES = (".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "pnpm-workspace.yaml")
COMMIT = r"[0-9a-f]{40}"

# Deliberately short: the names attackers imitate most. A name on either list is never reported.
POPULAR = {
    "npm": """axios babel-core bcrypt bcryptjs bluebird body-parser chalk cheerio commander
        cookie-parser cross-env cross-fetch dotenv electron esbuild eslint express express-session
        fastify helmet inquirer jsonwebtoken lodash mocha moment mongoose multer mysql2 nodemailer
        nodemon passport postcss prettier prisma puppeteer react react-dom redux request rimraf
        sequelize socket.io stripe tailwindcss typescript underscore uuid validator webpack winston
        yargs""".split(),
    "pypi": """aiohttp ansible attrs beautifulsoup4 bcrypt boto3 botocore celery certifi
        charset-normalizer click colorama cryptography django djangorestframework fastapi flask
        gunicorn httpx idna jinja2 matplotlib numpy openai pandas paramiko pillow protobuf psycopg2
        psycopg2-binary pydantic pyjwt pymongo pytest python-dateutil python-dotenv pyyaml redis
        requests rsa scikit-learn scipy setuptools six sqlalchemy starlette tensorflow torch tqdm
        urllib3 uvicorn werkzeug""".split(),
}
KNOWN = {"npm": {"preact", "mysql", "colors", "color", "args", "tslint", "enquirer", "scrypt", "dotenvx", "tsbuild"},
         "pypi": {"boto", "request", "attr", "psycopg", "scapy", "scrypt"}}


def one_edit(a, b):
    """True when b is one insert, delete, substitution or swap of neighbours away from a."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or (a[i + 2:] == b[i + 2:] and a[i:i + 2] == b[i:i + 2][::-1])
    short, long_ = sorted((a, b), key=len)
    return short[i:] == long_[i + 1:]


def lookalike(eco, name):
    name = name.lower()
    if eco == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    if name.startswith("@") or name in KNOWN[eco] or name in POPULAR[eco]:
        return None
    flat = re.sub(r"[-_.]", "", name)
    for known in POPULAR[eco]:
        if len(known) >= 5 and (one_edit(name, known) or flat == re.sub(r"[-_.]", "", known)):
            return known
    return None


def line_of(text, needle):
    for n, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return n
    return 1


def hide(text):
    """Registry and git URLs may carry a token as the user name, which redact() alone leaves in."""
    return redact(re.sub(r"//[^/@\s\"']+@", "//***@", text))


def finding(rule, severity, confidence, path, text, needle, symbol, title, description, fix):
    """symbol is the package concerned; triage keeps findings about different packages apart."""
    line = line_of(text, needle)
    lines = text.splitlines()
    snippet = lines[line - 1].strip() if lines else ""
    return {"rule_id": "core.deps." + rule, "title": hide(title)[:100], "severity": severity, "confidence": confidence,
            "area": "dependencies", "pack": "core", "source": "pack-script", "tool": "supply_chain",
            "locations": [{"path": path, "start_line": line, "end_line": line, "symbol": hide(symbol),
                           "snippet": hide(snippet)[:300]}],
            "description": hide(description), "fix": fix, "cwe": ["CWE-1357"]}


def find_up(project, folder, names):
    """The first of names in folder or a parent of it inside the project (workspaces share a lockfile)."""
    while True:
        for name in names:
            rpath = (folder + "/" if folder else "") + name
            full = os.path.join(project, rpath)
            if os.path.isfile(full) and not os.path.islink(full):  # a link could point outside the project
                return rpath
        if not folder:
            return None
        folder = os.path.dirname(folder)


def registry_config(project, folder):
    """Text of the nearest file of each kind that can pin a registry."""
    paths = [find_up(project, folder, (name,)) for name in REGISTRY_FILES]
    return "\n".join(read_text(os.path.join(project, p)) for p in paths if p)


def pins_default(config):
    return re.search(r"^(\s*registry\s*=|\s*registry\s+[\"']|npmRegistryServer:)", config, re.M)


def pins_scope(config, scope):
    """"@acme:registry=" in .npmrc or .yarnrc, or an "acme" entry in the other files' scope tables."""
    return scope + ":registry" in config or re.search(
        r"^\s*[\"']?@?%s[\"']?\s*[:=]" % re.escape(scope.lstrip("@")), config, re.M)


def no_lockfile(path, text, needle, fix="Commit the lockfile."):
    return finding("lockfile", "low", "likely", path, text, needle, "lockfile", "No lockfile for %s" % path,
                   "Installs resolve versions afresh, so a newly published malicious release is picked up "
                   "without any change to the repo.", fix)


def stale_lockfile(path, text, needle, lock, names):
    return finding("lockfile", "medium", "likely", path, text, needle, "lockfile",
                   "Lockfile is out of date with %s" % path,
                   "%s differs from %s for: %s. Installs that don't enforce the lockfile resolve these afresh."
                   % (lock, path, ", ".join(names[:8])),
                   "Run the package manager to update the lockfile and commit it.")


def lookalike_name(path, text, needle, name, known):
    return finding("lookalike-name", "medium", "suspected", path, text, needle, name,
                   "Dependency %s is one edit from the popular package %s" % (name, known),
                   "Needs review: typosquatted packages copy a popular name. Check that %s is the "
                   "package you meant and not %s." % (name, known),
                   "Check the publisher and repository; replace it if it was a typo.")


def unpinned_source(path, text, needle, name):
    return finding("unpinned-source", "medium", "likely", path, text, needle, name,
                   "Dependency %s is fetched from a repository or URL" % name,
                   "%s comes from a git or URL reference that can change under the same name, outside "
                   "the registry and its advisories." % name,
                   "Use a registry release, or pin the reference to a full commit SHA.")


def remote_source(spec):
    """True when a package.json version is a git, tarball or shorthand repo reference not pinned by commit."""
    if not re.match(r"(git[+:]|git@|https?:|github:|gitlab:|bitbucket:|(?!\.)[\w.-]+/[\w.-]+(#|$))", spec):
        return False
    return not re.search(r"#[0-9a-f]{40}$", spec)


def check_npm(project, path, text, local):
    data = load_json(text)
    deps = {}
    for section in SECTIONS:
        if isinstance(data.get(section), dict):
            deps.update({k: v for k, v in data[section].items() if isinstance(v, str)})
    if not deps:
        return []
    out = []
    folder = os.path.dirname(path)
    config = registry_config(project, folder)
    for name, spec in deps.items():
        needle = '"%s"' % name
        if remote_source(spec):
            out.append(unpinned_source(path, text, needle, name))
        known = lookalike("npm", name)
        if known and not spec.startswith(("file:", "link:", "workspace:", "npm:")):
            out.append(lookalike_name(path, text, needle, name, known))
        internal = re.search(r"(^|[-_./])(internal|private|corp|intranet)([-_./]|$)", name)
        scope = name.split("/")[0] if name.startswith("@") else None
        pinned = pins_scope(config, scope) if scope else pins_default(config)
        if internal and not pinned and not spec.startswith(("file:", "link:", "workspace:")):
            out.append(finding("confusion", "medium", "suspected", path, text, needle, name,
                               "Internal-looking package %s has no pinned registry" % name,
                               "Needs review: if %s is private and nothing pins its registry, a public package "
                               "with the same name can be installed instead." % name,
                               "Publish under a scope you own and set @scope:registry in .npmrc."))

    lock = find_up(project, folder, NPM_LOCKS)
    if not lock:
        out.append(no_lockfile(path, text, '"dependencies"' if "dependencies" in data else '"devDependencies"',
                               "Commit a lockfile and install with npm ci or the equivalent."))
        return out
    parent = os.path.dirname(lock)
    facts = manifests.js_lock(os.path.basename(lock), read_text(os.path.join(project, lock), LIMIT))
    here = os.path.relpath(folder or ".", parent or ".").replace("\\", "/")
    here = "" if here == "." else here
    root = load_json(read_text(os.path.join(project, parent, "package.json"), LIMIT)) if here else data
    stale = manifests.js_stale(facts, deps, here, root, local)
    if stale:
        out.append(stale_lockfile(path, text, '"%s"' % stale[0], lock, stale))
    for name, spec in deps.items():
        if name in facts.builds and not re.fullmatch(r"=?v?\d+\.\d+\.\d+[\w.+-]*", spec):
            out.append(finding("install-script", "low", "likely", path, text, '"%s"' % name, name,
                               "Unpinned dependency %s runs an install script" % name,
                               "%s runs code at install time and its range %s accepts new releases." % (name, spec),
                               "Pin an exact version, or install with --ignore-scripts where possible."))
    return out


def check_npm_registries(project, path, text):
    """Packages a lockfile resolves from a private registry that the project's settings don't pin."""
    config = registry_config(project, os.path.dirname(path))
    if pins_default(config):
        return []
    out, seen = [], set()
    for needle, name, url in manifests.js_lock(os.path.basename(path), text).resolved:
        m = re.match(r"https?://(?:[^/@]*@)?([^/:]+)", url)
        if not m or m.group(1) in PUBLIC_REGISTRIES + REPO_HOSTS:
            continue
        owner = name.split("/")[0] if name.startswith("@") else name
        if owner in seen or (name.startswith("@") and pins_scope(config, owner)):
            continue
        seen.add(owner)
        out.append(finding("confusion", "medium", "suspected", path, text, needle, owner,
                           "%s comes from a private registry the project doesn't pin" % owner,
                           "Needs review: the lockfile takes %s from %s, but a fresh install without that "
                           "setting would look it up on the public registry." % (name, m.group(1)),
                           "Set the registry for this scope in the project's .npmrc or equivalent."))
    return out[:10]


def check_python(path, text):
    out = []
    name_of_file = os.path.basename(path)
    for name, _, raw in manifests.python_direct(text) if name_of_file in PY_LOCKS else ():
        known = lookalike("pypi", name)
        if known:
            out.append(lookalike_name(path, text, raw, name, known))
    for raw in text.splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        if re.search(r"extra[-_]index[-_]url", line):
            out.append(finding("confusion", "medium", "suspected", path, text, raw, "package index",
                               "Extra package index allows dependency confusion",
                               "Needs review: pip takes the highest version from any configured index, so a public "
                               "package can replace a private one of the same name.",
                               "Use a single index that proxies the public one (--index-url)."))
            continue
        if re.search(r"git\+|(^|[@=\"'\s])https?://\S+\.(tar\.gz|tgz|zip|whl)\b", line):
            index_line = line.startswith(("--index-url", "-i ", "--find-links", "-f "))
            if not index_line and not re.search(r"@[0-9a-f]{40}\b|#sha256=|rev\s*=\s*[\"'][0-9a-f]{40}", line):
                out.append(finding("unpinned-source", "medium", "likely", path, text, raw, line.split()[0],
                                   "Dependency fetched from a repository or URL",
                                   "The reference can change under the same name and is outside the index and "
                                   "its advisories.", "Use an index release, or pin a commit SHA or #sha256= hash."))
            continue
        if not re.fullmatch(r"requirements.*\.txt", name_of_file):
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(\[[^\]]*\])?\s*([<>=~!;@]|$)", line)
        known = m and lookalike("pypi", m.group(1))
        if known:
            out.append(lookalike_name(path, text, raw, m.group(1), known))
    return out


def check_python_lock(project, path, text):
    name, folder = os.path.basename(path), os.path.dirname(path)
    lock = find_up(project, folder, PY_LOCKS[name])
    if not lock:
        poetry = name == "pyproject.toml" and "[tool.poetry" in text
        return [no_lockfile(path, text, "dependencies" if poetry else "[packages]")] if poetry or name == "Pipfile" else []
    parse = sbom.LOCKFILES.get(os.path.basename(lock), (None, None))[1]
    if not parse:  # pdm.lock and pylock.toml may leave optional groups out
        return []
    def norm(n):
        return re.sub(r"[-_.]+", "-", n).lower()
    locked, lock_text = {}, read_text(os.path.join(project, lock), LIMIT)
    try:
        for pkg, version, _ in parse(lock_text):
            locked.setdefault(norm(pkg), set()).add(version)
    except (ValueError, TypeError, AttributeError):
        return []
    own = manifests.toml_name(text, "project") or manifests.toml_name(text, "tool.poetry")
    own = norm(own) if own else None
    parent = os.path.dirname(lock)
    if not locked:
        return []
    if parent != folder:  # a parent's lockfile covers only the uv workspace members it lists by folder
        member = os.path.relpath(folder, parent or ".").replace("\\", "/")
        if not re.search(r'^source = \{ (editable|virtual|directory) = "%s" \}' % re.escape(member), lock_text, re.M):
            return []
    stale = []
    for pkg, spec, raw in manifests.python_direct(text):
        exact = re.fullmatch(r"==\s*(\d+\.\d+\.\d+)", spec)
        if norm(pkg) == own or re.search(r"\b(git|path|file|url)\s*=|@", spec):
            continue
        if norm(pkg) not in locked or (exact and exact.group(1) not in locked[norm(pkg)]):
            stale.append((pkg, raw))
    return [stale_lockfile(path, text, stale[0][1], lock, [pkg for pkg, _ in stale])] if stale else []


def check_cargo(project, path, text):
    folder, deps = os.path.dirname(path), manifests.cargo_direct(text)
    out = [unpinned_source(path, text, raw, name or raw.split("=")[0].strip()) for name, spec, raw in deps
           if re.search(r"\bgit\s*=", spec) and not re.search(r'\brev\s*=\s*"%s"' % COMMIT, spec)]
    lock = find_up(project, folder, ("Cargo.lock",))
    if not lock:
        binary = "[[bin]]" in text or os.path.isfile(os.path.join(project, folder, "src", "main.rs"))
        return out + ([no_lockfile(path, text, "dependencies]")] if deps and binary else [])
    locked = {n for n, _, _ in sbom.LOCKFILES["Cargo.lock"][1](read_text(os.path.join(project, lock), LIMIT))}
    stale = [(name, raw) for name, _, raw in deps if name and name not in locked]
    if stale and manifests.toml_name(text, "package") in locked:
        out.append(stale_lockfile(path, text, stale[0][1], lock, [n for n, _ in stale]))
    return out


def check_gemfile(project, path, text):
    folder, deps = os.path.dirname(path), manifests.gemfile_direct(text)
    out = [unpinned_source(path, text, raw, name) for name, spec, raw in deps
           if re.search(r"\b(git|github|gist|bitbucket|gitlab)(:|\s*=>)", spec)
           and not re.search(r"\bref(:|\s*=>)\s*[\"']%s" % COMMIT, spec)]
    lock = (folder + "/" if folder else "") + "Gemfile.lock"
    full = os.path.join(project, lock)
    if not os.path.isfile(full) or os.path.islink(full):
        gem = any(f.endswith(".gemspec") for f in os.listdir(os.path.join(project, folder)))
        return out + ([no_lockfile(path, text, deps[0][2])] if deps and not gem else [])
    locked = manifests.gemfile_locked(read_text(full, LIMIT))
    conditional = re.search(r"^\s*(if|unless|case)\b|^\s*gem\b.*\s(if|unless)\s", text, re.M)
    stale = [(name, raw) for name, _, raw in deps if name not in locked]
    if locked and stale and not conditional:  # Ruby decides at install time which branch applies
        out.append(stale_lockfile(path, text, stale[0][1], lock, [n for n, _ in stale]))
    return out


def check_composer(project, path, text):
    folder, data = os.path.dirname(path), load_json(text)
    deps = manifests.composer_direct(data)
    out = [unpinned_source(path, text, '"%s"' % name, name) for name, spec in deps.items()
           if name != "roave/security-advisories" and spec.startswith("dev-")  # published as a branch only
           and not re.search(r"#%s$" % COMMIT, spec)]
    lock = (folder + "/" if folder else "") + "composer.lock"
    full = os.path.join(project, lock)
    if not os.path.isfile(full) or os.path.islink(full):
        return out + ([no_lockfile(path, text, '"require')] if deps and data.get("type") == "project" else [])
    locked = manifests.composer_locked(read_text(full, LIMIT))
    stale = [n for n in deps if n.lower() not in locked]
    if locked and stale:
        out.append(stale_lockfile(path, text, '"%s"' % stale[0], lock, stale))
    return out


def check_go(project, path, text):
    folder, deps = os.path.dirname(path), manifests.go_direct(text)
    if not deps or find_up(project, folder, ("go.work",)):  # a workspace keeps sums in go.work.sum too
        return []
    lock = (folder + "/" if folder else "") + "go.sum"
    full = os.path.join(project, lock)
    if not os.path.isfile(full) or os.path.islink(full):
        return [no_lockfile(path, text, deps[0][2], "Run go mod tidy and commit go.sum.")]
    sums = {tuple(line.split()[:2]) for line in read_text(full, LIMIT).splitlines()}
    stale = [(mod, raw) for mod, ver, raw in deps if not {(mod, ver), (mod, ver + "/go.mod")} & sums]
    return [stale_lockfile(path, text, stale[0][1], lock, [m for m, _ in stale])] if stale else []


OTHER_MANIFESTS = {"Cargo.toml": check_cargo, "Gemfile": check_gemfile, "composer.json": check_composer,
                   "go.mod": check_go}


def audit(project, excludes=None):
    findings, locks = [], set()
    local = {load_json(read_text(apath, LIMIT)).get("name") for path, apath in iter_files(project, excludes, max_bytes=LIMIT)
             if os.path.basename(path) == "package.json"}
    local = {n for n in local if isinstance(n, str)}
    for path, apath in iter_files(project, excludes, max_bytes=LIMIT):
        name = os.path.basename(path)
        if name == "package.json":
            findings += check_npm(project, path, read_text(apath, LIMIT), local)
            # iter_files leaves lockfiles out, so reach them from their manifest
            lock = find_up(project, os.path.dirname(path), NPM_LOCKS)
            if lock and lock not in locks:
                locks.add(lock)
                findings += check_npm_registries(project, lock, read_text(os.path.join(project, lock), LIMIT))
        elif re.fullmatch(r"requirements.*\.txt", name) or name in ("pyproject.toml", "Pipfile", "pip.conf"):
            text = read_text(apath, LIMIT)
            findings += check_python(path, text)
            if name in PY_LOCKS:
                findings += check_python_lock(project, path, text)
        elif name in OTHER_MANIFESTS:
            findings += OTHER_MANIFESTS[name](project, path, read_text(apath, LIMIT))
    return findings


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project")
    ap.add_argument("--out")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    findings = audit(project, load_config(project).get("exclude"))
    if args.out:
        write_json(args.out, findings)
    else:
        print(json.dumps(findings, indent=2))
    print("supply_chain: %d findings" % len(findings), file=sys.stderr)


if __name__ == "__main__":
    main()
