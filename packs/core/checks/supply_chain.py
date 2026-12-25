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

LIMIT = 20_000_000  # lockfiles are often far above the usual source-file limit
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
PY_LOCKS = {"Pipfile": ("Pipfile.lock",), "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "pylock.toml")}
PUBLIC_REGISTRIES = ("registry.npmjs.org", "registry.yarnpkg.com")
SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")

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


def load_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def remote_source(spec):
    """True when a package.json version is a git, tarball or shorthand repo reference not pinned by commit."""
    if not re.match(r"(git[+:]|git@|https?:|github:|gitlab:|bitbucket:|[\w.-]+/[\w.-]+(#|$))", spec):
        return False
    return not re.search(r"#[0-9a-f]{40}$", spec)


def check_npm(project, path, text):
    data = load_json(text)
    deps = {}
    for section in SECTIONS:
        if isinstance(data.get(section), dict):
            deps.update({k: v for k, v in data[section].items() if isinstance(v, str)})
    if not deps:
        return []
    out = []
    folder = os.path.dirname(path)
    npmrc_path = find_up(project, folder, (".npmrc",))
    npmrc = read_text(os.path.join(project, npmrc_path)) if npmrc_path else ""
    for name, spec in deps.items():
        needle = '"%s"' % name
        if remote_source(spec):
            out.append(finding("unpinned-source", "medium", "likely", path, text, needle, name,
                               "Dependency %s is fetched from a repository or URL" % name,
                               "%s comes from a git or URL reference that can change under the same name, outside "
                               "the registry and its advisories." % name,
                               "Use a registry release, or pin the reference to a full commit SHA."))
        known = lookalike("npm", name)
        if known and not spec.startswith(("file:", "link:", "workspace:", "npm:")):
            out.append(finding("lookalike-name", "medium", "suspected", path, text, needle, name,
                               "Dependency %s is one edit from the popular package %s" % (name, known),
                               "Needs review: typosquatted packages copy a popular name. Check that %s is the "
                               "package you meant and not %s." % (name, known),
                               "Check the publisher and repository; replace it if it was a typo."))
        internal = re.search(r"(^|[-_./])(internal|private|corp|intranet)([-_./]|$)", name)
        scope = name.split("/")[0] if name.startswith("@") else None
        pinned = ("%s:registry" % scope) in npmrc if scope else re.search(r"^\s*registry\s*=", npmrc, re.M)
        if internal and not pinned and not spec.startswith(("file:", "link:", "workspace:")):
            out.append(finding("confusion", "medium", "suspected", path, text, needle, name,
                               "Internal-looking package %s has no pinned registry" % name,
                               "Needs review: if %s is private and nothing pins its registry, a public package "
                               "with the same name can be installed instead." % name,
                               "Publish under a scope you own and set @scope:registry in .npmrc."))

    lock = find_up(project, folder, NPM_LOCKS)
    if not lock:
        out.append(finding("lockfile", "low", "likely", path, text, '"dependencies"' if "dependencies" in data
                           else '"devDependencies"', "lockfile", "No lockfile for %s" % path,
                           "Installs resolve versions afresh, so a newly published malicious release is picked up "
                           "without any change to the repo.", "Commit a lockfile and install with npm ci or the "
                           "equivalent."))
        return out
    if os.path.basename(lock) not in ("package-lock.json", "npm-shrinkwrap.json"):
        return out
    lock_text = read_text(os.path.join(project, lock), LIMIT)
    packages = load_json(lock_text).get("packages")
    if not isinstance(packages, dict):
        return out
    here = os.path.relpath(folder or ".", os.path.dirname(lock) or ".").replace("\\", "/")
    entry = packages.get("" if here == "." else here)
    if isinstance(entry, dict):
        locked = {}
        for section in SECTIONS:
            locked.update(entry[section] if isinstance(entry.get(section), dict) else {})
        stale = sorted(n for n, spec in deps.items() if locked.get(n) != spec)
        if stale:
            out.append(finding("lockfile", "medium", "likely", path, text, '"%s"' % stale[0], "lockfile",
                               "Lockfile is out of date with %s" % path,
                               "%s differs from %s for: %s. Installs that don't enforce the lockfile resolve "
                               "these afresh." % (lock, path, ", ".join(stale[:8])),
                               "Run the package manager to update the lockfile and commit it."))
    for name, spec in deps.items():
        meta = packages.get("node_modules/" + name)
        if isinstance(meta, dict) and meta.get("hasInstallScript") and not re.fullmatch(r"=?v?\d+\.\d+\.\d+[\w.+-]*", spec):
            out.append(finding("install-script", "low", "likely", path, text, '"%s"' % name, name,
                               "Unpinned dependency %s runs an install script" % name,
                               "%s runs code at install time and its range %s accepts new releases." % (name, spec),
                               "Pin an exact version, or install with --ignore-scripts where possible."))
    return out


def check_npm_registries(project, path, text):
    """Packages a lockfile resolves from a private registry that .npmrc doesn't pin their scope to."""
    packages = load_json(text).get("packages")
    npmrc_path = find_up(project, os.path.dirname(path), (".npmrc",))
    npmrc = read_text(os.path.join(project, npmrc_path)) if npmrc_path else ""
    if not isinstance(packages, dict) or re.search(r"^\s*registry\s*=", npmrc, re.M):
        return []
    out, seen = [], set()
    for key, meta in packages.items():
        url = meta.get("resolved") if isinstance(meta, dict) else None
        m = re.match(r"https?://(?:[^/@]*@)?([^/:]+)", url if isinstance(url, str) else "")
        if not m or m.group(1) in PUBLIC_REGISTRIES or "node_modules/" not in key or url.startswith("git"):
            continue
        name = key.rsplit("node_modules/", 1)[1]
        owner = name.split("/")[0] if name.startswith("@") else name
        if owner in seen or (name.startswith("@") and owner + ":registry" in npmrc):
            continue
        seen.add(owner)
        out.append(finding("confusion", "medium", "suspected", path, text, '"%s"' % key, owner,
                           "%s comes from a private registry that .npmrc doesn't pin" % owner,
                           "Needs review: the lockfile takes %s from %s, but a fresh install without that "
                           "setting would look it up on the public registry." % (name, m.group(1)),
                           "Set the registry for this scope in the project's .npmrc."))
    return out[:10]


def check_python(path, text):
    out = []
    name_of_file = os.path.basename(path)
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
            out.append(finding("lookalike-name", "medium", "suspected", path, text, raw, m.group(1),
                               "Dependency %s is one edit from the popular package %s" % (m.group(1), known),
                               "Needs review: typosquatted packages copy a popular name. Check that %s is the "
                               "package you meant and not %s." % (m.group(1), known),
                               "Check the publisher and repository; replace it if it was a typo."))
    return out


def audit(project, excludes=None):
    findings, locks = [], set()
    for path, apath in iter_files(project, excludes, max_bytes=LIMIT):
        name = os.path.basename(path)
        if name == "package.json":
            findings += check_npm(project, path, read_text(apath, LIMIT))
            # iter_files leaves lockfiles out, so reach them from their manifest
            lock = find_up(project, os.path.dirname(path), ("package-lock.json", "npm-shrinkwrap.json"))
            if lock and lock not in locks:
                locks.add(lock)
                findings += check_npm_registries(project, lock, read_text(os.path.join(project, lock), LIMIT))
        elif re.fullmatch(r"requirements.*\.txt", name) or name in ("pyproject.toml", "Pipfile", "pip.conf"):
            text = read_text(apath, LIMIT)
            findings += check_python(path, text)
            poetry = name == "pyproject.toml" and "[tool.poetry" in text
            if (name == "Pipfile" or poetry) and not find_up(project, os.path.dirname(path), PY_LOCKS[name]):
                findings.append(finding("lockfile", "low", "likely", path, text, "dependencies" if poetry
                                        else "[packages]", "lockfile", "No lockfile for %s" % path,
                                        "Installs resolve versions afresh, so a newly published malicious release "
                                        "is picked up without any change to the repo.", "Commit the lockfile."))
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
