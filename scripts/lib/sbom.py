"""CycloneDX 1.5 SBOM from the project's lockfiles, with OSV results linked as vulnerabilities.

Stdlib only. Lockfiles are read as data; nothing is installed or resolved. Formats read:
package-lock.json / npm-shrinkwrap.json (v1-v3), yarn.lock (v1 and berry), pnpm-lock.yaml,
poetry.lock, uv.lock, Pipfile.lock, requirements*.txt (== pins only), Gemfile.lock, composer.lock,
Cargo.lock and go.mod. A manifest with no lockfile contributes nothing: its versions are not known.
"""
import json
import os
import re
import uuid
from urllib.parse import quote

from .common import DEFAULT_EXCLUDES, inside, is_excluded, read_text
from .manifests import pnpm_json

SPEC_VERSION = "1.5"
# directory excludes only: DEFAULT_EXCLUDES also lists lockfiles, which are exactly what the SBOM reads
DIR_EXCLUDES = [p for p in DEFAULT_EXCLUDES if p.endswith("/**")]
SEVERITY_WORDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))


def purl(eco, name, version):
    if eco == "npm":
        ns, _, base = name.rpartition("/")
        return "pkg:npm/%s%s@%s" % (quote(ns, safe="") + "/" if ns else "", quote(base, safe=""), quote(version, safe=""))
    if eco == "pypi":
        return "pkg:pypi/%s@%s" % (re.sub(r"[-_.]+", "-", name).lower(), quote(version, safe=""))
    kind = {"rubygems": "gem", "packagist": "composer", "crates.io": "cargo", "go": "golang"}[eco]
    return "pkg:%s/%s@%s" % (kind, "/".join(quote(p, safe="") for p in name.split("/")), quote(version, safe=""))


# --- parsers: each returns [(name, version, dev)] ---

def _npm_lock(text):
    data = json.loads(text)
    out = []
    for key, meta in (data.get("packages") or {}).items():
        if key and "node_modules/" in key and isinstance(meta, dict) and meta.get("version") and not meta.get("link"):
            out.append((meta.get("name") or key.rsplit("node_modules/", 1)[1], meta["version"], bool(meta.get("dev"))))
    if not out:  # lockfileVersion 1
        def walk(deps):
            for name, meta in (deps or {}).items():
                if isinstance(meta, dict) and meta.get("version"):
                    out.append((name, meta["version"], bool(meta.get("dev"))))
                    walk(meta.get("dependencies"))
        walk(data.get("dependencies"))
    return out


def _yarn_lock(text):
    out = []
    for block in re.split(r"\n(?=\S)", text):
        head = block.split("\n", 1)[0]
        m = re.search(r'^\s+"?version"?:?\s+"?([^"\s]+)"?\s*$', block, re.M)
        if not m or head.startswith("#") or head.startswith("__metadata"):
            continue
        spec = head.strip().rstrip(":").split(",")[0].strip().strip('"')
        name = spec[:spec.index("@", 1)] if "@" in spec[1:] else spec
        if "@workspace:" in head or "@patch:" in head:
            continue
        out.append((name, m.group(1), False))
    return out


def _pnpm_lock(text):
    packages = pnpm_json(text).get("packages")
    if isinstance(packages, dict):
        found = (re.match(r"((?:@[^/@]+/)?[^@/]+)@(\d[^(]*)", key) for key in packages)
        return [(m.group(1), m.group(2), False) for m in found if m]
    out, seen = [], set()
    section = None
    for line in text.splitlines():
        if re.match(r"^\S", line):
            section = line.rstrip(":").strip()
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = re.match(r"^  '?/?((?:@[^/@]+/)?[^@/(':]+)[@/]([0-9][^(':]*)", line)
        if m and (m.group(1), m.group(2)) not in seen:
            seen.add((m.group(1), m.group(2)))
            out.append((m.group(1), m.group(2), False))
    return out


def _toml_packages(text):
    """[[package]] tables (poetry.lock, uv.lock, Cargo.lock): name, version, optional category."""
    out = []
    for block in re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)[1:]:
        block = re.split(r"^\[(?!\[package\])", block, flags=re.M)[0]
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        ver = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if name and ver:
            cat = re.search(r'^category\s*=\s*"([^"]+)"', block, re.M)
            out.append((name.group(1), ver.group(1), bool(cat and cat.group(1) == "dev")))
    return out


def _pipfile_lock(text):
    data = json.loads(text)
    return [(n, str(m.get("version", "")).lstrip("="), sec == "develop")
            for sec in ("default", "develop") for n, m in (data.get(sec) or {}).items()
            if isinstance(m, dict) and str(m.get("version", "")).startswith("==")]


def _requirements(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#,]+)", line)
        if m:
            out.append((m.group(1), m.group(2), False))
    return out


def _gemfile_lock(text):
    out, in_specs = [], False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and not line.startswith("    "):
            in_specs = False
        m = re.match(r"^    ([^\s(]+) \(([^)]+)\)$", line) if in_specs else None
        if m:
            out.append((m.group(1), m.group(2).split("-")[0], False))  # "-x86_64-linux" is a platform, not a version
    return out


def _composer_lock(text):
    data = json.loads(text)
    return [(p["name"], str(p["version"]).lstrip("v"), sec == "packages-dev")
            for sec in ("packages", "packages-dev") for p in data.get(sec) or []
            if isinstance(p, dict) and p.get("name") and p.get("version")]


def _go_mod(text):
    out = []
    for m in re.finditer(r"^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/\S+)\s+(v[0-9]\S*)(\s*//\s*indirect)?",
                         text, re.M):
        out.append((m.group(1), m.group(2), False))
    return out


LOCKFILES = {
    "package-lock.json": ("npm", _npm_lock), "npm-shrinkwrap.json": ("npm", _npm_lock),
    "yarn.lock": ("npm", _yarn_lock), "pnpm-lock.yaml": ("npm", _pnpm_lock),
    "poetry.lock": ("pypi", _toml_packages), "uv.lock": ("pypi", _toml_packages),
    "Pipfile.lock": ("pypi", _pipfile_lock), "Gemfile.lock": ("rubygems", _gemfile_lock),
    "composer.lock": ("packagist", _composer_lock), "Cargo.lock": ("crates.io", _toml_packages),
    "go.mod": ("go", _go_mod),
}
OSV_ECOSYSTEM = {"npm": "npm", "PyPI": "pypi", "RubyGems": "rubygems", "Packagist": "packagist",
                 "crates.io": "crates.io", "Go": "go"}


def entries(apath):
    """(ecosystem, [(name, version, dev)]) for one lockfile. Raises ValueError and co. when unreadable."""
    base = os.path.basename(apath)
    eco, parse = LOCKFILES.get(base) or ("pypi", _requirements)
    # JSON lockfiles often pass read_text's 1 MB default, and cut-off JSON is unreadable
    limit = 30_000_000 if parse in (_npm_lock, _pipfile_lock, _composer_lock) else 1_000_000
    return eco, parse(read_text(apath, limit))


def dev_only(apath, name):
    """True when the lockfile lists the package, and only as a development dependency."""
    if os.path.basename(apath) not in LOCKFILES:
        return False
    try:
        eco, items = entries(apath)
        want = purl(eco, name, "0")
        flags = [dev for n, _, dev in items if n and purl(eco, n, "0") == want]
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    return bool(flags) and all(flags)


def lockfiles(project, excludes=None):
    patterns = DIR_EXCLUDES + [p for p in (excludes or []) if p.endswith("/**")]
    for root, dirs, files in os.walk(project):
        rroot = os.path.relpath(root, project).replace("\\", "/")
        prefix = "" if rroot == "." else rroot + "/"
        dirs[:] = sorted(d for d in dirs if not is_excluded(prefix + d, patterns, is_dir=True))
        for name in sorted(files):
            apath = os.path.join(root, name)
            if (name in LOCKFILES or re.match(r"requirements.*\.txt$", name, re.I)) and inside(project, apath):
                yield prefix + name, apath


def components(project, excludes=None):
    """{bom-ref: component}, plus files that could not be parsed."""
    comps, errors = {}, []
    for rpath, apath in lockfiles(project, excludes):
        try:
            eco, items = entries(apath)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            errors.append("%s: %s" % (rpath, e))
            continue
        for name, version, dev in items:
            if not name or not version:
                continue
            ref = purl(eco, name, version)
            c = comps.get(ref)
            if c is None:
                comps[ref] = {"type": "library", "bom-ref": ref, "name": name, "version": version, "purl": ref,
                              "scope": "optional" if dev else "required",
                              "properties": [{"name": "agent-audit:ecosystem", "value": eco},
                                             {"name": "agent-audit:source", "value": rpath}]}
            elif not dev:
                c["scope"] = "required"  # a runtime use anywhere wins over a dev-only use elsewhere
    return comps, errors


def vulnerabilities(osv_data, comps, project):
    """CycloneDX vulnerabilities from osv-scanner JSON, each linked to its component (added if missing)."""
    vulns = {}
    for res in (osv_data or {}).get("results") or []:
        src = os.path.relpath((res.get("source") or {}).get("path", ""), project).replace("\\", "/")
        for pkg in res.get("packages") or []:
            p = pkg.get("package") or {}
            eco = OSV_ECOSYSTEM.get(p.get("ecosystem"))
            if not eco or not p.get("name") or not p.get("version"):
                continue
            ref = purl(eco, p["name"], p["version"])
            if ref not in comps:
                comps[ref] = {"type": "library", "bom-ref": ref, "name": p["name"], "version": p["version"],
                              "purl": ref, "scope": "required",
                              "properties": [{"name": "agent-audit:ecosystem", "value": eco},
                                             {"name": "agent-audit:source", "value": src}]}
            scores = {}
            for g in pkg.get("groups") or []:
                for i in g.get("ids") or []:
                    try:
                        scores[i] = float(g.get("max_severity"))
                    except (TypeError, ValueError):
                        pass
            for v in pkg.get("vulnerabilities") or []:
                vid = v.get("id")
                if not vid:
                    continue
                entry = vulns.get(vid)
                if entry is None:
                    entry = vulns[vid] = {"bom-ref": "vuln:" + vid, "id": vid,
                                          "source": {"name": "OSV", "url": "https://osv.dev/vulnerability/" + quote(vid)},
                                          "affects": []}
                    if v.get("summary"):
                        entry["description"] = v["summary"][:500]
                    if v.get("aliases"):
                        entry["references"] = [{"id": a, "source": {"name": "OSV"}} for a in v["aliases"][:10]]
                    score = scores.get(vid)
                    if score:
                        word = next(w for lo, w in SEVERITY_WORDS + ((0.0, "none"),) if score >= lo)
                        entry["ratings"] = [{"source": {"name": "OSV"}, "score": score, "severity": word,
                                             "method": "CVSSv3"}]
                if not any(a["ref"] == ref for a in entry["affects"]):
                    entry["affects"].append({"ref": ref})
    return sorted(vulns.values(), key=lambda v: v["id"])


def build(project, osv_data=None, excludes=None, tool_version="", timestamp=None):
    comps, errors = components(project, excludes)
    vulns = vulnerabilities(osv_data, comps, project)
    meta = {"tools": {"components": [{"type": "application", "name": "agent-audit", "version": tool_version or "unknown"}]},
            "component": {"type": "application", "bom-ref": "root", "name": os.path.basename(os.path.abspath(project))}}
    if timestamp:
        meta["timestamp"] = timestamp
    bom = {"bomFormat": "CycloneDX", "specVersion": SPEC_VERSION, "serialNumber": "urn:uuid:%s" % uuid.uuid4(),
           "version": 1, "metadata": meta, "components": sorted(comps.values(), key=lambda c: c["bom-ref"])}
    if vulns:
        bom["vulnerabilities"] = vulns
    return bom, errors


def check(bom):
    """Required-field check against CycloneDX 1.5 (bundled, no schema fetch). Returns a list of problems."""
    errs = []
    if bom.get("bomFormat") != "CycloneDX":
        errs.append("bomFormat must be CycloneDX")
    if not re.match(r"^1\.[5-9]$", str(bom.get("specVersion", ""))):
        errs.append("specVersion must be 1.5 or later")
    if not re.match(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
                    str(bom.get("serialNumber", ""))):
        errs.append("serialNumber must be urn:uuid")
    if not isinstance(bom.get("version"), int) or bom["version"] < 1:
        errs.append("version must be an integer >= 1")
    refs = set()
    for i, c in enumerate(bom.get("components") or []):
        for k in ("type", "name"):
            if not c.get(k):
                errs.append("components[%d].%s is required" % (i, k))
        if c.get("type") not in ("application", "framework", "library", "container", "platform", "operating-system",
                                 "device", "device-driver", "firmware", "file", "machine-learning-model", "data",
                                 "cryptographic-asset"):
            errs.append("components[%d].type is not a CycloneDX type" % i)
        if c.get("scope") not in (None, "required", "optional", "excluded"):
            errs.append("components[%d].scope is invalid" % i)
        if c.get("purl") and not str(c["purl"]).startswith("pkg:"):
            errs.append("components[%d].purl is not a purl" % i)
        if c.get("bom-ref") in refs:
            errs.append("components[%d].bom-ref is duplicated" % i)
        refs.add(c.get("bom-ref"))
    for i, v in enumerate(bom.get("vulnerabilities") or []):
        for a in v.get("affects") or []:
            if a.get("ref") not in refs:
                errs.append("vulnerabilities[%d] affects unknown ref %s" % (i, a.get("ref")))
        for r in v.get("ratings") or []:
            if r.get("severity") not in (None, "critical", "high", "medium", "low", "info", "none", "unknown"):
                errs.append("vulnerabilities[%d] rating severity is invalid" % i)
    return errs
