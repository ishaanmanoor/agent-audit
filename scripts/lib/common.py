"""Shared helpers: paths, config, file walking, JSON IO."""
import fnmatch
import json
import os
import sys

from . import miniyaml

TOOLKIT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT_DIRNAME = ".security-audit"

DEFAULT_EXCLUDES = [
    ".git/**", "node_modules/**", ".security-audit/**", "dist/**", "build/**", ".next/**",
    "out/**", "coverage/**", "vendor/**", ".venv/**", "venv/**", "__pycache__/**",
    "*.min.js", "*.map", "*.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
]

SOURCE_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".php", ".java", ".kt",
    ".cs", ".rs", ".swift", ".sql", ".vue", ".svelte", ".astro", ".toml", ".json", ".yml",
    ".yaml", ".env", ".html", ".sh", ".tf", ".graphql", ".prisma",
}

SEVERITIES = ["critical", "high", "medium", "low"]
CONFIDENCES = ["confirmed", "likely", "suspected"]


def out_dir(project):
    path = os.path.join(project, OUT_DIRNAME)
    os.makedirs(path, exist_ok=True)
    return path


def load_config(project, path=None):
    path = path or os.path.join(project, "audit.config.yml")
    if not os.path.isfile(path):
        alt = os.path.join(project, "audit.config.yaml")
        if not os.path.isfile(alt):
            return {}
        path = alt
    with open(path, encoding="utf-8") as fh:
        return miniyaml.loads(fh.read()) or {}


def rel(project, path):
    return os.path.relpath(path, project).replace(os.sep, "/")


def is_excluded(relpath, patterns, is_dir=False):
    """Match a relative path against glob patterns. 'name/**' without a slash matches at any depth."""
    parts = relpath.split("/")
    for pat in patterns:
        if pat.endswith("/**"):
            prefix = pat[:-3]
            if "/" not in prefix:
                dirs = parts if is_dir else parts[:-1]
                if any(fnmatch.fnmatch(d, prefix) for d in dirs):
                    return True
            elif relpath == prefix or relpath.startswith(prefix + "/"):
                return True
        elif fnmatch.fnmatch(relpath, pat):
            return True
        elif "/" not in pat and fnmatch.fnmatch(parts[-1], pat):
            return True
    return False


def iter_files(project, excludes=None, source_only=False, max_bytes=1_000_000):
    """Yield (relpath, abspath) for project files, skipping excluded and oversized ones."""
    patterns = DEFAULT_EXCLUDES + list(excludes or [])
    for root, dirs, files in os.walk(project):
        rroot = rel(project, root)
        prefix = "" if rroot == "." else rroot + "/"
        dirs[:] = sorted(d for d in dirs if not is_excluded(prefix + d, patterns, is_dir=True))
        for name in sorted(files):
            rpath = prefix + name
            if is_excluded(rpath, patterns):
                continue
            if source_only:
                ext = os.path.splitext(name)[1].lower()
                if ext not in SOURCE_EXTS and not name.startswith(".env") and name != "Dockerfile":
                    continue
            apath = os.path.join(root, name)
            try:
                if os.path.getsize(apath) > max_bytes:
                    continue
            except OSError:
                continue
            yield rpath, apath


def read_text(path, limit=1_000_000):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def read_json(path, default=None):
    if not os.path.isfile(path):
        return default
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path, data):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def eprint(*args):
    print(*args, file=sys.stderr)


def configure_stdout():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
