"""Shared helpers: paths, config, file walking, JSON IO."""
import fnmatch
import json
import os
import sys

from . import miniyaml

TOOLKIT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT_DIRNAME = ".security-audit"

DEFAULT_EXCLUDES = [
    ".git/**", "node_modules/**", ".security-audit/**", ".semgrep/agent-audit/**", "dist/**", "build/**", ".next/**",
    "out/**", "coverage/**", "vendor/**", ".venv/**", "venv/**", "__pycache__/**",
    "*.min.js", "*.map", "*.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
]

SOURCE_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".php", ".java", ".kt",
    ".cs", ".rs", ".swift", ".dart", ".sql", ".vue", ".svelte", ".astro", ".toml", ".json", ".yml",
    ".yaml", ".env", ".html", ".sh", ".tf", ".graphql", ".gql", ".proto", ".prisma",
}

SEVERITIES = ["critical", "high", "medium", "low"]
CONFIDENCES = ["confirmed", "likely", "suspected"]
DEPTHS = ["quick", "standard", "deep"]  # audit/recon.md says what each one skips


class UnsafeOutput(RuntimeError):
    pass


def _inside(child, parent):
    child, parent = os.path.normcase(os.path.realpath(child)), os.path.normcase(os.path.realpath(parent))
    return child == parent or child.startswith(parent.rstrip(os.sep) + os.sep)


def check_output_path(path, project):
    """Refuse output paths that are symlinks or resolve outside the project's .security-audit."""
    base = os.path.join(project, OUT_DIRNAME)
    cur = os.path.abspath(path)
    while True:
        if os.path.islink(cur):
            raise UnsafeOutput("refusing to write through symlink: %s" % cur)
        if os.path.normcase(cur) == os.path.normcase(os.path.abspath(base)) or cur == os.path.dirname(cur):
            break
        cur = os.path.dirname(cur)
    if os.path.exists(base) and not _inside(base, project):
        raise UnsafeOutput("%s resolves outside the project" % base)


def out_dir(project, sub=None):
    path = os.path.join(project, OUT_DIRNAME, sub) if sub else os.path.join(project, OUT_DIRNAME)
    check_output_path(path, project)
    os.makedirs(path, exist_ok=True)
    return path


# Repo-level git config can run commands (core.fsmonitor, hooks). Neutralize it.
GIT_SAFE_ARGS = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, "-c", "protocol.allow=never"]


def safe_which(name, project=None):
    """shutil.which that never resolves to the current directory or inside the audited project."""
    import shutil
    bad = [os.path.abspath(p) for p in (project, os.getcwd()) if p]
    dirs = []
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d or d == "." or not os.path.isabs(d):
            continue
        if any(_inside(d, b) for b in bad):
            continue
        dirs.append(d)
    path = os.pathsep.join(dirs)
    old = os.environ.get("NoDefaultCurrentDirectoryInExePath")
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"  # Windows: don't search cwd
    try:
        for cand in (name, name + ".exe", name + ".cmd"):
            found = shutil.which(cand, path=path)
            if found and not any(_inside(found, b) for b in bad):
                return os.path.abspath(found)
    finally:
        if old is None:
            os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
        else:
            os.environ["NoDefaultCurrentDirectoryInExePath"] = old
    return None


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


def inside(project, path):
    """False when path leads, through a link, to a file outside the project. The audited repo controls its
    links, so following one would copy someone else's file into the report."""
    root = os.path.join(os.path.normcase(os.path.realpath(project)), "")
    return os.path.normcase(os.path.realpath(path)).startswith(root)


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
            if os.path.islink(apath) and not inside(project, apath):
                continue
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
    with open(path, encoding="utf-8-sig") as fh:  # PowerShell 5.1 writes a BOM
        return json.load(fh)


def write_text(path, text):
    if os.path.islink(path):
        raise UnsafeOutput("refusing to write through symlink: %s" % path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def write_json(path, data):
    if os.path.islink(path):
        raise UnsafeOutput("refusing to write through symlink: %s" % path)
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
