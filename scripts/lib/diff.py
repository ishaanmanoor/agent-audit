"""Diff mode: the files and lines a change touches, relative to a base commit.

recon.py --diff stores compute() under "diff" in recon.json; scan.py and triage.py read it from
there. The change is everything since the merge base: commits, uncommitted edits and new files.
The repo's git config is untrusted, so filters, hooks, fsmonitor, external diff and textconv are off.
"""
import os
import re
import subprocess

from lib.common import GIT_SAFE_ARGS, OUT_DIRNAME, safe_which

END = 10 ** 9  # "to the last line", for new files
HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@")


class DiffError(RuntimeError):
    pass


def _no_fetch(env=None):
    """A partial clone fetches missing objects on demand, through a remote the repo's config picks
    (ext:: runs a command). Allow no transport at all; this overrides every protocol.*.allow."""
    return dict(env or os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="none")


def _git(git, project, args, config=()):
    cmd = [git] + GIT_SAFE_ARGS + ["-c", "core.quotepath=false"]
    for key, value in config:
        cmd += ["-c", "%s=%s" % (key, value)]
    try:
        p = subprocess.run(cmd + ["-C", project] + list(args), capture_output=True, timeout=120, env=_no_fetch())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DiffError("git %s failed: %s" % (args[0], exc))
    return p.returncode, p.stdout.decode("utf-8", "replace")


def git_text(project, args):
    """Output of a read-only git command in the project, or "" when it fails."""
    git = safe_which("git", project)
    try:
        code, out = _git(git, project, args) if git else (1, "")
    except DiffError:
        return ""
    return out if code == 0 else ""


def _no_filters(git, project):
    """Config that switches off the clean/smudge filters the repo declares; reading a diff can run them."""
    _, out = _git(git, project, ["config", "-z", "--name-only", "--get-regexp", r"^filter\."])
    names = {key[len("filter."):key.rfind(".")] for key in out.split("\0") if key.startswith("filter.")}
    # an override must match the name byte for byte, so refuse anything that might not survive -c
    if not all(re.fullmatch(r"[ -<>-~]*", n) for n in names):  # printable ASCII except '='
        raise DiffError("the repo's git config has a filter with an unusual name; remove it first")
    return [("filter.%s.%s" % (n, k), v) for n in sorted(names)
            for k, v in (("clean", ""), ("smudge", ""), ("process", ""), ("required", "false"))]


def safe_env(project, filters=True):
    """Environment for other tools that run git inside the project (semgrep, gitleaks)."""
    git = safe_which("git", project)
    config = [("core.fsmonitor", "false"), ("core.hooksPath", os.devnull), ("diff.ignoreSubmodules", "dirty"),
              ("log.showSignature", "false")]  # would run the repo's gpg.program
    config += _no_filters(git, project) if git and filters else []  # only work tree reads run filters
    env = _no_fetch(dict(os.environ, GIT_CONFIG_COUNT=str(len(config))))
    for i, (key, value) in enumerate(config):
        env["GIT_CONFIG_KEY_%d" % i], env["GIT_CONFIG_VALUE_%d" % i] = key, value
    return env


def has_includes(project):
    """True when the repo config pulls in other files. A conditional include can apply in another work
    tree (semgrep checks the base out in one) and add filters that safe_env never saw."""
    git = safe_which("git", project)
    # --local alone misses config.worktree, which git worktree add copies into the new work tree
    return bool(git) and any(_git(git, project, ["config", scope, "--name-only", "--get-regexp",
                                                 r"^include(if)?\."])[0] == 0
                             for scope in ("--local", "--worktree"))


def _resolve_base(git, project, ref):
    """(ref, merge-base sha). Without a ref: the remote's default branch, then main or master."""
    if ref and ref.startswith("-"):
        raise DiffError("not a branch or commit: %s" % ref)
    refs = [ref]
    if not ref:
        _, head = _git(git, project, ["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"])
        refs = [head.strip(), "origin/main", "origin/master", "main", "master"]
    for name in refs:
        if not name or _git(git, project, ["rev-parse", "--verify", "--quiet", name + "^{commit}"])[0] != 0:
            continue
        code, sha = _git(git, project, ["merge-base", name, "HEAD"])
        if code != 0:
            raise DiffError("no common history between %s and HEAD (shallow clone? fetch the full history)" % name)
        return name.replace("refs/remotes/", ""), sha.strip()
    raise DiffError("no such branch or commit: %s" % ref if ref else "no default branch found; pass --diff <base>")


def parse_hunks(patch):
    """{path: [[first, last], ...]} on the new side of a `git diff --unified=0` patch."""
    files, path, header = {}, None, False
    for line in patch.split("\n"):
        if line.startswith("diff --git "):
            path, header = None, True
        elif header and line.startswith("+++ "):
            name = line[4:].rstrip("\t\r")
            if name.startswith('"'):
                name = re.sub(r'\\(["\\])', r"\1", name[1:-1])
            path = name[2:] if name.startswith("b/") else None
        elif line.startswith("@@"):
            header = False
            m = HUNK.match(line)
            if path and m:
                start, count = int(m.group(1)), int(m.group(2) or 1)
                # count 0: lines were only removed (a deleted guard); keep the lines either side
                span = [start, start + count - 1] if count else [max(start, 1), start + 1]
                files.setdefault(path, []).append(span)
    return files


def compute(project, ref=None):
    git = safe_which("git", project)
    if not git or _git(git, project, ["rev-parse", "--git-dir"])[0] != 0:
        raise DiffError("--diff needs git and a git repository")
    off = _no_filters(git, project)
    name, base = _resolve_base(git, project, ref)

    def listing(*args):
        code, out = _git(git, project, args, off)
        if code != 0:
            raise DiffError("git %s failed" % args[0])
        if "\ufffd" in out:  # a scanner couldn't find the file by this name, and its bugs would be missed
            raise DiffError("a changed file name is not valid UTF-8; run a full audit instead of --diff")
        return [p for p in out.split("\0") if p and not p.startswith(OUT_DIRNAME + "/")]

    # --text: the change can edit .gitattributes, which must not hide its hunks.
    # A submodule's work tree is never inspected: that would run the filters in its own config.
    flags = ["--no-ext-diff", "--no-textconv", "--no-color", "--text", "--ignore-submodules=dirty",
             "-M", "--relative"]
    code, patch = _git(git, project, ["diff"] + flags + [
        "--unified=0", "--inter-hunk-context=0", "--src-prefix=a/", "--dst-prefix=b/", base, "--"], off)
    if code != 0:
        raise DiffError("git diff failed")
    hunks = parse_hunks(patch)
    changed = listing("diff", "--name-only", "-z", "--diff-filter=d", *flags, base, "--")
    status = listing("diff", "--name-status", "-z", "--diff-filter=R", *flags, base, "--")  # R<score>, old, new
    renamed = {new for score, new in zip(status[::3], status[2::3]) if score == "R100"}
    renames = dict(zip(status[2::3], status[1::3]))  # new: old
    # no hunks is only trusted for an exact rename; anything else unreadable counts as fully changed
    files = {p: hunks.get(p) or ([] if p in renamed else [[1, END]]) for p in changed}
    untracked = listing("ls-files", "--others", "--exclude-standard", "-z")
    files.update({p: [[1, END]] for p in untracked})
    return {
        "base": base,
        "base_ref": name,
        "dirty": bool(untracked or listing("diff", "--name-only", "-z", *flags, "HEAD", "--")),
        "files": files,
        "renames": renames,
        "deleted": listing("diff", "--name-only", "-z", "--diff-filter=D", *flags, "--no-renames", base, "--"),
    }


def touches(diff, location):
    """True when a finding location overlaps a changed line."""
    path = location.get("path", "").replace("\\", "/")
    spans = diff["files"].get(path[2:] if path.startswith("./") else path)
    if not spans:
        return False
    start = location.get("start_line")
    if not start:
        return True
    end = location.get("end_line") or start
    return any(start <= last and end >= first for first, last in spans)


def export_base(project, base, wanted, dest):
    """Write the base commit's version of every file `wanted(path)` accepts into dest."""
    git = safe_which("git", project)
    code, out = _git(git, project, ["ls-tree", "-r", "-z", "--name-only", base])  # paths relative to project
    if code != 0:
        raise DiffError("git ls-tree failed")
    root = os.path.realpath(dest)
    for path in out.split("\0"):
        if not path or not wanted(path):
            continue
        target = os.path.realpath(os.path.join(root, path))
        if not target.startswith(root + os.sep):
            raise DiffError("unsafe path in the base commit: %r" % path)
        blob = subprocess.run([git] + GIT_SAFE_ARGS + ["-C", project, "cat-file", "blob", "%s:./%s" % (base, path)],
                              capture_output=True, timeout=60, env=_no_fetch())
        if blob.returncode == 0:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as fh:
                fh.write(blob.stdout)
