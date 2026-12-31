#!/usr/bin/env python3
"""Phase 1: map the project and pick packs.

Usage: python recon.py [project_dir] [--out FILE] [--diff [BASE]]
Writes .security-audit/recon.json and prints a short summary.
"""
import argparse
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import coverage, diff, digest, miniyaml, specs  # noqa: E402
from lib.findings import redact, worker_settings  # noqa: E402
from lib.common import (DEPTHS, OUT_DIRNAME, TOOLKIT_ROOT, check_output_path, configure_stdout, eprint,  # noqa: E402
                        inside, iter_files, load_config, out_dir, read_text, safe_which, write_json, GIT_SAFE_ARGS)

LANGS = {
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".py": "Python", ".go": "Go", ".rb": "Ruby",
    ".php": "PHP", ".java": "Java", ".kt": "Kotlin", ".cs": "C#", ".rs": "Rust",
    ".swift": "Swift", ".sql": "SQL", ".vue": "Vue", ".svelte": "Svelte", ".dart": "Dart",
}

# dependency name -> (category, label)
IMPORT_SIGNALS = [
    (re.compile(r"^\s*(import|from)\s+sqlite3\b", re.M), ("database", "SQLite")),
    (re.compile(r"require\(['\"]node:sqlite['\"]\)|from ['\"]node:sqlite['\"]"), ("database", "SQLite")),
    (re.compile(r"\bTURSO_(?:DATABASE_)?(?:URL|TOKEN|AUTH_TOKEN)\b|\blibsql://"), ("database", "libSQL/Turso")),
    (re.compile(r"^import\s+org\.springframework\.", re.M), ("framework", "Spring")),
    (re.compile(r"^\s+sdk:\s*flutter\s*$|^import 'package:flutter/", re.M), ("framework", "Flutter")),
]

DEP_SIGNALS = {
    "express": ("framework", "Express"), "next": ("framework", "Next.js"),
    "fastify": ("framework", "Fastify"), "koa": ("framework", "Koa"), "hono": ("framework", "Hono"),
    "@nestjs/core": ("framework", "NestJS"), "@remix-run/node": ("framework", "Remix"),
    "@sveltejs/kit": ("framework", "SvelteKit"), "nuxt": ("framework", "Nuxt"),
    "flask": ("framework", "Flask"), "django": ("framework", "Django"), "fastapi": ("framework", "FastAPI"),
    "rails": ("framework", "Rails"), "laravel/framework": ("framework", "Laravel"),
    "github.com/gin-gonic/gin": ("framework", "Gin"), "github.com/labstack/echo/v4": ("framework", "Echo"),
    "github.com/go-chi/chi/v5": ("framework", "chi"), "github.com/gofiber/fiber/v2": ("framework", "Fiber"),
    "@supabase/supabase-js": ("database", "Supabase"), "@supabase/ssr": ("database", "Supabase"),
    "supabase": ("database", "Supabase"), "pg": ("database", "Postgres"), "postgres": ("database", "Postgres"),
    "psycopg2": ("database", "Postgres"), "psycopg": ("database", "Postgres"), "mysql2": ("database", "MySQL"),
    "appwrite": ("database", "Appwrite"), "node-appwrite": ("database", "Appwrite"),
    "pocketbase": ("database", "PocketBase"), "convex": ("database", "Convex"),
    "@neondatabase/serverless": ("database", "Neon"), "@planetscale/database": ("database", "PlanetScale"),
    "mongodb": ("database", "MongoDB"), "mongoose": ("database", "MongoDB"), "prisma": ("database", "Prisma"),
    "@prisma/client": ("database", "Prisma"), "drizzle-orm": ("database", "Drizzle"),
    "react-native": ("framework", "React Native"), "expo": ("framework", "Expo"),
    "electron": ("framework", "Electron"), "@tursodatabase/serverless": ("database", "libSQL/Turso"),
    "@libsql/client": ("database", "libSQL/Turso"), "sqlalchemy": ("database", "SQLAlchemy"),
    "redis": ("database", "Redis"), "ioredis": ("database", "Redis"), "firebase": ("database", "Firebase"),
    "firebase-admin": ("database", "Firebase"), "sqlite3": ("database", "SQLite"),
    "better-sqlite3": ("database", "SQLite"), "pymysql": ("database", "MySQL"), "pymongo": ("database", "MongoDB"),
    "next-auth": ("auth", "NextAuth/Auth.js"), "@auth/core": ("auth", "Auth.js"),
    "@clerk/nextjs": ("auth", "Clerk"), "@clerk/clerk-sdk-node": ("auth", "Clerk"),
    "passport": ("auth", "Passport"), "jsonwebtoken": ("auth", "JWT (jsonwebtoken)"), "jose": ("auth", "JWT (jose)"),
    "express-session": ("auth", "express-session"), "@auth0/nextjs-auth0": ("auth", "Auth0"),
    "lucia": ("auth", "Lucia"), "better-auth": ("auth", "Better Auth"), "pyjwt": ("auth", "JWT (PyJWT)"),
    "flask-login": ("auth", "Flask-Login"),
    "stripe": ("service", "Stripe"), "openai": ("service", "OpenAI"), "@anthropic-ai/sdk": ("service", "Anthropic"),
    "anthropic": ("service", "Anthropic"), "aws-sdk": ("service", "AWS"), "@aws-sdk/client-s3": ("service", "AWS S3"),
    "boto3": ("service", "AWS"), "@sendgrid/mail": ("service", "SendGrid"), "resend": ("service", "Resend"),
    "twilio": ("service", "Twilio"), "axios": ("service", "HTTP client (axios)"),
    "@modelcontextprotocol/sdk": ("mcp", "MCP TypeScript SDK"), "mcp": ("mcp", "MCP Python SDK"),
    "fastmcp": ("mcp", "FastMCP"), "@cloudflare/workers-types": ("deploy", "Cloudflare Workers"),
    "wrangler": ("deploy", "Cloudflare Workers"),
}

DEPLOY_FILES = {
    "vercel.json": "Vercel", "netlify.toml": "Netlify", "wrangler.toml": "Cloudflare Workers",
    "wrangler.jsonc": "Cloudflare Workers", "wrangler.json": "Cloudflare Workers", "fly.toml": "Fly.io",
    "Dockerfile": "Docker", "docker-compose.yml": "Docker Compose", "compose.yaml": "Docker Compose",
    "render.yaml": "Render", "railway.json": "Railway", "app.yaml": "Google App Engine",
    "serverless.yml": "Serverless Framework", "Procfile": "Heroku-style Procfile",
    "supabase/config.toml": "Supabase", ".github/workflows": "GitHub Actions",
}


def read_manifests(project, files):
    deps = {}
    manifests = []
    for rpath, apath in files:
        name = os.path.basename(rpath)
        text = None
        if name == "package.json":
            manifests.append(rpath)
            try:
                data = json.loads(read_text(apath))
            except ValueError:
                continue
            for key in ("dependencies", "devDependencies", "peerDependencies"):
                for dep in (data.get(key) or {}):
                    deps.setdefault("npm", set()).add(dep.lower())
        elif re.fullmatch(r"requirements.*\.txt", name) or name in ("pyproject.toml", "Pipfile", "setup.py"):
            manifests.append(rpath)
            text = read_text(apath)
            for m in re.finditer(r"^\s*\"?([A-Za-z0-9_.\-\[\]]+)\s*(?:[<>=~!;\"]|$)", text, re.M):
                deps.setdefault("python", set()).add(re.sub(r"\[.*\]", "", m.group(1)).lower())
        elif name in ("go.mod", "Gemfile", "composer.json", "Cargo.toml"):
            manifests.append(rpath)
            text = read_text(apath).lower()
            eco = {"go.mod": "go", "Gemfile": "ruby", "composer.json": "php", "Cargo.toml": "rust"}[name]
            for m in re.finditer(r"[\"']?([a-z0-9_./@\-]+)[\"']?", text):
                deps.setdefault(eco, set()).add(m.group(1))
    return {k: sorted(v) for k, v in deps.items()}, manifests


def load_packs():
    packs = []
    for path in sorted(glob.glob(os.path.join(TOOLKIT_ROOT, "packs", "*", "PACK.md"))):
        name = os.path.basename(os.path.dirname(path))
        if name.startswith("_"):
            continue
        meta, _ = miniyaml.front_matter(read_text(path))
        meta.setdefault("name", name)
        meta["path"] = os.path.relpath(path, TOOLKIT_ROOT).replace(os.sep, "/")
        packs.append(meta)
    return packs


# HTML that ships with a repo but is not its frontend: generated docs, reports, test fixtures
_NOT_APP_HTML = re.compile(
    r"(?:^|/)(?:docs?|api-?docs?|javadoc|typedoc|jsdoc|swagger[\w-]*|redoc|storybook[\w-]*|htmlcov|reports?|"
    r"tests?|__tests__|specs?|e2e|fixtures?|__fixtures__|mocks?|examples?)/", re.I)
_GENERATED_HTML = re.compile(r"<meta\s[^>]*name=[\"']?generator\b|swagger-ui|redoc\.standalone|Generated by ", re.I)
# a script of the project's own: a relative or root-relative src, not another origin
_OWN_SCRIPT = re.compile(r"<script\b[^>]*\ssrc\s*=\s*[\"']?(?![a-z][a-z0-9+.-]*:|//)[^\"'\s>]", re.I)


def own_page(source_texts):
    """Path of an HTML page that loads the project's own scripts, wherever it lives, else None."""
    return next((rpath for rpath, text in source_texts
                 if rpath.lower().endswith((".html", ".htm")) and not _NOT_APP_HTML.search(rpath)
                 and _OWN_SCRIPT.search(text) and not _GENERATED_HTML.search(text)), None)


def match_pack(pack, project, all_deps, rpaths, source_texts):
    if pack.get("always"):
        return "always on"
    detect = pack.get("detect") or {}
    flat = {d for lst in all_deps.values() for d in lst}
    for dep in detect.get("dependencies") or []:
        if dep.lower() in flat:
            return "dependency %s" % dep
    for pattern in detect.get("files") or []:
        if glob.glob(os.path.join(project, pattern)) or any(r == pattern or r.startswith(pattern.rstrip("/") + "/") for r in rpaths):
            return "file %s" % pattern
    page = own_page(source_texts) if detect.get("pages") else None
    if page:
        return "page with its own scripts: %s" % page
    for regex in detect.get("content") or []:
        rx = re.compile(regex)
        for rpath, text in source_texts:
            if rx.search(text):
                return "content /%s/ in %s" % (regex, rpath)
    return None


# top-level folders that hold no deployed code, so finding no entry point there is expected
_SUPPORT_DIRS = re.compile(r"^(?:\..*|tests?|__tests__|specs?|e2e|docs?|examples?|fixtures?|scripts?|tools?|types?|migrations)$", re.I)


def silent_folders(rpaths, entries):
    """[{folder, files}] for top-level source folders where discovery found nothing, biggest first."""
    counts = {}
    for r in rpaths:
        top, _, rest = r.partition("/")
        if rest and LANGS.get(os.path.splitext(r)[1].lower(), "SQL") != "SQL" and not _SUPPORT_DIRS.match(top):
            counts[top] = counts.get(top, 0) + 1
    for e in entries:
        counts.pop(e["path"].split("/")[0], None)
    return [{"folder": k, "files": n} for k, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]


def git_info(project):
    git = safe_which("git", project)
    if not git:
        return {"is_repo": False}
    try:
        top = subprocess.run([git] + GIT_SAFE_ARGS + ["-C", project, "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return {"is_repo": False}
    if top.returncode != 0:
        return {"is_repo": False}
    toplevel = os.path.normcase(os.path.abspath(top.stdout.strip()))
    return {"is_repo": True, "is_toplevel": toplevel == os.path.normcase(os.path.abspath(project))}


RUN_STATE = ["candidates", "raw", "verdicts.json", "findings.json", "security-report.md", "tools.json",
             "recon.json", "notes.md", "coverage.json", "entry-points.json", "requests.log", "issues-plan.json",
             "issues-result.json", "live", "sbom.cdx.json", "poc"]


def fresh_run(project):
    """Refuse audit state that came with the repo; archive the previous run to previous/."""
    base = os.path.join(project, OUT_DIRNAME)
    git = safe_which("git", project)
    if git and os.path.lexists(base):
        p = subprocess.run([git] + GIT_SAFE_ARGS + ["-C", project, "ls-files", "--", OUT_DIRNAME], capture_output=True, text=True, timeout=30)
        if p.returncode == 0 and p.stdout.strip():
            eprint("%s/ is tracked in git. Audit state from the repo can hide findings, so the audit stops here.\n"
                   "Untrack it (git rm -r --cached %s) and add it to .gitignore, then re-run." % (OUT_DIRNAME, OUT_DIRNAME))
            sys.exit(3)
    od = out_dir(project)
    present = [n for n in RUN_STATE if os.path.lexists(os.path.join(od, n))]
    if not present:
        return
    prev = os.path.join(od, "previous")
    check_output_path(prev, project)
    if os.path.isdir(prev):
        shutil.rmtree(prev)
    os.makedirs(prev)
    for name in present:
        os.replace(os.path.join(od, name), os.path.join(prev, name))


MAX_INSTRUCTIONS, MAX_INSTRUCTION_CHARS = 20, 500


def project_instructions(cfg):
    """Extra checks the project asks for in audit.config.yml `instructions`, as redacted capped text.

    They only reach the agent as data to apply on top of the procedure; no script reads them to change
    what it does, so they cannot turn off redaction, consent for live requests or approval for issues."""
    items = cfg.get("instructions") or []
    if isinstance(items, str):
        items = [items]
    if not isinstance(items, list):
        return []
    texts = (" ".join(redact(str(x)).split()) for x in items if isinstance(x, (str, int, float)))
    return [t[:MAX_INSTRUCTION_CHARS] for t in texts if t][:MAX_INSTRUCTIONS]


def permission_docs(project, cfg):
    """(files, problems) for the role and permission docs the config points at. Only files inside the project."""
    wanted = cfg.get("permission_docs") or []
    files, problems = [], []
    for item in ([wanted] if isinstance(wanted, str) else wanted if isinstance(wanted, list) else [])[:20]:
        path = os.path.join(project, str(item))
        ok = os.path.isfile(path) and inside(project, path)
        (files if ok else problems).append(str(item).replace("\\", "/")[:200])
    return files, problems


MAX_SPEC_BYTES = 5_000_000
_SPEC_NAME = re.compile(r"(?:openapi|swagger)[^/]*\.(?:json|ya?ml)$", re.I)


def run(project, cfg, changes=None):
    excludes = cfg.get("exclude") or []
    files = list(iter_files(project, excludes))
    rpaths = [r for r, _ in files]
    langs = {}
    for r in rpaths:
        lang = LANGS.get(os.path.splitext(r)[1].lower())
        if lang:
            langs[lang] = langs.get(lang, 0) + 1

    deps, manifests = read_manifests(project, files)
    found = {"framework": set(), "database": set(), "auth": set(), "service": set(), "mcp": set(), "deploy": set()}
    for eco_deps in deps.values():
        for d in eco_deps:
            if d in DEP_SIGNALS:
                cat, label = DEP_SIGNALS[d]
                found[cat].add(label)
    for fname, label in DEPLOY_FILES.items():
        if fname in rpaths or any(r.startswith(fname + "/") for r in rpaths):
            found["deploy"].add(label)
    if any(re.search(r"(?:^|/)wrangler\.(?:toml|jsonc?)$", r) for r in rpaths):  # often one per app, not at the root
        found["deploy"].add("Cloudflare Workers")

    source_texts = []
    entry_points = []
    entries = []
    for rpath, apath in iter_files(project, excludes, source_only=True, max_bytes=300_000):
        text = read_text(apath)
        source_texts.append((rpath, text))
        found_here = coverage.discover(rpath, text)
        if found_here:
            entries.extend(found_here)
            entry_points.append({"path": rpath, "handlers": len(found_here)})
    if any(coverage.is_pages_function(e) for e in entries):
        found["deploy"].add("Cloudflare Pages")
    read_already = {r for r, _ in source_texts}
    big = [(r, read_text(a, MAX_SPEC_BYTES)) for r, a in iter_files(project, excludes, max_bytes=MAX_SPEC_BYTES)
           if _SPEC_NAME.search(r) and r not in read_already]
    api_specs = specs.find(source_texts + big)
    unmatched = specs.link(entries, api_specs)
    docs, missing_docs = permission_docs(project, cfg)
    silent = [] if changes is not None else silent_folders(rpaths, entries)
    if changes is not None:  # diff review: the coverage ledger is the handlers in changed files
        entries = [e for e in entries if e["path"] in changes["files"]]
        entry_points = [e for e in entry_points if e["path"] in changes["files"]]
    entry_points.sort(key=lambda e: -e["handlers"])
    # standard-library and driver imports that never show up in a manifest
    for rpath, text in source_texts:
        for rx, (cat, label) in IMPORT_SIGNALS:
            if rx.search(text):
                found[cat].add(label)

    env_files = [r for r in rpaths if os.path.basename(r).startswith(".env")]
    gitignore = read_text(os.path.join(project, ".gitignore"))
    env_ignored = bool(re.search(r"^\s*/?\.env(\*|\..*)?\s*$", gitignore, re.M))

    cfg_packs = cfg.get("packs") or {}
    enable = set(cfg_packs.get("enable") or [])
    disable = set(cfg_packs.get("disable") or [])
    chosen = []
    skipped = []
    for pack in load_packs():
        reason = match_pack(pack, project, deps, rpaths, source_texts)
        name = pack["name"]
        if name in disable and not pack.get("always"):
            skipped.append({"name": name, "reason": "disabled in config"})
        elif reason or name in enable:
            chosen.append({"name": name, "reason": reason or "enabled in config", "path": pack["path"]})
        else:
            skipped.append({"name": name, "reason": "no detection signal"})

    return {
        "project": os.path.abspath(project),
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "file_count": len(rpaths),
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1])),
        "manifests": manifests,
        "frameworks": sorted(found["framework"]),
        "databases": sorted(found["database"]),
        "auth": sorted(found["auth"]),
        "services": sorted(found["service"]),
        "mcp": sorted(found["mcp"]),
        "deploy": sorted(found["deploy"]),
        "secrets": {
            "env_files": env_files,
            "env_gitignored": env_ignored,
        },
        "entry_points": entry_points[:60],
        "entries": entries[:coverage.MAX_ENTRIES],
        "entries_total": len(entries),
        "folders_without_entries": silent,
        "specs": api_specs,
        "spec_unmatched": unmatched,
        "permission_docs": docs,
        "permission_docs_missing": missing_docs,
        "git": git_info(project),
        "diff": changes,
        "instructions": project_instructions(cfg),
        "packs": chosen,
        "packs_skipped": skipped,
        "dependencies": {k: len(v) for k, v in deps.items()},
    }


def summary(r):
    lines = [
        "Project: %s (%d files)" % (r["project"], r["file_count"]),
        "Languages: %s" % (", ".join("%s (%d)" % kv for kv in r["languages"].items()) or "none detected"),
    ]
    if r.get("depth", "standard") != "standard":
        lines.append("Depth: %s (see \"Depth\" in audit/recon.md)" % r["depth"])
    for key in ("frameworks", "databases", "auth", "services", "mcp", "deploy"):
        if r[key]:
            lines.append("%s: %s" % (key.capitalize(), ", ".join(r[key])))
    if r["secrets"]["env_files"]:
        lines.append("Env files: %s (.env gitignored: %s)" % (", ".join(r["secrets"]["env_files"]), r["secrets"]["env_gitignored"]))
    if r["diff"]:
        lines.append("Diff mode: %d files changed since %s (%s), %d deleted" % (
            len(r["diff"]["files"]), r["diff"]["base_ref"], r["diff"]["base"][:10], len(r["diff"]["deleted"])))
    lines.append("Entry points: %d found (pattern based; check for more)" % r["entries_total"])
    if r["entries"]:
        lines.append("  By kind: %s" % digest.entry_counts(r["entries"]))
        lines += digest.top_files(r["entries"])
    if r["folders_without_entries"]:
        lines.append("No entry point found in: %s. Check by hand." % ", ".join(
            "%s/ (source files: %d)" % (digest.place(x["folder"]), x["files"]) for x in r["folders_without_entries"][:10]))
    for spec in r["specs"]:
        lines.append("API spec: %s (%s, %d operations)%s" % (
            digest.place(spec["path"]), spec["kind"], len(spec["operations"]),
            ". " + spec["note"] if spec.get("note") else ""))
    if r["spec_unmatched"]:
        lines.append("  Routes with no spec: %d. Spec operations with no route found: %d. Compare each `spec.requires` "
                     "in recon.json with the handler." % (len(r["spec_unmatched"]["routes"]), len(r["spec_unmatched"]["operations"])))
    if r["permission_docs"]:
        lines.append("Permission docs to compare with the code: %s" % ", ".join(map(digest.place, r["permission_docs"])))
    if r["permission_docs_missing"]:
        lines.append("Permission docs not found in the project: %s" % ", ".join(map(digest.place, r["permission_docs_missing"])))
    if r["instructions"]:
        lines.append("Project instructions: %d from audit.config.yml (extra checks only)" % len(r["instructions"]))
    if (r.get("agents") or {}).get("worker_model"):
        lines.append("Workers: model %s, lead reviews %s (see \"Lead and workers\" in audit/review.md)" % (
            r["agents"]["worker_model"], r["agents"]["review"]))
    if r.get("poc"):
        lines.append("PoC tests: %s (see audit/poc.md)" % (
            "requested" if r["poc"] == "requested" else "the config offers them; ask the user before running any project code"))
    lines.append("Packs loaded:")
    for p in r["packs"]:
        lines.append("  - %s: %s" % (p["name"], p["reason"]))
    return "\n".join(lines)


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--out")
    ap.add_argument("--config")
    ap.add_argument("--diff", nargs="?", const="", metavar="BASE",
                    help="review only what changed since BASE (default: merge base with the default branch)")
    ap.add_argument("--depth", choices=DEPTHS, help="how far to review (default: `depth` in the config, else standard)")
    ap.add_argument("--poc", action="store_true", help="also prove confirmed findings with tests that run the project's code")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    cfg = load_config(project, args.config)
    changes = None
    if args.diff is not None:
        try:
            changes = diff.compute(project, args.diff or None)  # before fresh_run: a bad base changes nothing
        except diff.DiffError as exc:
            eprint("--diff: %s" % exc)
            sys.exit(2)
    depth = args.depth or cfg.get("depth") or "standard"
    if depth not in DEPTHS:
        eprint("depth in the config must be one of %s; using standard" % ", ".join(DEPTHS))
        depth = "standard"
    fresh_run(project)
    result = run(project, cfg, changes)
    result["depth"] = depth
    result["agents"], problems = worker_settings(cfg)
    for problem in problems:
        eprint(problem)
    # the config comes from the project, so it can suggest running the project's code but not allow it
    result["poc"] = "requested" if args.poc else "offered" if cfg.get("poc") is True else None
    out = args.out or os.path.join(out_dir(project), "recon.json")
    write_json(out, result)
    print(summary(result))
    print("Wrote %s" % out)


if __name__ == "__main__":
    main()
