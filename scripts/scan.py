#!/usr/bin/env python3
"""Phase 2: run whatever scanners are installed and normalize their output.

Usage: python scan.py [project_dir] [--only semgrep,gitleaks,...] [--offline]
Needs .security-audit/recon.json (run recon.py first) to know which packs are loaded.
Writes .security-audit/candidates/scanners.json, candidates/pack-*.json, tools.json and raw/.
Never installs anything.
"""
import argparse
import glob
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import miniyaml  # noqa: E402
from lib.common import (TOOLKIT_ROOT, DEFAULT_EXCLUDES, SEVERITIES, configure_stdout, eprint, is_excluded, iter_files, load_config,  # noqa: E402
                        out_dir, read_json, read_text, safe_which, write_json, write_text)
from lib.findings import jwt_roles, redact, redact_finding, validate  # noqa: E402

INSTALL_HINTS = {
    "semgrep": "pipx install semgrep  (or: pip install semgrep, brew install semgrep)",
    "gitleaks": "brew install gitleaks | winget install Gitleaks.Gitleaks | https://github.com/gitleaks/gitleaks/releases",
    "osv-scanner": "brew install osv-scanner | winget install Google.OSVScanner | go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest",
    "npm-audit": "comes with npm (https://nodejs.org)",
    "pip-audit": "pipx install pip-audit  (or: pip install pip-audit)",
}

CWE_AREA = {
    "77": "injection", "78": "injection", "79": "injection", "89": "injection", "90": "injection",
    "94": "injection", "95": "injection", "502": "injection", "611": "injection", "917": "injection",
    "918": "injection", "1336": "injection", "943": "injection", "22": "access-control",
    "284": "access-control", "285": "access-control", "639": "access-control", "862": "access-control",
    "863": "access-control", "287": "auth", "306": "auth", "384": "auth", "613": "auth", "347": "auth",
    "798": "secrets", "259": "secrets", "321": "secrets", "200": "data-exposure", "209": "data-exposure",
    "532": "data-exposure", "312": "data-exposure", "359": "data-exposure", "942": "config",
    "16": "config", "614": "config", "1004": "config", "352": "auth", "601": "config", "770": "abuse",
    "400": "abuse", "307": "abuse", "327": "config", "328": "config", "330": "config", "915": "access-control", "295": "config",
}


PROJECT = None


def which(name):
    return safe_which(name, PROJECT)


def run_cmd(cmd, cwd, timeout):
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timed out after %ss" % timeout
    except OSError as exc:
        return -1, "", str(exc)


def version(exe, args=("--version",)):
    code, out, err = run_cmd([exe] + list(args), None, 60)
    text = (out or err).strip().splitlines()
    return text[0][:80] if text else ""


def sev_from_cvss(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "medium"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    return "low"


def cwe_list(meta):
    raw = meta.get("cwe") or []
    if isinstance(raw, str):
        raw = [raw]
    out = []
    for item in raw:
        m = re.search(r"CWE-(\d+)", str(item))
        if m and "CWE-" + m.group(1) not in out:
            out.append("CWE-" + m.group(1))
    return out


def area_for(cwes, default="config"):
    for c in cwes:
        area = CWE_AREA.get(c.split("-")[1])
        if area:
            return area
    return default


def short_title(text, limit=100):
    text = " ".join(text.split())
    m = re.match(r"(.+?[.!?])(\s|$)", text)
    if m:
        text = m.group(1)
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + "..."
    return text if len(text) >= 5 else (text + " (scanner)")


# --- semgrep ---

def semgrep(project, packs, cfg, raw_dir, offline):
    exe = which("semgrep")
    if not exe:
        return None, []
    configs = []
    for pack in packs:
        rules_dir = os.path.join(TOOLKIT_ROOT, "packs", pack, "checks", "semgrep")
        if glob.glob(os.path.join(rules_dir, "*.yml")) or glob.glob(os.path.join(rules_dir, "*.yaml")):
            configs.append(rules_dir)
    registry = (cfg.get("scanners") or {}).get("semgrep_registry", ["p/default"])
    if not offline:
        configs += list(registry or [])
    if not configs:
        return {"status": "skipped", "note": "no rules for loaded packs"}, []

    def run(cfgs):
        cmd = [exe, "scan", "--json", "--metrics=off", "--quiet", "--disable-version-check", "--timeout", "30"]
        for c in cfgs:
            cmd += ["--config", c]
        for pat in DEFAULT_EXCLUDES + list(cfg.get("exclude") or []):
            cmd += ["--exclude", pat.rstrip("/*") if pat.endswith("/**") else pat]
        cmd.append(".")
        code, out, err = run_cmd(cmd, project, 1200)
        try:
            return json.loads(out), out, err
        except (TypeError, ValueError):
            return None, out, err

    data, out, err = run(configs)
    fallback = ""
    local = [c for c in configs if os.path.isdir(c)]
    if data is None and local and len(local) < len(configs):
        # registry fetch failed (no network, proxy, sandbox): keep the local rules
        data, out, err2 = run(local)
        fallback = "registry rules unavailable, ran local rules only"
        err = err2 or err
    write_text(os.path.join(raw_dir, "semgrep.json"), out or "")
    if data is None:
        if "CertOpenSystemStore" in (err or ""):
            return {"status": "failed", "note": "semgrep could not open the Windows certificate store. This happens "
                    "inside restricted sandboxes such as Codex on Windows; run scan.py outside the sandbox, or "
                    "review without semgrep."}, []
        lines = [ln for ln in (err or "no JSON output").strip().splitlines()
                 if not ln.startswith(("Called from", "Re-raised", "Raised at"))]
        return {"status": "failed", "note": " ".join(lines)[-300:]}, []
    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        ours = meta.get("agent_audit") or {}
        cwes = cwe_list(meta)
        sev = ours.get("severity") or {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(extra.get("severity", ""), "medium")
        conf = ours.get("confidence") or ("likely" if str(meta.get("confidence", "")).upper() == "HIGH" else "suspected")
        if conf == "confirmed":
            conf = "likely"  # a pattern match alone is never confirmed
        lines = extra.get("lines", "")
        if "requires login" in lines:
            lines = ""
        rule = r.get("check_id", "unknown")
        local = rule.split(".")[-1] if ours else rule
        if "jwt" in rule.lower():
            src = read_text(os.path.join(project, r.get("path", ""))).splitlines()
            s0, e0 = r.get("start", {}).get("line", 1), r.get("end", {}).get("line", 1)
            roles = jwt_roles("\n".join(src[s0 - 1:e0]))
            if roles and all(role in ("anon", "authenticated") for role in roles):
                continue  # Supabase anon/publishable keys are meant to ship to clients
        f = {
            "rule_id": ("semgrep:" + local).lower()[:120] if not ours else ours.get("rule_id", "semgrep:" + local),
            "title": short_title(extra.get("message") or rule),
            "severity": sev,
            "confidence": conf,
            "area": ours.get("area") or area_for(cwes),
            "pack": ours.get("pack", "core"),
            "source": "scanner",
            "tool": "semgrep",
            "locations": [{
                "path": r.get("path", "").replace("\\", "/"),
                "start_line": r.get("start", {}).get("line", 1),
                "end_line": r.get("end", {}).get("line", r.get("start", {}).get("line", 1)),
                "snippet": redact(lines.strip())[:400],
            }],
            "description": (extra.get("message") or rule).strip(),
            "references": [u for u in (meta.get("references") or []) if isinstance(u, str)][:5],
            "evidence": "semgrep rule %s" % (("%s/%s" % (ours.get("pack", "core"), local)) if ours else rule),
        }
        if cwes:
            f["cwe"] = cwes
        findings.append(f)
    errs = [e.get("message", "")[:200] for e in data.get("errors", []) if e.get("level") == "error"]
    status = {"status": "ran", "findings": len(findings), "configs": configs}
    if fallback:
        status["note"] = fallback
    if errs:
        status["note"] = "; ".join(filter(None, [status.get("note"), "%d rule/parse errors (see raw/semgrep.json)" % len(errs)]))
    return status, findings


# --- gitleaks ---

GITLEAKS_LOW_SIGNAL = {"generic-api-key"}


def gitleaks(project, cfg, raw_dir, git):
    exe = which("gitleaks")
    if not exe:
        return None, []
    report = os.path.join(raw_dir, "gitleaks.json")
    if os.path.lexists(report):
        os.remove(report)
    history = (cfg.get("scanners") or {}).get("gitleaks_history", True)
    mode = "git" if (git.get("is_toplevel") and history) else "dir"
    cmd = [exe, mode, "--report-format", "json", "--report-path", report, "--redact=80",
           "--no-banner", "--exit-code", "0", "--log-level", "error", "."]
    code, out, err = run_cmd(cmd, project, 900)
    data = read_json(report, None)
    if data is None:
        return {"status": "failed", "note": (err or out).strip()[-300:]}, []
    findings = []
    excludes = DEFAULT_EXCLUDES + list(cfg.get("exclude") or [])
    for r in data:
        if is_excluded(r.get("File", "").replace("\\", "/"), excludes):
            continue  # dir mode has no exclude flag; drop our own output, deps, builds
        rule = r.get("RuleID", "secret")
        low = rule in GITLEAKS_LOW_SIGNAL
        if rule == "jwt" and not r.get("Commit"):
            lines = read_text(os.path.join(project, r.get("File", ""))).splitlines()
            start = max(1, int(r.get("StartLine") or 1))
            roles = jwt_roles("\n".join(lines[start - 1:start + 1]))
            if roles and all(role in ("anon", "authenticated") for role in roles):
                continue  # Supabase anon/publishable keys are meant to ship to clients
        commit = r.get("Commit", "")
        path = r.get("File", "").replace("\\", "/")
        evidence = "gitleaks rule %s" % rule
        if commit:
            evidence += ", commit %s on %s" % (commit[:10], (r.get("Date") or "?")[:10])
        f = {
            "rule_id": "gitleaks:" + rule.lower(),
            "title": "Secret in source: %s" % (r.get("Description") or rule)[:90],
            "severity": "medium" if low else "high",
            "confidence": "suspected" if low else "likely",
            "area": "secrets",
            "pack": "core",
            "source": "scanner",
            "tool": "gitleaks",
            "cwe": ["CWE-798"],
            "locations": [{
                "path": path,
                "start_line": max(1, int(r.get("StartLine") or 1)),
                "end_line": max(1, int(r.get("EndLine") or r.get("StartLine") or 1)),
                "snippet": redact(r.get("Match", ""))[:400],
            }],
            "description": "%s found by gitleaks%s." % (r.get("Description") or rule, " in git history" if commit else ""),
            "impact": "Anyone with read access to the code or its history can use this credential.",
            "fix": "Rotate the credential first, then remove it from the code and load it from the environment or a secret manager. If it is in git history, rotation is the fix; rewriting history is optional.",
            "evidence": evidence,
        }
        findings.append(f)
    return {"status": "ran", "mode": mode, "findings": len(findings)}, findings


# --- dependencies ---

def osv(project, cfg, raw_dir):
    exe = which("osv-scanner")
    if not exe:
        return None, []
    code, out, err = run_cmd([exe, "scan", "source", "-r", "--format", "json", "."], project, 900)
    write_text(os.path.join(raw_dir, "osv-scanner.json"), out or "")
    if code not in (0, 1) and not out.strip():
        if "no package sources found" in (err or "").lower():
            cov = dependency_coverage(project, cfg, set())
            return {"status": "ran", "findings": 0, "coverage": cov,
                    "note": coverage_note(cov) or "no dependency files found"}, []
        return {"status": "failed", "note": (err or "").strip()[-300:]}, []
    try:
        data = json.loads(out) if out.strip() else {"results": []}
    except ValueError:
        return {"status": "failed", "note": "bad JSON"}, []
    findings = []
    scanned = {os.path.relpath(r.get("source", {}).get("path", ""), project).replace("\\", "/")
               for r in data.get("results", [])}
    for res in data.get("results", []):
        src = os.path.relpath(res.get("source", {}).get("path", ""), project).replace("\\", "/")
        for pkg in res.get("packages", []):
            p = pkg.get("package", {})
            groups = pkg.get("groups") or []
            vulns = pkg.get("vulnerabilities") or []
            if not vulns:
                continue
            best = max((float(g.get("max_severity") or 0) for g in groups), default=0.0)
            ids = sorted({(g.get("ids") or ["?"])[0] for g in groups}) or [v.get("id") for v in vulns]
            summaries = [v.get("summary", "") for v in vulns if v.get("summary")][:3]
            sev = sev_from_cvss(best) if best else "medium"
            name = p.get("name", "?")
            f = dep_finding("osv-scanner", p.get("ecosystem", ""), name, p.get("version", "?"), sev, ids, summaries, src)
            line = manifest_line(project, src, name)
            if line:
                f["locations"][0]["start_line"] = line
            elif os.path.basename(src).lower() not in LOCKFILES:
                # not named in a manifest without a lockfile: osv-scanner resolved the version itself
                f["confidence"] = "suspected"
                if SEVERITIES.index(sev) < SEVERITIES.index("medium"):
                    f["severity"] = "medium"
                f["description"] += (" This is an indirect dependency and the project has no lockfile, so the "
                                     "version was resolved by osv-scanner and may differ from what gets installed.")
            findings.append(f)
    cov = dependency_coverage(project, cfg, scanned)
    status = {"status": "ran", "findings": len(findings), "coverage": cov}
    if coverage_note(cov):
        status["note"] = coverage_note(cov)
    return status, findings


# manifest -> lockfiles that pin its full tree; a manifest with none of these was not fully checked
MANIFEST_LOCKS = {
    "package.json": ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"],
    "pyproject.toml": ["poetry.lock", "uv.lock", "pdm.lock", "pylock.toml"],
    "Pipfile": ["Pipfile.lock"],
    "setup.py": [],
    "Gemfile": ["Gemfile.lock"],
    "composer.json": ["composer.lock"],
    "Cargo.toml": ["Cargo.lock"],
}
DECLARES_DEPS = re.compile(r"dependencies|install_requires|\[packages\]|^\s*gem\s|\"require\"|\[dependencies\]", re.M)


def dependency_coverage(project, cfg, scanned):
    """Which dependency manifests the scan covered, which it couldn't, and which pin loosely.

    not_checked: declares dependencies but has no lockfile osv-scanner can read.
    unpinned: a requirements file with ranges, so versions (and all indirect ones) are guesses.
    """
    not_checked, unpinned = [], []
    for rpath, apath in iter_files(project, cfg.get("exclude"), max_bytes=2_000_000):
        base = os.path.basename(rpath)
        folder = os.path.dirname(apath)
        if base in MANIFEST_LOCKS:
            if any(os.path.exists(os.path.join(folder, lock)) for lock in MANIFEST_LOCKS[base]):
                continue
            if rpath in scanned or not DECLARES_DEPS.search(read_text(apath)):
                continue
            if base in ("pyproject.toml", "setup.py") and glob.glob(os.path.join(folder, "requirements*.txt")):
                continue  # deps pinned in requirements files next to it, which are scanned
            not_checked.append(rpath)
        elif re.match(r"requirements.*\.(txt|in)$", base, re.I):
            reqs = [ln.split("#")[0].strip() for ln in read_text(apath).splitlines()]
            reqs = [r for r in reqs if r and not r.startswith(("-", "git+", "http"))]
            if any("==" not in r for r in reqs):
                unpinned.append(rpath)
    return {"scanned": sorted(x for x in scanned if x), "not_checked": not_checked, "unpinned": unpinned}


def coverage_note(cov):
    parts = []
    if cov["not_checked"]:
        parts.append("NOT CHECKED (no lockfile): %s" % ", ".join(cov["not_checked"][:5]))
    if cov["unpinned"]:
        parts.append("version ranges, results are guesses: %s" % ", ".join(cov["unpinned"][:5]))
    return "; ".join(parts)


LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock",
             "pipfile.lock", "uv.lock", "pdm.lock", "cargo.lock", "go.sum", "composer.lock", "gemfile.lock",
             "packages.lock.json", "mix.lock", "pubspec.lock"}


def manifest_line(project, src, name):
    """Line where a manifest names the package directly, else None."""
    if not src or os.path.basename(src).lower() in LOCKFILES:
        return None
    pat = re.compile(r"(^|[\s\"'\[,])%s($|[\s\"'=<>~!\[;:@,])" % re.escape(name).replace(r"\-", "[-_.]"), re.I)
    for i, ln in enumerate(read_text(os.path.join(project, src)).splitlines(), 1):
        if pat.search(ln.split("#")[0]):
            return i
    return None


def dep_finding(tool, eco, name, ver, sev, ids, summaries, path):
    return {
        "rule_id": "core.deps.vulnerable-package",
        "title": "Vulnerable dependency %s@%s (%d advisories)" % (name, ver, len(ids))[:120],
        "severity": sev,
        "confidence": "likely",
        "area": "dependencies",
        "pack": "core",
        "source": "scanner",
        "tool": tool,
        "locations": [{"path": path or "(lockfile)", "symbol": "%s:%s" % (eco or "pkg", name)}],
        "description": "%s %s has known vulnerabilities: %s. %s" % (name, ver, ", ".join(ids[:8]), " | ".join(summaries)),
        "impact": "Depends on whether the vulnerable code path is reachable from this project. Check the advisories.",
        "fix": "Upgrade %s to a fixed version (see the advisories), then re-run the audit." % name,
        "references": ["https://osv.dev/vulnerability/%s" % i for i in ids[:5]],
        "evidence": "%s report" % tool,
    }


def npm_audit(project, raw_dir):
    exe = which("npm")
    if not exe:
        return None, []
    locks = [p for p in glob.glob(os.path.join(project, "**", "package-lock.json"), recursive=True)
             if "node_modules" not in p]
    if not locks:
        return {"status": "skipped", "note": "no package-lock.json"}, []
    findings = []
    for lock in locks:
        d = os.path.dirname(lock)
        code, out, err = run_cmd([exe, "audit", "--json", "--omit=dev"], d, 300)
        try:
            data = json.loads(out)
        except ValueError:
            continue
        rel = os.path.relpath(lock, project).replace("\\", "/")
        for name, v in (data.get("vulnerabilities") or {}).items():
            sev = {"critical": "critical", "high": "high", "moderate": "medium"}.get(v.get("severity"), "low")
            ids = [x.get("url", "").rsplit("/", 1)[-1] for x in v.get("via", []) if isinstance(x, dict)]
            sums = [x.get("title", "") for x in v.get("via", []) if isinstance(x, dict)]
            findings.append(dep_finding("npm-audit", "npm", name, v.get("range", "?"), sev, ids or ["npm"], sums[:3], rel))
    return {"status": "ran", "findings": len(findings)}, findings


def pip_audit(project, raw_dir):
    exe = which("pip-audit")
    if not exe:
        return None, []
    reqs = [p for p in glob.glob(os.path.join(project, "**", "requirements*.txt"), recursive=True)
            if "node_modules" not in p and ".venv" not in p]
    if not reqs:
        return {"status": "skipped", "note": "no requirements*.txt"}, []
    findings = []
    for req in reqs:
        code, out, err = run_cmd([exe, "-r", req, "-f", "json", "--progress-spinner", "off"], project, 600)
        try:
            data = json.loads(out)
        except ValueError:
            continue
        rel = os.path.relpath(req, project).replace("\\", "/")
        for dep in data.get("dependencies", []):
            vulns = dep.get("vulns") or []
            if vulns:
                findings.append(dep_finding("pip-audit", "PyPI", dep.get("name"), dep.get("version", "?"), "medium",
                                            [v.get("id") for v in vulns], [], rel))
    return {"status": "ran", "findings": len(findings)}, findings


# --- pack scripts ---

def pack_scripts(project, packs, cand_dir):
    statuses = []
    for pack in packs:
        meta, _ = miniyaml.front_matter(read_text(os.path.join(TOOLKIT_ROOT, "packs", pack, "PACK.md")))
        for script in meta.get("scripts") or []:
            path = os.path.join(TOOLKIT_ROOT, "packs", pack, script)
            name = os.path.splitext(os.path.basename(script))[0]
            out = os.path.join(cand_dir, "pack-%s-%s.json" % (pack, name))
            code, stdout, err = run_cmd([sys.executable, path, project, "--out", out], project, 600)
            data = read_json(out, None)
            if code != 0 or data is None:
                statuses.append({"name": "%s/%s" % (pack, script), "status": "failed", "note": (err or stdout).strip()[-300:]})
            else:
                statuses.append({"name": "%s/%s" % (pack, script), "status": "ran", "findings": len(data)})
    return statuses


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--only", help="comma list: semgrep,gitleaks,osv-scanner,npm-audit,pip-audit,packs")
    ap.add_argument("--offline", action="store_true", help="skip Semgrep registry rulesets")
    args = ap.parse_args()
    project = os.path.abspath(args.project)
    global PROJECT
    PROJECT = project
    cfg = load_config(project)
    od = out_dir(project)
    raw_dir = out_dir(project, "raw")
    cand_dir = out_dir(project, "candidates")
    recon = read_json(os.path.join(od, "recon.json"))
    if recon is None:
        eprint("No recon.json. Run: python %s %s" % (os.path.join(TOOLKIT_ROOT, "scripts", "recon.py"), project))
        sys.exit(2)
    packs = [p["name"] for p in recon.get("packs", [])]
    only = set(args.only.split(",")) if args.only else None

    def want(name):
        return only is None or name in only

    tools, findings = [], []

    def record(name, result):
        status, found = result
        if status is None:
            tools.append({"name": name, "status": "missing", "install": INSTALL_HINTS.get(name, "")})
        else:
            status["name"] = name
            exe = which(name if name != "npm-audit" else "npm")
            if exe and name != "npm-audit":
                status["version"] = version(exe, ("version",) if name == "gitleaks" else ("--version",))
            tools.append(status)
            findings.extend(found)

    if want("semgrep"):
        record("semgrep", semgrep(project, packs, cfg, raw_dir, args.offline))
    if want("gitleaks"):
        record("gitleaks", gitleaks(project, cfg, raw_dir, recon.get("git", {})))
    osv_ran = False
    if want("osv-scanner"):
        res = osv(project, cfg, raw_dir)
        record("osv-scanner", res)
        osv_ran = res[0] is not None and res[0].get("status") == "ran"
    if not osv_ran:  # fallbacks only when osv-scanner did not cover dependencies
        if want("npm-audit"):
            record("npm-audit", npm_audit(project, raw_dir))
        if want("pip-audit"):
            record("pip-audit", pip_audit(project, raw_dir))
    if want("packs"):
        tools.extend(pack_scripts(project, packs, cand_dir))

    clean = []
    for f in findings:
        redact_finding(f)
        errs = validate(f)
        if errs:
            eprint("dropping malformed scanner finding %s: %s" % (f.get("rule_id"), errs[:2]))
            continue
        clean.append(f)
    write_json(os.path.join(cand_dir, "scanners.json"), clean)
    write_json(os.path.join(od, "tools.json"), tools)

    print("Scanner results:")
    for t in tools:
        line = "  %-24s %s" % (t["name"], t["status"])
        if "findings" in t:
            line += " (%d findings)" % t["findings"]
        if t.get("note"):
            line += " - %s" % t["note"]
        if t["status"] == "missing":
            line += " - install: %s" % t["install"]
        print(line)
    print("Wrote %d scanner findings to %s" % (len(clean), os.path.join(cand_dir, "scanners.json")))


if __name__ == "__main__":
    main()
