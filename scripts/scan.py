#!/usr/bin/env python3
"""Phase 2: run whatever scanners are installed and normalize their output.

Usage: python scan.py [project_dir] [--only semgrep,gitleaks,...] [--offline]
Needs .security-audit/recon.json (run recon.py first) to know which packs are loaded.
Writes .security-audit/candidates/scanners.json, candidates/pack-*.json, tools.json and raw/.
Never installs anything.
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
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import diff, digest, localrules, miniyaml, sbom  # noqa: E402
from lib.common import (TOOLKIT_ROOT, DEFAULT_EXCLUDES, SEVERITIES, configure_stdout, eprint, inside, is_excluded,  # noqa: E402
                        iter_files, load_config, SOURCE_EXTS,
                        out_dir, read_json, read_text, safe_which, write_json, write_text)
from lib.findings import jwt_roles, jwt_summary, mask, redact, redact_finding, untrusted, validate  # noqa: E402

INSTALL_HINTS = {
    "semgrep": "pipx install semgrep  (or: pip install semgrep, brew install semgrep)",
    "gitleaks": "brew install gitleaks | winget install Gitleaks.Gitleaks | https://github.com/gitleaks/gitleaks/releases",
    "osv-scanner": "brew install osv-scanner | winget install Google.OSVScanner | go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest",
    "npm-audit": "comes with npm (https://nodejs.org)",
    "codeql": "gh extension install github/gh-codeql | https://github.com/github/codeql-action/releases (CodeQL bundle)",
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


def run_cmd(cmd, cwd, timeout, env=None):
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, env=env)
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

def semgrep(project, packs, cfg, raw_dir, offline, changes=None, rules=None):
    """rules: run only these rule files, instead of the packs and the registry."""
    exe = which("semgrep")
    if not exe:
        return None, []
    configs = list(rules or [])
    for pack in packs if not rules else ():
        rules_dir = os.path.join(TOOLKIT_ROOT, "packs", pack, "checks", "semgrep")
        if glob.glob(os.path.join(rules_dir, "*.yml")) or glob.glob(os.path.join(rules_dir, "*.yaml")):
            configs.append(rules_dir)
    registry = (cfg.get("scanners") or {}).get("semgrep_registry", ["p/default"])
    if not offline and not rules:
        configs += list(registry or [])
    if not configs:
        return {"status": "skipped", "note": "no rules for loaded packs"}, []
    try:
        env = diff.safe_env(project)  # semgrep lists files with git, which obeys the repo's config
    except diff.DiffError as exc:
        return {"status": "failed", "note": str(exc)}, []
    targets, baseline = ["."], []
    if changes:
        excluded = DEFAULT_EXCLUDES + list(cfg.get("exclude") or [])
        targets = [p for p in changes["files"]
                   if not is_excluded(p, excluded) and os.path.isfile(os.path.join(project, p))]
        if not targets:
            return {"status": "skipped", "note": "no changed files to scan"}, []
        if sum(len(t) + 3 for t in targets) > 20000:  # Windows command line limit; triage still filters
            targets = ["."]
        # semgrep compares commits, so it can't see uncommitted work; its base checkout is also a second
        # work tree, where a conditional include in the repo config could switch on a filter
        if not changes["dirty"] and not diff.has_includes(project):
            baseline = ["--baseline-commit", changes["base"]]

    def run(cfgs):
        cmd = [exe, "scan", "--json", "--metrics=off", "--quiet", "--disable-version-check", "--timeout", "30"]
        for c in cfgs:
            cmd += ["--config", c]
        for pat in DEFAULT_EXCLUDES + list(cfg.get("exclude") or []):
            cmd += ["--exclude", pat.rstrip("/*") if pat.endswith("/**") else pat]
        cmd += baseline + (["--"] + targets if changes else targets)  # full runs: command unchanged
        code, out, err = run_cmd(cmd, project, 1200, env=env)
        try:
            return json.loads(out), out, err
        except (TypeError, ValueError):
            return None, out, err

    data, out, err = run(configs)
    if data is None and baseline:
        baseline = []  # baseline mode failed: scan the changed files and let triage filter by line
        data, out, err = run(configs)
    fallback = ""
    local = [c for c in configs if os.path.isdir(c)]
    if data is None and local and len(local) < len(configs):
        # registry fetch failed (no network, proxy, sandbox): keep the local rules
        data, out, err2 = run(local)
        fallback = "registry rules unavailable, ran local rules only"
        err = err2 or err
    write_text(os.path.join(raw_dir, "local-rules.json" if rules else "semgrep.json"), out or "")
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
        meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        ours = meta.get("agent_audit") if isinstance(meta.get("agent_audit"), dict) else {}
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
        if not ours:
            # registry rules hide the code from logged-out users, so read it from the file
            src = read_text(os.path.join(project, r.get("path", ""))).splitlines()
            tune_registry(f, rule, "\n".join(src[f["locations"][0]["start_line"] - 1:f["locations"][0]["end_line"]]))
        if baseline:
            f["introduced_by_change"] = True  # semgrep saw it in no base version
        findings.append(f)
    errs = [e.get("message", "")[:200] for e in data.get("errors", []) if e.get("level") == "error"]
    status = {"status": "ran", "findings": len(findings), "configs": configs}
    if fallback:
        status["note"] = fallback
    if errs:
        status["note"] = "; ".join(filter(None, [status.get("note"), "%d rule/parse errors (see raw/semgrep.json)" % len(errs)]))
    return status, findings


FIRST_PARTY_ACTION = re.compile(r"\buses:\s*[\"']?(?:actions|github)/", re.I)
LINK_REL = re.compile(r"<link\b[^>]*?\brel\s*=\s*[\"']?([\w -]+)", re.I)
LOADED_RELS = {"stylesheet", "preload", "modulepreload"}  # the only rels where integrity does anything


def tune_registry(f, rule, code):
    """Adjust a registry hit whose code shows it is harmless, or that a pack script reports too.

    Lowered hits are dropped by triage as "suspected low", so they stay listed with a reason."""
    if "mutable-action-tag" in rule:
        if FIRST_PARTY_ACTION.search(code):
            f.update(severity="low", confidence="suspected")
        else:
            f["area"] = "dependencies"  # as workflow_audit.py files it, so triage merges the two
    elif rule.endswith("missing-integrity"):
        rel = LINK_REL.search(code)
        if rel and not LOADED_RELS & set(rel.group(1).lower().split()):
            f.update(severity="low", confidence="suspected")


def local_rules(project, cfg, raw_dir, changes=None):
    """Rules written for this project's own bugs, once each passes its test. None when there are none."""
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as private:
        ids, bad = localrules.collect(project, tmp)
        if not ids and not bad:
            return None
        exe = which("semgrep")
        if not exe:
            return {"status": "missing", "install": INSTALL_HINTS.get("semgrep", "")}, []
        # Semgrep processes that share a settings file on Windows can lock each other out and drop rules
        env = dict(os.environ, SEMGREP_SETTINGS_FILE=os.path.join(private, "settings.yml"))
        bad.update(localrules.failing(tmp, ids, lambda args: run_cmd([exe] + args, tmp, 300, env=env)[1:]))
        good = [rule for rule in ids if rule not in bad]
        status, found = {"status": "ran", "findings": 0}, []
        if good:
            status, found = semgrep(project, [], cfg, raw_dir, True, changes,
                                    rules=[os.path.join(tmp, rule + ".yml") for rule in good])
    status.pop("configs", None)
    for f in found:
        rule = f["evidence"].rsplit(".", 1)[-1].rsplit("/", 1)[-1].rsplit(" ", 1)[-1]
        f.update(rule_id="local." + rule, pack="core", evidence="project rule " + rule,
                 confidence="suspected", severity=min(f["severity"], "high", key=lambda s: -SEVERITIES.index(s)))
    status["rules"] = good
    if bad:
        notes = "; ".join("%s: %s" % (untrusted(rule), why) for rule, why in sorted(bad.items())[:10])
        status["note"] = "; ".join(filter(None, [status.get("note"), "%d rules not used (%s)" % (len(bad), notes)]))
    if status["status"] == "ran":
        status["note"] = "; ".join(filter(None, [status.get("note")] + missed_bugs(project, good, found, changes)))
        if not status["note"]:
            del status["note"]
    return status, found


def missed_bugs(project, rules, found, changes=None):
    """Warnings for rules that don't find what they were written for, though their own test passes."""
    triaged = read_json(os.path.join(out_dir(project), "findings.json"), None) or {}
    known = {f.get("fingerprint"): f for f in triaged.get("findings") or []}
    notes, silent = [], []
    for rule in rules:
        hits = [f["locations"][0] for f in found if f["rule_id"] == "local." + rule]
        bug = known.get(rule)
        if bug:
            locs = [x for x in bug["locations"] if not changes or x["path"] in changes["files"]]
            if locs and not any(h["path"] == x["path"] and x.get("start_line", 1) - 3 <= h["end_line"]
                                and h["start_line"] <= x.get("end_line", x.get("start_line", 1)) + 3
                                for h in hits for x in locs):
                notes.append("WARNING: rule %s does not match its own finding at %s:%s" % (
                    rule, digest.place(locs[0]["path"]), locs[0].get("start_line", "?")))
        elif not hits and not changes and os.path.isfile(os.path.join(project, ".security-audit", "rules", rule + ".yml")):
            silent.append(rule)  # a kept rule that matches nothing is doing its job; a new draft is not
    if silent:
        notes.append("new rules that match nothing in the project, not even the bug they were written for: %s"
                     % ", ".join(silent[:10]))
    return notes


# --- gitleaks ---

GITLEAKS_LOW_SIGNAL = {"generic-api-key"}


def leaked_secret(project, r):
    """The secret behind a Gitleaks hit, read back from its commit or file; "" when it can't be found.

    Gitleaks runs fully redacted so no secret reaches raw/. The value stays in memory: it tells secrets
    apart and is never written anywhere."""
    path = r.get("File", "").replace("\\", "/")
    if r.get("Commit"):
        text = diff.git_text(project, ["cat-file", "blob", "%s:%s" % (r["Commit"], path)])  # runs no textconv
    else:
        full = os.path.join(project, path)
        text = read_text(full) if inside(project, full) else ""
    first, last = int(r.get("StartLine") or 0), int(r.get("EndLine") or r.get("StartLine") or 0)
    lines = text.encode("utf-8").split(b"\n")[first - 1:last] if first > 0 else []
    if not lines or not r.get("StartColumn") or not r.get("EndColumn"):
        return ""
    block = b"\n".join(lines)
    start, end = r["StartColumn"] - 1, len(block) - len(lines[-1]) + r["EndColumn"]
    before, _, after = r.get("Match", "").partition("REDACTED")
    # columns count bytes, and are one too high when the hit is not on the first line of its diff hunk
    for shift in (0, 1):
        lo = max(0, start - shift)
        hit = block[lo:end - shift].decode("utf-8", "replace")
        boundary = lo == 0 or not (block[lo - 1:lo].isalnum() or block[lo - 1:lo] == b"_")
        if boundary and hit.startswith(before) and hit.endswith(after):
            return hit[len(before):len(hit) - len(after)]
    return ""


def reachable_from(project, commit):
    """'branch main, tag v1' for the refs whose history contains the commit."""
    out = diff.git_text(project, ["for-each-ref", "--contains", commit, "--format=%(refname)",
                                  "refs/heads", "refs/remotes", "refs/tags"])
    names = []
    for ref in out.splitlines():
        _, kind, name = ref.split("/", 2)
        if not name.endswith("/HEAD"):
            names.append("%s %s" % ({"heads": "branch", "remotes": "remote branch", "tags": "tag"}[kind], name))
    more = ", and %d more" % (len(names) - 8) if len(names) > 8 else ""
    return ", ".join(names[:8]) + more if names else "no branch or tag"


def current_line(project, path, secret):
    """Line where the secret still is in the working tree, else None."""
    full = os.path.join(project, path)
    text = read_text(full) if secret and inside(project, full) else ""
    at = text.find(secret) if secret else -1
    return text.count("\n", 0, at) + 1 if at >= 0 else None


def gitleaks(project, cfg, raw_dir, git, changes=None):
    exe = which("gitleaks")
    if not exe:
        return None, []
    history = (cfg.get("scanners") or {}).get("gitleaks_history", True)
    mode = "git" if (git.get("is_toplevel") and history) else "dir"
    extra = []
    if mode == "git":
        # git log -p runs the repo's textconv commands unless told not to. --log-opts replaces gitleaks'
        # own options, so a full history scan has to restate them.
        commits = "%s..HEAD" % changes["base"] if changes else "--full-history --all --diff-filter=tuxdb"
        extra = ["--log-opts=--no-textconv --no-ext-diff " + commits]
    runs = [(mode, extra, "gitleaks.json")]
    # the commit range also catches a secret added and removed again inside the change
    if changes and mode == "git" and changes["dirty"]:
        runs.append(("dir", [], "gitleaks-worktree.json"))
    data = []
    for run_mode, extra, filename in runs:
        report = os.path.join(raw_dir, filename)
        if os.path.lexists(report):
            os.remove(report)
        cmd = [exe, run_mode, "--report-format", "json", "--report-path", report, "--redact=100",
               "--no-banner", "--exit-code", "0", "--log-level", "error"] + extra + ["."]
        code, out, err = run_cmd(cmd, project, 900, env=diff.safe_env(project, filters=bool(changes)))
        found = read_json(report, None)
        if found is None:
            return {"status": "failed", "note": (err or out).strip()[-300:]}, []
        if changes and run_mode == "dir":  # dir mode reads the whole tree
            found = [r for r in found if r.get("File", "").replace("\\", "/") in changes["files"]]
        data.extend(found)
    findings = []
    excludes = DEFAULT_EXCLUDES + list(cfg.get("exclude") or [])
    groups = {}  # one per distinct secret, however many commits and files it is in
    for r in sorted(data, key=lambda r: (r.get("Date") or "9", r.get("File", ""), r.get("StartLine") or 0)):
        path = r.get("File", "").replace("\\", "/")
        if is_excluded(path, excludes):
            continue  # dir mode has no exclude flag; drop our own output, deps, builds
        rule, secret = r.get("RuleID", "secret"), leaked_secret(project, r)
        roles = jwt_roles(secret) if rule == "jwt" else []
        if roles and all(role in ("anon", "authenticated") for role in roles):
            continue  # Supabase anon/publishable keys are meant to ship to clients
        key = (rule, secret) if secret else (rule, path, r.get("StartLine"), r.get("Match"))
        groups.setdefault(key, (secret, []))[1].append(r)
    for secret, hits in groups.values():
        rule, what = hits[0].get("RuleID", "secret"), hits[0].get("Description") or hits[0].get("RuleID", "secret")
        low = rule in GITLEAKS_LOW_SIGNAL
        origin = next((r for r in hits if r.get("Commit")), None)  # hits are oldest first
        places = {}
        for r in hits:
            path, line = r.get("File", "").replace("\\", "/"), max(1, int(r.get("StartLine") or 1))
            now = current_line(project, path, secret) if r.get("Commit") else line
            loc = {"path": path, "start_line": now or line,
                   "end_line": (now or line) + max(0, int(r.get("EndLine") or 0) - int(r.get("StartLine") or 0)),
                   "snippet": redact(r.get("Match", "").replace("REDACTED", mask(secret) if secret else "[redacted]"))[:400]}
            if not now:  # that line of today's file is something else, so anchor on the commit
                loc["symbol"] = "commit %s:%s:%d" % (r["Commit"][:10], path, line)
            places.setdefault(path, (0 if now else 1, loc))
        ranked = sorted(places.values(), key=lambda p: p[0])  # files that still hold it first
        gone = ranked[0][0] == 1
        evidence = []
        if origin:
            evidence.append("commit %s on %s, reachable from %s" % (
                origin["Commit"][:10], (origin.get("Date") or "?")[:10], reachable_from(project, origin["Commit"])))
            evidence.append("no longer in the current files" if gone else "still in the current files")
        evidence.append("gitleaks rule %s" % rule)
        claims = jwt_summary(secret)
        if claims:
            evidence.append("JWT claims, decoded but not verified: %s" % claims)
        f = {
            "rule_id": "gitleaks:" + rule.lower(),
            "title": ("Secret in git history, commit %s: %s" % (origin["Commit"][:10], what) if gone else
                      "Secret in source: %s" % what)[:120],
            "severity": "medium" if low else "high",
            "confidence": "suspected" if low else "likely",
            "area": "secrets",
            "pack": "core",
            "source": "scanner",
            "tool": "gitleaks",
            "cwe": ["CWE-798"],
            "locations": [loc for _, loc in ranked[:20]],
            "description": "%s found by gitleaks%s." % (what, " in git history" if origin else ""),
            "impact": "Anyone with read access to the code or its history can use this credential.",
            "fix": "Revoke it with whoever issued it and issue a new one; do not test whether it still works. Then "
                   "load the new one from the environment or a secret manager%s. Rewriting git history is optional and "
                   "does not replace revoking." % ("" if gone else ", and remove it from the code"),
            "evidence": "; ".join(evidence),
        }
        if changes and origin:
            f["introduced_by_change"] = True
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
            lock = os.path.join(project, src)
            if inside(project, lock) and sbom.dev_only(lock, name):
                rank_as_development(f, sev if best else "unrated")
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
        "_advisories": list(ids),
    }


def rank_as_development(f, advisory):
    """One level below a runtime dependency, with the advisory's own severity still in the title."""
    f["severity"] = SEVERITIES[min(SEVERITIES.index(f["severity"]) + 1, len(SEVERITIES) - 1)]
    f["title"] = ("Development-only, advisory %s: %s" % (advisory, f["title"]))[:120]
    f["description"] += (" The lockfile lists it as a development dependency only, so it is ranked one level below "
                         "the same advisory in a runtime dependency (advisory severity: %s). Build and CI machines "
                         "still run it." % advisory)


def npm_audit(project, raw_dir):
    exe = which("npm")
    if not exe:
        return None, []
    locks = [p for p in glob.glob(os.path.join(project, "**", "package-lock.json"), recursive=True)
             if "node_modules" not in p and inside(project, p)]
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


PIP_AUDIT_VERSIONS, PIP_AUDIT_SECONDS = 5, 600  # versions per package; time for all runs together
# option lines in a requirements file that name no dependency
PIP_OPTIONS = {"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--no-index", "--hash",
               "--require-hashes", "--no-binary", "--only-binary", "--prefer-binary", "--pre", "--trusted-host",
               "--use-feature"}
# name[extras]==version (PEP 440), optionally followed by a marker, comment, line continuation or hashes
PINNED = re.compile(
    r"([A-Z0-9](?:[A-Z0-9._-]*[A-Z0-9])?)\s*(?:\[[^\]]*\]\s*)?==\s*"
    r"(v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?\d*)?"
    r"(?:-\d+|[-_.]?(?:post|rev|r)[-_.]?\d*)?(?:[-_.]?dev[-_.]?\d*)?(?:\+[A-Z0-9]+(?:[-_.][A-Z0-9]+)*)?)"
    r"(?:\s*(?:[;#\\]|--hash).*)?$", re.I)


def exact_pins(text):
    """The `name==version` pins of a requirements file as {name: [versions]}, plus the count of other
    requirements. Nothing else may reach pip-audit: to resolve it, pip-audit installs it, which runs
    code from the audited repo."""
    pins, other = {}, 0
    for line in map(str.strip, text.splitlines()):
        m = PINNED.match(line) if len(line) <= 2000 else None
        if m:
            versions = pins.setdefault(re.sub(r"[-_.]+", "-", m.group(1)).lower(), [])
            if m.group(2) not in versions:
                if len(versions) < PIP_AUDIT_VERSIONS:
                    versions.append(m.group(2))
                else:
                    other += 1
        elif line and not line.startswith("#") and re.split(r"[ \t=]", line, maxsplit=1)[0] not in PIP_OPTIONS:
            other += 1
    return pins, other


def pip_audit(project, raw_dir):
    exe = which("pip-audit")
    if not exe:
        return None, []
    reqs = [p for p in glob.glob(os.path.join(project, "**", "requirements*.txt"), recursive=True)
            if "node_modules" not in p and ".venv" not in p and inside(project, p)]
    if not reqs:
        return {"status": "skipped", "note": "no requirements*.txt"}, []
    findings, checked, unchecked, failed = [], 0, 0, []
    deadline = time.monotonic() + PIP_AUDIT_SECONDS
    with tempfile.TemporaryDirectory() as tmp:
        safe = os.path.join(tmp, "requirements.txt")
        for req in reqs:
            pins, other = exact_pins(read_text(req))
            unchecked += other
            rel = os.path.relpath(req, project).replace("\\", "/")
            # a file may pin one package twice (different markers); pip-audit takes one version per run
            for i in range(max(map(len, pins.values()), default=0)):
                write_text(safe, "".join("%s==%s\n" % (n, v[i]) for n, v in pins.items() if i < len(v)))
                left = deadline - time.monotonic()
                out = run_cmd([exe, "-r", safe, "--no-deps", "--disable-pip", "-f", "json",
                               "--progress-spinner", "off"], tmp, left)[1] if left > 0 else ""
                try:
                    audited = json.loads(out)["dependencies"]
                except (ValueError, KeyError, TypeError):
                    failed.extend([rel] if rel not in failed else [])
                    continue
                for dep in audited:
                    if dep.get("skip_reason"):
                        unchecked += 1
                        continue
                    checked += 1
                    vulns = dep.get("vulns") or []
                    if vulns:
                        findings.append(dep_finding("pip-audit", "PyPI", dep.get("name"), dep.get("version", "?"),
                                                    "medium", [v.get("id") for v in vulns], [], rel))
    notes = []
    if failed:
        notes.append("NOT CHECKED: pip-audit did not finish for %s" % ", ".join(failed[:5]))
    if unchecked:
        notes.append("NOT CHECKED: %d requirement(s) not pinned with == or skipped by pip-audit" % unchecked)
    status = {"status": "ran" if checked else "failed" if failed else "skipped", "findings": len(findings)}
    if notes or not checked:
        status["note"] = "; ".join(notes) or "no == pins to check"
    return status, findings

# --- codeql ---

# recon language -> CodeQL extractor, for languages CodeQL can analyse without building them
CODEQL_NO_BUILD = {"JavaScript": "javascript-typescript", "TypeScript": "javascript-typescript", "Vue": "javascript-typescript",
                   "Svelte": "javascript-typescript", "Python": "python", "Ruby": "ruby"}
CODEQL_COMPILED = {"Go": "go", "Java": "java-kotlin", "Kotlin": "java-kotlin", "C#": "csharp", "Swift": "swift",
                   "Rust": "rust"}
CODEQL_LEVEL = {"error": "high", "warning": "medium", "note": "low"}


def codeql_languages(recon_langs, builds):
    """(langs to analyse, langs skipped). Compiled languages need a --codeql-build command."""
    langs, skipped = [], []
    for name in recon_langs or {}:
        lang = CODEQL_NO_BUILD.get(name) or CODEQL_COMPILED.get(name)
        if not lang or lang in langs:
            continue
        if lang in CODEQL_NO_BUILD.values() or (builds or {}).get(lang):
            langs.append(lang)
        elif lang not in skipped:
            skipped.append(lang)
    return langs, skipped


def codeql_findings(sarif, project):
    """Convert CodeQL SARIF to candidates with the same area and severity mapping as Semgrep."""
    findings = []
    for run in (sarif or {}).get("runs", []):
        rules = {}
        driver = (run.get("tool") or {}).get("driver") or {}
        for ext in [driver] + list((run.get("tool") or {}).get("extensions") or []):
            for r in ext.get("rules") or []:
                rules[r.get("id")] = r
        for res in run.get("results", []):
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or "unknown"
            rule = rules.get(rid) or {}
            props = rule.get("properties") or {}
            tags = props.get("tags") or []
            cwes = cwe_list({"cwe": [t.upper() for t in tags if "cwe-" in t.lower()]})
            cwes = ["CWE-%d" % int(c.split("-")[1]) for c in cwes]
            try:
                score = float(props.get("security-severity"))
            except (TypeError, ValueError):
                score = None
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            sev = sev_from_cvss(score) if score else CODEQL_LEVEL.get(level, "medium")
            conf = "likely" if str(props.get("precision", "")).lower() in ("high", "very-high") else "suspected"
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            path = ((loc.get("artifactLocation") or {}).get("uri") or "").replace("\\", "/")
            region = loc.get("region") or {}
            start = region.get("startLine") or 1
            if not path:
                continue
            src = read_text(os.path.join(project, path)).splitlines()
            snippet = "\n".join(src[start - 1:(region.get("endLine") or start)])
            msg = ((res.get("message") or {}).get("text") or rule.get("shortDescription", {}).get("text") or rid)
            msg = re.sub(r"\[([^\]]*)\]\(\d+\)", r"\1", msg)  # drop SARIF placeholder links
            steps = sum(len(tf.get("locations") or []) for cf in res.get("codeFlows") or []
                        for tf in cf.get("threadFlows") or [])
            f = {
                "rule_id": ("codeql:" + rid).lower()[:120],
                "title": short_title((rule.get("shortDescription") or {}).get("text") or msg),
                "severity": sev,
                "confidence": conf,
                "area": area_for(cwes),
                "pack": "core",
                "source": "scanner",
                "tool": "codeql",
                "locations": [{"path": path, "start_line": start, "end_line": region.get("endLine") or start,
                               "snippet": redact(snippet.strip())[:400]}],
                "description": msg.strip(),
                "evidence": "codeql query %s%s" % (rid, ", data flow of %d steps" % steps if steps else ""),
            }
            if cwes:
                f["cwe"] = cwes
            findings.append(f)
    return findings


def codeql(project, cfg, raw_dir, recon_langs, builds=None):
    """builds: {lang: command} from --codeql-build only. A build runs the project's own code, so the command
    must come from the operator, never from audit.config.yml, which a pull request can change."""
    builds = builds or {}
    ccfg = (cfg.get("scanners") or {}).get("codeql")
    ccfg = ccfg if isinstance(ccfg, dict) else {"enabled": ccfg}
    if ccfg.get("enabled") is False:
        return {"status": "skipped", "note": "disabled by scanners.codeql"}, []
    exe = which("codeql")
    if not exe:
        return None, []
    langs, skipped = codeql_languages(recon_langs, builds)
    note = "compiled languages skipped (pass --codeql-build LANG=CMD): %s" % ", ".join(skipped) if skipped else ""
    if ccfg.get("build"):
        note = "; ".join(x for x in (note, "ignored scanners.codeql.build from audit.config.yml: build commands "
                                     "come only from --codeql-build") if x)
    if not langs:
        return {"status": "skipped", "note": note or "no language CodeQL supports"}, []
    limit = int(ccfg.get("timeout_minutes") or 20) * 60
    # databases go outside the project so the extractor never indexes them; they are rebuilt each run
    db_root = tempfile.mkdtemp(prefix="agent-audit-codeql-")
    findings, notes, build_secs = [], [note] if note else [], {}
    for lang in langs:
        db = os.path.join(db_root, lang)
        cmd = [exe, "database", "create", db, "--language=" + lang, "--source-root=.", "--overwrite"]
        build = builds.get(lang)
        cmd += ["--command=" + build] if build else ["--build-mode=none"]
        t0 = time.time()
        code, out, err = run_cmd(cmd, project, limit)
        build_secs[lang] = round(time.time() - t0, 1)
        if code != 0:
            notes.append("%s database failed: %s" % (lang, (err or out).strip()[-200:]))
            continue
        sarif_path = os.path.join(raw_dir, "codeql-%s.sarif" % lang)
        code, out, err = run_cmd([exe, "database", "analyze", db, "codeql/%s-queries:codeql-suites/%s-security-extended.qls"
                                  % (lang.split("-")[0], lang.split("-")[0]), "--format=sarif-latest",
                                  "--output=" + sarif_path, "--download"], project, limit)
        if code != 0:
            notes.append("%s analysis failed: %s" % (lang, (err or out).strip()[-200:]))
            continue
        findings += codeql_findings(read_json(sarif_path, {}), project)
    shutil.rmtree(db_root, ignore_errors=True)
    status = {"status": "ran" if build_secs and len(notes) < len(langs) + bool(note) else "failed",
              "findings": len(findings), "languages": langs, "database_seconds": build_secs}
    if notes:
        status["note"] = "; ".join(notes)
    return status, findings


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


DEP_FILES = LOCKFILES | {name.lower() for name in MANIFEST_LOCKS} | {
    "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "packages.config",
    "mix.exs", "pubspec.yaml", "setup.cfg", "buildscript-gradle.lockfile", "verification-metadata.xml",
    "deps.json", "renv.lock", "conan.lock", "cabal.project.freeze", "stack.yaml.lock", "conda-lock.yml"} | {
    name.lower() for names in MANIFEST_LOCKS.values() for name in names}


def is_dependency_file(path):
    base = os.path.basename(path).lower()
    if base.endswith((".txt", ".in")):
        folder = os.path.basename(os.path.dirname(path)).lower()
        return "requirements" in base or folder == "requirements"
    return base in DEP_FILES


def only_new_advisories(result, base_result, renames=None):
    """Keep the dependency findings with an advisory the base commit's manifests didn't already have."""
    status, found = result
    base_status, old = base_result
    if status is None or status["status"] != "ran":
        return result
    if base_status is not None and base_status["status"] == "failed":
        status["note"] = "; ".join(filter(None, [status.get("note"), "could not scan the base commit, so "
                                                  "these include dependencies that were already there"]))
        old = []
    def keys(f, path):
        # "npm" and "?" stand for an advisory without an id, so compare those by name and version
        return {(path, f["locations"][0]["symbol"], f["title"] if i in ("npm", "?") else i) for i in f["_advisories"]}

    known = set().union(*(keys(f, f["locations"][0]["path"]) for f in old))
    new = [f for f in found
           if keys(f, (renames or {}).get(f["locations"][0]["path"], f["locations"][0]["path"])) - known]
    if len(new) < len(found):
        status["note"] = "; ".join(filter(None, [status.get("note"), "%d findings left out: already in the base"
                                                  % (len(found) - len(new))]))
    for f in new:
        f["introduced_by_change"] = True  # a version bump need not touch the line the finding points at
    status["findings"] = len(new)
    return status, new


def write_sbom(project, cfg, od, raw_dir, osv_ran):
    """sbom.cdx.json from the lockfiles, with OSV results when osv-scanner ran this time."""
    osv_data = read_json(os.path.join(raw_dir, "osv-scanner.json"), None) if osv_ran else None
    version = (read_json(os.path.join(TOOLKIT_ROOT, ".claude-plugin", "plugin.json"), {}) or {}).get("version", "")
    bom, errors = sbom.build(project, osv_data, cfg.get("exclude"), version,
                             datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
    write_json(os.path.join(od, "sbom.cdx.json"), bom)
    print("SBOM: %d components, %d vulnerabilities -> %s%s" % (
        len(bom["components"]), len(bom.get("vulnerabilities") or []), os.path.join(od, "sbom.cdx.json"),
        "" if osv_ran else " (no osv-scanner run, so no vulnerabilities linked)"))
    for e in errors:
        eprint("SBOM: could not read %s" % e)


def main():
    configure_stdout()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--only", help="comma list: semgrep,gitleaks,osv-scanner,npm-audit,pip-audit,codeql,packs,local-rules")
    ap.add_argument("--offline", action="store_true", help="skip Semgrep registry rulesets")
    ap.add_argument("--codeql-build", action="append", default=[], metavar="LANG=CMD",
                    help="let CodeQL build a compiled language with this command (runs the project's build; "
                         "only for code you trust), e.g. go='go build ./...'")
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
    changes = recon.get("diff")

    def want(name):
        return only is None or name in only

    tools, findings = [], []
    if want("local-rules"):
        result = local_rules(project, cfg, raw_dir, changes)
        status, found = result or ({"status": "none"}, [])
        for f in found:
            redact_finding(f)
        found = [f for f in found if not validate(f)]
        write_json(os.path.join(cand_dir, "local-rules.json"), found)
        if result:
            tools.append(dict(status, name="local-rules"))
        if only == {"local-rules"}:  # a rerun after writing a rule: keep the earlier scan's files
            print("Project rules: %s, %d candidates%s" % (
                status["status"], len(found), " - " + status["note"] if status.get("note") else ""))
            print("\n".join(digest.grouped(found, 20)))
            return

    def record(name, result):
        status, found = result
        for f in found:
            f.pop("_advisories", None)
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
        record("semgrep", semgrep(project, packs, cfg, raw_dir, args.offline, changes))
    if want("gitleaks"):
        record("gitleaks", gitleaks(project, cfg, raw_dir, recon.get("git", {}), changes))
    osv_ran = False
    skip_deps = bool(changes) and not any(map(is_dependency_file, list(changes["files"]) + changes["deleted"]))
    with tempfile.TemporaryDirectory() as tmp:
        base_dir, base_raw = os.path.join(tmp, "base"), os.path.join(tmp, "raw")
        os.makedirs(base_dir)
        os.makedirs(base_raw)
        if changes and not skip_deps:
            diff.export_base(project, changes["base"], is_dependency_file, base_dir)

        def deps(scan_one):
            result = scan_one(project, raw_dir)
            if not changes or result[0] is None:
                return result
            return only_new_advisories(result, scan_one(base_dir, base_raw), changes.get("renames"))

        if skip_deps:
            if want("osv-scanner"):
                tools.append({"name": "osv-scanner", "status": "skipped",
                              "note": "no dependency manifest or lockfile changed"})
        else:
            if want("osv-scanner"):
                res = deps(lambda p, raw: osv(p, cfg, raw))
                record("osv-scanner", res)
                osv_ran = res[0] is not None and res[0].get("status") == "ran"
            if not osv_ran:  # fallbacks only when osv-scanner did not cover dependencies
                if want("npm-audit"):
                    record("npm-audit", deps(npm_audit))
                if want("pip-audit"):
                    record("pip-audit", deps(pip_audit))
    if want("codeql"):
        if changes and not any(os.path.splitext(p)[1].lower() in SOURCE_EXTS for p in changes["files"]):
            tools.append({"name": "codeql", "status": "skipped", "note": "no source file changed"})
        else:
            builds = dict(b.split("=", 1) for b in args.codeql_build if "=" in b)
            record("codeql", codeql(project, cfg, raw_dir, recon.get("languages"), builds))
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
    write_sbom(project, cfg, od, raw_dir, osv_ran)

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
    for path in sorted(glob.glob(os.path.join(cand_dir, "pack-*.json"))) + [os.path.join(cand_dir, "local-rules.json")]:
        clean += [f for f in read_json(path, []) if not validate(f)]
    if clean:
        print("Candidates by area, pack scripts included (triage merges repeats):")
        print("\n".join(digest.area_counts(clean) + ["Worst first:"] + digest.grouped(clean, 10)))


if __name__ == "__main__":
    main()
