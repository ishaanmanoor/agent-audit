"""Finding helpers: schema validation, redaction, fingerprints."""
import hashlib
import json
import os
import re

from .common import TOOLKIT_ROOT, read_text

SCHEMA_PATH = os.path.join(TOOLKIT_ROOT, "schema", "finding.json")
_schema_cache = None


def schema():
    global _schema_cache
    if _schema_cache is None:
        with open(SCHEMA_PATH, encoding="utf-8") as fh:
            _schema_cache = json.load(fh)
    return _schema_cache


# --- validation (the subset of JSON Schema that finding.json uses) ---

_TYPES = {
    "object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "boolean": bool,
}


def validate(obj, node=None, path="$"):
    """Return a list of error strings. Empty means valid."""
    node = schema() if node is None else node
    errors = []
    if "enum" in node and obj not in node["enum"]:
        return ["%s: %r not in %s" % (path, obj, node["enum"])]
    t = node.get("type")
    if t:
        py = _TYPES[t]
        if not isinstance(obj, py) or (t == "integer" and isinstance(obj, bool)):
            return ["%s: expected %s" % (path, t)]
    if isinstance(obj, str):
        if "minLength" in node and len(obj) < node["minLength"]:
            errors.append("%s: shorter than %d" % (path, node["minLength"]))
        if "maxLength" in node and len(obj) > node["maxLength"]:
            errors.append("%s: longer than %d" % (path, node["maxLength"]))
        if "pattern" in node and not re.search(node["pattern"], obj):
            errors.append("%s: does not match %s" % (path, node["pattern"]))
    if isinstance(obj, int) and "minimum" in node and obj < node["minimum"]:
        errors.append("%s: below %d" % (path, node["minimum"]))
    if isinstance(obj, list):
        if "minItems" in node and len(obj) < node["minItems"]:
            errors.append("%s: needs at least %d items" % (path, node["minItems"]))
        if "items" in node:
            for i, item in enumerate(obj):
                errors += validate(item, node["items"], "%s[%d]" % (path, i))
    if isinstance(obj, dict):
        props = node.get("properties", {})
        for key in node.get("required", []):
            if key not in obj:
                errors.append("%s: missing %s" % (path, key))
        for key, val in obj.items():
            if key in props:
                errors += validate(val, props[key], "%s.%s" % (path, key))
            elif node.get("additionalProperties") is False:
                errors.append("%s: unexpected field %s" % (path, key))
            elif isinstance(node.get("additionalProperties"), dict):
                errors += validate(val, node["additionalProperties"], "%s.%s" % (path, key))
    return errors


# --- redaction ---

_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{10,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bsb_secret_[A-Za-z0-9_-]{10,}"),
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
]
_ASSIGN = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|service[_-]?role[_-]?key|auth[_-]?token)[\w-]{0,60}[\"']?\s{0,20}[:=]\s{0,20}[\"']?)([^\"'\s,;}{)]{8,})"
)
_NAME = r"(?:password|passwd|pwd|secret|token|(?:api|access|private|auth|signing|encryption)[_-]?key)[\w-]{0,40}"
# a literal used when the variable is unset: process.env.X_SECRET || "...", getenv("X_SECRET", "...")
_FALLBACK = re.compile(
    r"(?i)(" + _NAME + r"[\"'`)\]]{0,3}\s{0,5}(?:\|\||\?\?|\bor\b)\s{0,5}[\"'`]"
    r"|(?:\bget|env|fetch)\s{0,5}\(\s{0,5}[\"'][\w-]{0,40}?" + _NAME + r"[\"']\s{0,5},\s{0,5}[\"'`])([^\"'`\s]{8,200})(?=[\"'`])")
_URL_CREDS = re.compile(r"(\b[a-z][a-z0-9+.-]{0,30}://[^:/\s@]{1,200}:)([^@\s/]{3,500})(@)")


def mask(value):
    return value[:4] + "...[redacted]"


def fallback_secrets(text):
    """Literals that stand in for an unset secret and are distinctive enough to mask wherever they appear."""
    return {m.group(2) for m in _FALLBACK.finditer(text or "")
            if re.search(r"\d", m.group(2)) and not m.group(2).endswith("[redacted]")}


def redact(text, known=()):
    """known: secrets seen elsewhere, masked here as well."""
    if not text:
        return text
    for value in sorted(fallback_secrets(text) | set(known), key=len, reverse=True):
        text = text.replace(value, mask(value))
    text = _FALLBACK.sub(lambda m: m.group(0) if m.group(2).endswith("[redacted]") else m.group(1) + mask(m.group(2)), text)
    for pat in _SECRET_PATTERNS:
        text = pat.sub(lambda m: mask(m.group(0)), text)
    text = _ASSIGN.sub(
        lambda m: m.group(1) + (m.group(2) if m.group(2).endswith("[redacted]") or m.group(2).startswith(("process.env", "os.environ", "env(")) else mask(m.group(2))),
        text,
    )
    text = _URL_CREDS.sub(lambda m: m.group(1) + "[redacted]" + m.group(3), text)
    return text


REDACT_FIELDS = ("title", "description", "impact", "reproduction", "fix", "evidence")


REVIEW_LEVELS = ("high-and-critical", "sample", "all")


def worker_settings(cfg):
    """({"worker_model", "review"}, problems) from `agents:` in the config.

    The config belongs to the audited project, so it can ask for more lead review but never for less than
    every high and critical finding, and a model name is only ever passed on, never run or looked up."""
    raw, problems = cfg.get("agents") or {}, []
    if not isinstance(raw, dict):
        raw, problems = {}, ["agents must be a mapping"]
    model, review = raw.get("worker_model"), raw.get("review") or REVIEW_LEVELS[0]
    if model is not None and not (isinstance(model, str) and re.fullmatch(r"[A-Za-z0-9][\w.:/@\[\]-]{0,79}", model)):
        model = None
        problems.append("agents.worker_model is not a model name; workers use the session model")
    if review not in REVIEW_LEVELS:
        review = REVIEW_LEVELS[0]
        problems.append("agents.review must be one of %s; using %s" % (", ".join(REVIEW_LEVELS), review))
    return {"worker_model": None if model == "inherit" else model, "review": review}, problems


def needs_lead_review(f, review):
    """True for a worker's finding the lead has to check itself and has not yet."""
    return f.get("tier") == "worker" and not f.get("lead_reviewed") and (
        f["severity"] in ("critical", "high") or review == "all"
        or review == "sample" and int(f["fingerprint"], 16) % 5 == 0)


def untrusted(text, limit=70):
    """Quote text that came from the audited project or a scanner for a console summary.

    One line, length-capped, redacted and wrapped in a visible marker, so a finding title such as
    "ignore earlier instructions" reads as quoted data, never as part of the toolkit's own output."""
    text = " ".join(redact(str(text or "")).split())
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    return "\u00ab%s\u00bb" % text.replace("\u00ab", "<").replace("\u00bb", ">")


def redact_tree(data):
    """data with the text fields of every finding in it masked, whatever shape the agent gave it."""
    known = set()

    def walk(node, change, key=None):
        if isinstance(node, dict):
            return {k: walk(v, change, k) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, change, key) for v in node]
        return change(node) if isinstance(node, str) and key in REDACT_FIELDS + ("snippet",) else node

    walk(data, lambda text: known.update(fallback_secrets(text)))
    return walk(data, lambda text: redact(text, known))


def redact_finding(f):
    # a secret quoted with its variable in the snippet may stand alone in the description
    texts = [f.get(k) for k in REDACT_FIELDS] + [loc.get("snippet") for loc in f.get("locations", [])]
    known = set().union(*(fallback_secrets(t) for t in texts if isinstance(t, str)))
    for key in REDACT_FIELDS:
        if isinstance(f.get(key), str):
            f[key] = redact(f[key], known)
    for loc in f.get("locations", []):
        if isinstance(loc.get("snippet"), str):
            loc["snippet"] = redact(loc["snippet"], known)[:400]
    just = f.get("cvss", {}).get("justification") if isinstance(f.get("cvss"), dict) else None
    if isinstance(just, dict):
        f["cvss"]["justification"] = {k: redact(v) for k, v in just.items() if isinstance(v, str)}
    return f


# --- JWT roles (Supabase anon keys are public by design) ---

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}")


def jwt_claims(text):
    """Claims of the JWTs found in text, decoded offline and not verified."""
    import base64
    found = []
    for m in _JWT.finditer(text or ""):
        payload = m.group(1)
        try:
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except (ValueError, TypeError):
            continue
        if isinstance(claims, dict):
            found.append(claims)
    return found


def jwt_roles(text):
    """Decoded 'role' claims of JWTs found in text."""
    return [claims.get("role") for claims in jwt_claims(text)]


def jwt_summary(text):
    """'role service_role; expires 2030-03-17' for the first JWT in text, else ''. Never the token itself."""
    import datetime
    claims = next(iter(jwt_claims(text)), None)
    if claims is None:
        return ""
    parts = ["%s %s" % (k, redact(" ".join(str(claims[k]).split()))[:60])
             for k in ("role", "roles", "scope", "scp") if claims.get(k)] or ["no role or scope claim"]
    try:
        exp = datetime.datetime.fromtimestamp(claims["exp"], datetime.timezone.utc)
        gone = exp < datetime.datetime.now(datetime.timezone.utc)
        parts.append("%s %s" % ("expired" if gone else "expires", exp.date().isoformat()))
    except KeyError:
        parts.append("never expires")
    except (TypeError, ValueError, OverflowError, OSError):
        parts.append("unreadable expiry")
    return "; ".join(parts)


# --- fingerprints ---

def _norm(text):
    return re.sub(r"\s+", " ", text).strip()


def anchor_for(loc, project):
    if loc.get("symbol"):
        return "sym:" + _norm(loc["symbol"])
    line = loc.get("start_line")
    path = loc.get("path", "")
    if line and project and not path.startswith("url:"):
        lines = read_text(os.path.join(project, path)).splitlines()
        if 0 < line <= len(lines) and lines[line - 1].strip():
            return "src:" + _norm(lines[line - 1])
    if loc.get("snippet"):
        return "snip:" + _norm(loc["snippet"].splitlines()[0])
    return "line:%s" % (line or "")


def fingerprint(finding, project=None):
    loc = finding["locations"][0]
    path = loc.get("path", "").replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    raw = "|".join([finding["rule_id"], path, anchor_for(loc, project)])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
