"""Guarded HTTP client for phase 4. Every live request in the toolkit goes through LiveClient."""
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from .common import out_dir, write_json
from .findings import redact

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
# POST bodies that read but never change state
MCP_READ_RPC = {"initialize", "notifications/initialized", "tools/list", "resources/list", "prompts/list",
                "resources/templates/list", "ping"}
PROD_WORD = re.compile(r"(^|[^a-z0-9])(prod|production)([^a-z0-9]|$)", re.I)


class Refused(Exception):
    pass


def resolve_env(value):
    if isinstance(value, str) and value.startswith("env:"):
        return os.environ.get(value[4:], "")
    return value or ""


def is_production(target, live_cfg):
    host = (urllib.parse.urlsplit(target["base_url"]).hostname or "").lower()
    listed = [h.lower() for h in live_cfg.get("production_hosts") or []]
    if host in listed or any(host.endswith("." + h) for h in listed):
        return True
    return bool(PROD_WORD.search(target.get("name", "")) or PROD_WORD.search(host))


def blocked_address(host):
    """Cloud metadata and link-local addresses are never probed."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.is_link_local or str(ip) in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200"):
            return True
    return False


def typed_confirmation(host):
    """Read the host name from the real console, not stdin, so an agent can't answer for the user."""
    path = "CONIN$" if os.name == "nt" else "/dev/tty"
    try:
        with open(path, "r") as tty_in:
            sys.stderr.write("Target %s is production. Type its host name to continue: " % host)
            sys.stderr.flush()
            return tty_in.readline().strip() == host
    except OSError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class LiveClient:
    def __init__(self, project, cfg, confirm=typed_confirmation, sleep=time.sleep):
        self.project = project
        self.live = (cfg or {}).get("live") or {}
        self.targets = {t["name"]: t for t in self.live.get("targets") or [] if t.get("name") and t.get("base_url")}
        self.rate = float(self.live.get("rate_limit_per_second") or 2)
        self.budget = int(self.live.get("max_requests") or 200)
        self.sent = 0
        self.last = 0.0
        self.log = []
        self.sleep = sleep
        self.opener = urllib.request.build_opener(_NoRedirect)
        self.cleared = set()
        self.confirm = confirm

    def check_target(self, name):
        if name in self.cleared:
            return self.targets[name]
        t = self.targets.get(name)
        if not t:
            raise Refused("target %r is not in live.targets in audit.config.yml" % name)
        parts = urllib.parse.urlsplit(t["base_url"])
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise Refused("target %s: base_url must be http(s)://host" % name)
        if blocked_address(parts.hostname):
            raise Refused("target %s resolves to a link-local or cloud metadata address" % name)
        if is_production(t, self.live):
            if self.live.get("allow_production") is not True:
                raise Refused("target %s looks like production; set live.allow_production: true to allow it" % name)
            if not self.confirm(parts.hostname):
                raise Refused("production target %s was not confirmed at the console" % name)
        self.cleared.add(name)
        return t

    def _allowed(self, method, body):
        if method in READ_METHODS:
            return True
        if method == "POST" and isinstance(body, dict):
            if body.get("jsonrpc") == "2.0" and body.get("method") in MCP_READ_RPC:
                return True
            if body.get("_login") is True:  # credential exchange, e.g. Supabase password grant
                return True
        return False

    def request(self, target, method, path, headers=None, body=None, purpose=""):
        """Send one request to path under target's base_url. Returns dict(status, headers, body)."""
        method = method.upper()
        t = self.check_target(target)
        if not self._allowed(method, body):
            raise Refused("%s with this body is not a read-only request" % method)
        base = t["base_url"].rstrip("/")
        url = base + "/" + path.lstrip("/") if path else base
        if urllib.parse.urlsplit(url).netloc != urllib.parse.urlsplit(base).netloc:
            raise Refused("path %r leaves the target host" % path)
        if self.sent >= self.budget:
            raise Refused("request budget of %d used up (live.max_requests)" % self.budget)
        wait = 1.0 / self.rate - (time.monotonic() - self.last)
        if wait > 0:
            self.sleep(wait)
        data = None
        hdrs = {"User-Agent": "agent-audit-probe", "Accept": "application/json, */*"}
        hdrs.update(headers or {})
        if body is not None:
            clean = {k: v for k, v in body.items() if k != "_login"} if isinstance(body, dict) else body
            data = json.dumps(clean).encode()
            hdrs.setdefault("Content-Type", "application/json")
            if isinstance(body, dict) and body.get("jsonrpc"):
                hdrs.setdefault("Accept", "application/json, text/event-stream")
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        self.sent += 1
        self.last = time.monotonic()
        try:
            with self.opener.open(req, timeout=20) as resp:
                status, rh, raw = resp.status, dict(resp.headers), resp.read(200_000)
        except urllib.error.HTTPError as e:
            status, rh, raw = e.code, dict(e.headers or {}), e.read(200_000) if e.fp else b""
        except (urllib.error.URLError, OSError) as e:
            status, rh, raw = 0, {}, str(e).encode()
        text = raw.decode("utf-8", "replace")
        self.log.append({"n": self.sent, "time": time.strftime("%Y-%m-%dT%H:%M:%S"), "target": target,
                         "method": method, "path": redact(urllib.parse.urlsplit(url).path), "status": status,
                         "bytes": len(raw), "purpose": purpose})
        return {"status": status, "headers": rh, "body": text}

    def save_log(self):
        write_json(os.path.join(out_dir(self.project, "live"), "requests.json"), self.log)


def evidence(resp, limit=300):
    return redact(resp.get("body", "")[:limit])
