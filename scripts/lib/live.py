"""Guarded HTTP client for phase 4. Every live request in the toolkit goes through LiveClient."""
import http.client
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .common import out_dir, write_json
from .findings import redact

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
RACE_METHODS = {"POST", "PUT", "PATCH"}  # only for routes listed in live.race_routes
WRITE_METHODS = RACE_METHODS | {"DELETE"}  # only for routes listed in live.write_routes
MAX_COPIES = 10  # enough to lose a race, too few to be load testing
# POST bodies that read but never change state
MCP_READ_RPC = {"initialize", "notifications/initialized", "tools/list", "resources/list", "prompts/list",
                "resources/templates/list", "ping"}
PROD_WORD = re.compile(r"(^|[^a-z0-9])(prod|production)([^a-z0-9]|$)", re.I)


class Refused(Exception):
    pass


def resolve_env(value):
    """env:NAME reads an AUDIT_* environment variable. Other names are refused, so a config
    committed to the audited repo can't send arbitrary secrets from your shell to a target."""
    if isinstance(value, str) and value.startswith("env:"):
        name = value[4:]
        if not name.startswith("AUDIT_"):
            raise Refused("env:%s - only AUDIT_* variables can be used in audit.config.yml" % name)
        return os.environ.get(name, "")
    return value or ""


def env_names(cfg):
    """Every env: reference in the live config, for the dry run."""
    found = []

    def walk(v):
        if isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, str) and v.startswith("env:"):
            found.append(v[4:])
    walk((cfg or {}).get("live") or {})
    return sorted(set(found))


def is_production(target, live_cfg):
    host = (urllib.parse.urlsplit(target["base_url"]).hostname or "").lower()
    listed = [h.lower() for h in live_cfg.get("production_hosts") or []]
    if host in listed or any(host.endswith("." + h) for h in listed):
        return True
    return bool(PROD_WORD.search(target.get("name", "")) or PROD_WORD.search(host))


METADATA = {"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}


def blocked_ip(addr):
    ip = ipaddress.ip_address(str(addr).split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_link_local or ip.is_unspecified or ip.is_multicast or str(ip) in METADATA


def blocked_address(host):
    """Cloud metadata, link-local and unresolvable hosts are never probed."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True
    return any(blocked_ip(info[4][0]) for info in infos)


def _check_peer(sock):
    if blocked_ip(sock.getpeername()[0]):
        sock.close()
        raise Refused("connected address is link-local or cloud metadata (DNS changed after the check?)")


class _HTTPConn(http.client.HTTPConnection):
    def connect(self):
        super().connect()
        _check_peer(self.sock)


class _HTTPSConn(http.client.HTTPSConnection):
    def connect(self):
        super().connect()
        _check_peer(self.sock)


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTPConn, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPSConn, req, context=self._context)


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
        # no proxies (the peer check needs the real host), no redirects, peer address checked
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                                  _HTTPHandler, _HTTPSHandler)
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
        return self._one(t, target, method, path, headers, body, purpose)

    def write(self, target, method, path, headers=None, body=None, purpose=""):
        """Send one write whose exact "METHOD path" is in live.write_routes, never to production."""
        method = method.upper()
        t = self.check_write(target, method, path, "write_routes", WRITE_METHODS)
        return self._one(t, target, method, path, headers, body, purpose)

    def check_write(self, target, method, path, setting, methods):
        """Writes change data, so this is narrower than request(): production is refused whatever allow_production says."""
        t = self.targets.get(target)
        if t and is_production(t, self.live):
            raise Refused("target %s looks like production; writes are for staging only" % target)
        t = self.check_target(target)
        if method not in methods or "%s %s" % (method, path) not in (self.live.get(setting) or []):
            raise Refused("%s %s is not in live.%s in audit.config.yml" % (method, path, setting))
        return t

    def _one(self, t, target, method, path, headers, body, purpose):
        url = self._url(t, path)
        if self.sent >= self.budget:
            raise Refused("request budget of %d used up (live.max_requests)" % self.budget)
        self._pace()
        req = self._build(method, url, headers, body)
        self.sent += 1
        number, self.last = self.sent, time.monotonic()
        return self._send(number, target, req, purpose)

    def race(self, target, method, path, copies, headers=None, body=None, purpose=""):
        """Send copies of one write at the same moment. Returns their responses.

        The exact "METHOD path" must be in live.race_routes, and every copy counts against the request budget."""
        method = method.upper()
        t = self.check_write(target, method, path, "race_routes", RACE_METHODS)
        if not isinstance(copies, int) or not 2 <= copies <= MAX_COPIES:
            raise Refused("copies must be a number from 2 to %d" % MAX_COPIES)
        url = self._url(t, path)
        if self.sent + copies > self.budget:
            raise Refused("request budget of %d is too small for %d copies (live.max_requests)" % (self.budget, copies))
        self._pace()
        first = self.sent + 1
        self.sent += copies
        start, out = threading.Barrier(copies), [None] * copies

        def one(i):
            try:
                req = self._build(method, url, headers, body)
                start.wait(10)
                out[i] = self._send(first + i, target, req, purpose)
            except Exception as e:  # reported below; a thread must not die silently
                out[i] = e

        threads = [threading.Thread(target=one, args=(i,)) for i in range(copies)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.last = time.monotonic()
        for resp in out:
            if isinstance(resp, Exception):
                raise resp if isinstance(resp, Refused) else Refused("could not send every copy: %s" % resp)
        return out

    def _url(self, t, path):
        base = t["base_url"].rstrip("/")
        url = base + "/" + path.lstrip("/") if path else base
        if urllib.parse.urlsplit(url).netloc != urllib.parse.urlsplit(base).netloc:
            raise Refused("path %r leaves the target host" % path)
        return url

    def _pace(self):
        wait = 1.0 / self.rate - (time.monotonic() - self.last)
        if wait > 0:
            self.sleep(wait)

    def _build(self, method, url, headers, body):
        data = None
        hdrs = {"User-Agent": "agent-audit-probe", "Accept": "application/json, */*"}
        hdrs.update(headers or {})
        if body is not None:
            clean = {k: v for k, v in body.items() if k != "_login"} if isinstance(body, dict) else body
            data = json.dumps(clean).encode()
            hdrs.setdefault("Content-Type", "application/json")
            if isinstance(body, dict) and body.get("jsonrpc"):
                hdrs.setdefault("Accept", "application/json, text/event-stream")
        return urllib.request.Request(url, data=data, method=method, headers=hdrs)

    def _send(self, number, target, req, purpose):
        try:
            with self.opener.open(req, timeout=20) as resp:
                status, rh, raw = resp.status, dict(resp.headers), resp.read(200_000)
        except urllib.error.HTTPError as e:
            status, rh, raw = e.code, dict(e.headers or {}), e.read(200_000) if e.fp else b""
        except urllib.error.URLError as e:
            if isinstance(e.reason, Refused):
                raise e.reason
            status, rh, raw = 0, {}, str(e).encode()
        except OSError as e:
            status, rh, raw = 0, {}, str(e).encode()
        text = raw.decode("utf-8", "replace")
        self.log.append({"n": number, "time": time.strftime("%Y-%m-%dT%H:%M:%S"), "target": target,
                         "method": req.get_method(), "path": redact(urllib.parse.urlsplit(req.full_url).path), "status": status,
                         "bytes": len(raw), "purpose": purpose})
        return {"status": status, "headers": rh, "body": text}

    def save_log(self):
        write_json(os.path.join(out_dir(self.project, "live"), "requests.json"), self.log)


def evidence(resp, limit=300):
    return redact(resp.get("body", "")[:limit])
