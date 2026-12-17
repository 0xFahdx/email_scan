"""Shared plumbing for the threat-intel services: HTTP, cache, rate limiting."""

import collections
import json
import ssl
import threading
import time
import urllib.error
import urllib.request

from .. import __version__
from ..console import c, log

USER_AGENT = "PhishScan/%s" % __version__


def _ssl_context():
    ctx = ssl.create_default_context()
    try:
        import certifi  # optional; fixes Python installs that have no CA certificates
        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass
    return ctx


SSL_CTX = _ssl_context()


def http_json(url, headers=None, timeout=30, data=None, method=None):
    """GET/POST and decode JSON. Returns (status, data); status 0 means a network error."""
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h, data=data, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as r:
            body = r.read().decode("utf-8", errors="replace")
            try:
                return r.status, json.loads(body) if body.strip() else None
            except ValueError:
                return r.status, {"raw": body[:500]}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(body)
        except ValueError:
            return e.code, {"raw": body[:500]}
    except ssl.SSLError as e:
        return 0, {"error": "SSL error: %s (try: pip install certifi)" % e}
    except Exception as e:
        reason = getattr(e, "reason", e)
        if "CERTIFICATE_VERIFY_FAILED" in str(reason):
            return 0, {"error": "SSL certificate check failed (try: pip install certifi)"}
        return 0, {"error": str(reason)}


class Cache:
    """Small JSON file cache so repeated lookups don't burn API quota."""

    def __init__(self, path, hours):
        self.path = path
        self.ttl = hours * 3600
        self.lock = threading.Lock()
        try:
            with open(path, "r", encoding="utf-8") as f:
                self.data = json.load(f)
        except Exception:
            self.data = {}

    def get(self, key):
        with self.lock:
            e = self.data.get(key)
            if e and time.time() - e.get("t", 0) < self.ttl:
                return e["v"]
        return None

    def put(self, key, value):
        with self.lock:
            self.data[key] = {"t": time.time(), "v": value}

    def save(self):
        with self.lock:
            now = time.time()
            self.data = {k: v for k, v in self.data.items() if now - v.get("t", 0) < self.ttl}
            try:
                with open(self.path, "w", encoding="utf-8") as f:
                    json.dump(self.data, f)
            except OSError:
                pass


class RateLimiter:
    """At most `per_minute` calls in any 60-second window."""

    def __init__(self, per_minute, name):
        self.per = max(1, int(per_minute))
        self.name = name
        self.times = collections.deque()
        self.lock = threading.Lock()

    def wait(self):
        with self.lock:
            while True:
                now = time.monotonic()
                while self.times and now - self.times[0] >= 60:
                    self.times.popleft()
                if len(self.times) < self.per:
                    self.times.append(now)
                    return
                pause = 60 - (now - self.times[0]) + 0.5
                if pause >= 2:
                    log(c("    ... %s free-tier limit (%d/min): waiting %ds" % (self.name, self.per, pause), "grey"))
                time.sleep(pause)


class Service:
    """Base for one API: key, cache, and switching itself off after auth/quota errors."""

    name = "service"

    def __init__(self, api_key, cache, offline=False):
        self.key = api_key or ""
        self.cache = cache
        self.offline = offline
        self.disabled_reason = ""

    @property
    def enabled(self):
        return bool(self.key) and not self.offline and not self.disabled_reason

    def disable(self, why):
        if not self.disabled_reason:
            self.disabled_reason = why
            log(c("    ! %s disabled for this run: %s" % (self.name, why), "yellow"))

    def cached(self, key):
        hit = self.cache.get(key)
        if hit is None:
            return None
        hit = dict(hit)
        hit["cached"] = True
        return hit
