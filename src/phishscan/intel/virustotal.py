"""VirusTotal API v3: URLs, domains, IPs and file hashes."""

import base64
import time
import urllib.parse

from ..console import c, log
from .http import RateLimiter, Service, http_json

API = "https://www.virustotal.com/api/v3/"
GUI = {"url": "url", "domain": "domain", "ip": "ip-address", "file": "file"}


class VirusTotal(Service):
    name = "VirusTotal"

    def __init__(self, api_key, cache, offline=False, per_minute=4):
        super().__init__(api_key, cache, offline)
        self.limiter = RateLimiter(per_minute, self.name)

    def lookup(self, kind, target):
        """kind: url | domain | ip | file (sha256). Returns a dict or None."""
        if not self.enabled:
            return None
        key = "vt:%s:%s" % (kind, target)
        hit = self.cached(key)
        if hit is not None:
            return hit
        path = {
            "url": lambda t: "urls/" + base64.urlsafe_b64encode(t.encode()).decode().strip("="),
            "domain": lambda t: "domains/" + urllib.parse.quote(t),
            "ip": lambda t: "ip_addresses/" + t,
            "file": lambda t: "files/" + t,
        }[kind](target)
        for attempt in range(2):
            self.limiter.wait()
            status, data = http_json(API + path, {"x-apikey": self.key})
            if status == 429 and attempt == 0:
                log(c("    ... VirusTotal rate limit hit, waiting 60s", "grey"))
                time.sleep(60)
                continue
            break
        if status == 404:
            res = {"found": False}
            self.cache.put(key, res)
            return res
        if status in (401, 403):
            self.disable("API key rejected (%s)" % status)
            return None
        if status == 429:
            self.disable("quota exceeded")
            return None
        if status != 200 or not isinstance(data, dict) or "data" not in data:
            err = data.get("error", data) if isinstance(data, dict) else data
            return {"error": "HTTP %s %s" % (status, str(err)[:120])}
        a = data["data"].get("attributes", {})
        st = a.get("last_analysis_stats", {}) or {}
        res = {"found": True, "malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0),
               "harmless": st.get("harmless", 0), "undetected": st.get("undetected", 0),
               "reputation": a.get("reputation"),
               "link": "https://www.virustotal.com/gui/%s/%s" % (GUI[kind], data["data"].get("id", target))}
        if kind == "domain":
            res["creation_date"] = a.get("creation_date")
            res["registrar"] = a.get("registrar")
            res["categories"] = sorted(set((a.get("categories") or {}).values()))[:5]
        elif kind == "ip":
            res["country"] = a.get("country")
            res["as_owner"] = a.get("as_owner")
        elif kind == "file":
            res["type"] = a.get("type_description")
            res["names"] = (a.get("names") or [])[:3]
            res["threat_label"] = (a.get("popular_threat_classification") or {}).get("suggested_threat_label")
        self.cache.put(key, res)
        return res

    def check_key(self):
        return http_json(API + "ip_addresses/8.8.8.8", {"x-apikey": self.key})
