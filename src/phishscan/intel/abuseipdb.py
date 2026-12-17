"""AbuseIPDB: reputation of the sending IP."""

import urllib.parse

from .http import Service, http_json

API = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDB(Service):
    name = "AbuseIPDB"

    def check(self, ip):
        if not self.enabled:
            return None
        key = "abuse:" + ip
        hit = self.cached(key)
        if hit is not None:
            return hit
        q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        status, data = http_json(API + "?" + q, {"Key": self.key})
        if status in (401, 403):
            self.disable("API key rejected (%s)" % status)
            return None
        if status == 429:
            self.disable("daily quota exceeded")
            return None
        if status != 200 or not isinstance(data, dict) or "data" not in data:
            return {"error": "HTTP %s" % status}
        d = data["data"]
        res = {"score": d.get("abuseConfidenceScore", 0), "country": d.get("countryCode"),
               "usage": d.get("usageType"), "isp": d.get("isp"), "domain": d.get("domain"),
               "reports": d.get("totalReports", 0), "tor": d.get("isTor", False),
               "link": "https://www.abuseipdb.com/check/" + ip}
        self.cache.put(key, res)
        return res

    def check_key(self):
        return http_json(API + "?ipAddress=8.8.8.8", {"Key": self.key})
