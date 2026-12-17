"""MXToolbox: blacklist, DMARC and SPF of the sender domain.

The free plan allows 64 lookups a day, so only the sender domain is checked.
"""

import re
import urllib.parse

from .http import Service, http_json

API = "https://api.mxtoolbox.com/api/v1/"


class MXToolbox(Service):
    name = "MXToolbox"

    def lookup(self, command, domain):
        """command: blacklist | dmarc | spf"""
        if not self.enabled:
            return None
        key = "mx:%s:%s" % (command, domain)
        hit = self.cached(key)
        if hit is not None:
            return hit
        status, data = http_json(API + "lookup/%s/%s" % (command, urllib.parse.quote(domain)),
                                 {"Authorization": self.key}, timeout=90)
        if status in (401, 403):
            self.disable("API key rejected or daily limit reached (%s)" % status)
            return None
        if status == 429 or (isinstance(data, dict) and re.search(r"limit|exceed", str(data.get("Errors", "")), re.I)):
            self.disable("daily lookup limit reached")
            return None
        if status != 200 or not isinstance(data, dict):
            return {"error": "HTTP %s" % status}

        def names(k):
            return ["%s: %s" % (x.get("Name", ""), x.get("Info", "")) for x in (data.get(k) or []) if isinstance(x, dict)]

        res = {"failed": names("Failed"), "warnings": names("Warnings"), "passed": len(data.get("Passed") or []),
               "link": "https://mxtoolbox.com/SuperTool.aspx?action=%s%%3a%s" % (command, domain)}
        info = data.get("Information") or []
        if command == "dmarc":
            rec = [i.get("Description", "") for i in info if i.get("Name") == "record"]
            pol = [i.get("TagValue", "") for i in info if i.get("Tag") == "p"]
            res["record"] = rec[0] if rec else ""
            res["policy"] = pol[0] if pol else ""
        elif command == "spf":
            rec = [i.get("Description", "") for i in info if i.get("Type") == "record"]
            res["record"] = rec[0] if rec else ""
        elif command == "blacklist":
            res["listed_on"] = [x.split(":")[0] for x in res["failed"]]
        self.cache.put(key, res)
        return res

    def check_key(self):
        return http_json(API + "usage", {"Authorization": self.key})
