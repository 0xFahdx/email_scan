"""Hide recipient addresses in every output (on by default)."""

import base64
import re
import urllib.parse


def make_redactor(recipients):
    pats = []
    for r in recipients:
        if not r or "@" not in r:
            continue
        variants = {r, urllib.parse.quote(r), urllib.parse.quote(r, safe=""),
                    base64.b64encode(r.encode()).decode().rstrip("=")}
        for v in variants:
            pats.append(re.compile(re.escape(v), re.I))
    def redact(obj):
        if not pats:
            return obj
        if isinstance(obj, str):
            for p in pats:
                obj = p.sub("[REDACTED-RECIPIENT]", obj)
            return obj
        if isinstance(obj, list):
            return [redact(x) for x in obj]
        if isinstance(obj, dict):
            return {k: redact(v) for k, v in obj.items()}
        return obj
    return redact
