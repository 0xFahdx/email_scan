"""Domain checks: brand names, lookalikes, punycode, risky TLDs."""

import re

from ..reference import BRANDS, SUSPICIOUS_TLDS
from ..utils import domain_matches, is_ip, levenshtein, reg_domain


def brand_hits(host):
    """Brands whose name appears in host, where host is NOT an official domain."""
    host = (host or "").lower()
    if not host or is_ip(host):
        return []
    hits = []
    tokens = set(re.split(r"[.\-_0-9]+", host))
    for brand, official in BRANDS.items():
        if domain_matches(host, official):
            continue
        present = (brand in host) if len(brand) >= 6 else (brand in tokens)
        if present and brand not in hits:
            hits.append(brand)
    return hits


def lookalike_hits(host):
    host = (host or "").lower()
    if not host or is_ip(host):
        return []
    rd = reg_domain(host)
    label = rd.split(".")[0]
    out = []
    for brand, official in BRANDS.items():
        if len(brand) < 5 or domain_matches(host, official) or brand == label:
            continue
        dist = levenshtein(label, brand)
        if 0 < dist <= (1 if len(brand) < 8 else 2):
            out.append(brand)
    return out


def analyze_domain_name(F, host, where, severity_brand="High"):
    if not host:
        return
    if host.startswith("xn--") or ".xn--" in host:
        F.add("High", "Domain", "Punycode (IDN) domain - possible homograph attack", host, where)
    for b in lookalike_hits(host):
        F.add("High", "Domain", "Lookalike of a known brand domain (%s)" % b, host, where)
    for b in brand_hits(host):
        F.add(severity_brand, "Domain", "Brand name '%s' used in a non-official domain" % b, host, where)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS and not is_ip(host):
        F.add("Medium", "Domain", "Domain uses a TLD often abused for phishing (.%s)" % tld, host, where)
