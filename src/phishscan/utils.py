"""Small helpers: IPs, domains, defanging, header decoding."""

import datetime as dt
import email.utils
import ipaddress
import re
import urllib.parse
from email.header import decode_header

from .reference import MULTI_SUFFIX


IPV4_RE = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


URL_TEXT_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'(){}\[\]|\\^`]+")


ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad]")


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_public_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def host_of(url):
    try:
        p = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
        host = (p.hostname or "").lower().strip(".")
    except ValueError:
        return ""
    return host


def reg_domain(host):
    host = (host or "").lower().strip().strip(".").rstrip(">")
    if not host or is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domain_matches(host, domain_set):
    """True if host is one of the domains or a subdomain of one."""
    host = (host or "").lower()
    for d in domain_set:
        if host == d or host.endswith("." + d):
            return True
    return False


def addr_domain(addr):
    if not addr or "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].lower().strip().strip(">").strip(".")


def defang(s):
    if not s:
        return s
    s = re.sub(r"(?i)^http", "hxxp", s)
    s = re.sub(r"(?i)^ftp", "fxp", s)
    host = host_of(s) if "://" in s else ""
    if host:
        return s.replace(host, host.replace(".", "[.]"), 1)
    if "@" in s:
        local, dom = s.rsplit("@", 1)
        return local + "@" + dom.replace(".", "[.]")
    if is_ip(s):
        return s.replace(".", "[.]") if "." in s else s
    return s.replace(".", "[.]")


def levenshtein(a, b):
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 9
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def dh(value):
    """Decode an RFC 2047 encoded header to a clean single-line string."""
    if value is None:
        return ""
    try:
        parts = decode_header(value)
    except Exception:
        return re.sub(r"\s+", " ", str(value)).strip()
    out = []
    for part, enc in parts:
        if isinstance(part, bytes):
            try:
                out.append(part.decode(enc or "utf-8", errors="replace"))
            except (LookupError, TypeError):
                out.append(part.decode("utf-8", errors="replace"))
        else:
            out.append(part)
    text = ""
    for i, piece in enumerate(out):
        # decode_header drops the space between encoded and plain words
        if i and text and not text.endswith(" ") and not piece.startswith(" ") and parts[i][1] is None:
            text += " "
        text += piece
    return re.sub(r"\s+", " ", text).strip()


def parse_date(value):
    try:
        d = email.utils.parsedate_to_datetime(value)
        if d and d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d
    except Exception:
        return None


def ext_of(name):
    name = (name or "").lower().strip().strip('"')
    return name.rsplit(".", 1)[1] if "." in name else ""
