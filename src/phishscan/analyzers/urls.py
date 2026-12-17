"""Link extraction and link checks."""

import collections
import html
import re
import urllib.parse

from ..reference import ABUSED_HOSTING, URL_SHORTENERS
from ..utils import URL_TEXT_RE, domain_matches, host_of, is_ip, reg_domain
from .domains import analyze_domain_name
from .html_body import clean_url, is_web_url


def extract_urls(le, html_info):
    """Return list of (url, source)."""
    found = collections.OrderedDict()
    def add(u, src):
        u = clean_url(u)
        if is_web_url(u) and u not in found:
            found[u] = src
    if html_info:
        for href, _ in html_info.links:
            add(href, "html link")
        for r in html_info.resources:
            add(r, "html resource")
        for r in html_info.meta_refresh:
            add(r, "meta refresh")
        for f in html_info.forms:
            add(f["action"], "form action")
    for u in URL_TEXT_RE.findall(le.text or ""):
        add(u, "text body")
    for u in URL_TEXT_RE.findall(le.html or ""):
        add(html.unescape(u), "html body")
    return list(found.items())


def analyze_urls(F, urls, html_info, recipients):
    rlow = [r.lower() for r in recipients]
    for url, src in urls:
        host = host_of(url)
        if not host:
            continue
        where = "URL (%s)" % src
        if is_ip(host):
            F.add("High", "URL", "Link points to a raw IP address", url, where)
        if "@" in urllib.parse.urlsplit(url).netloc:
            F.add("High", "URL", "URL hides the real host with '@'", url, where)
        if domain_matches(host, URL_SHORTENERS):
            F.add("Medium", "URL", "URL shortener hides the real destination", url, where)
        if domain_matches(host, ABUSED_HOSTING):
            F.add("Medium", "URL", "Link to free hosting / file-sharing / form service often abused", url, where)
        if len(host.split(".")) >= 6:
            F.add("Low", "URL", "Unusually deep subdomain chain", url, where)
        analyze_domain_name(F, host, where)
        low = urllib.parse.unquote(url).lower()
        if any(r and r in low for r in rlow) or re.search(r"[?&#/](e|email|mail|user|login)=[^&]*@", low):
            F.add("Medium", "URL", "Link is pre-filled with the recipient's email (phishing-kit trait)", url, where)
        if re.search(r"(?i)\.(exe|scr|js|vbs|hta|iso|img|zip|rar|7z|msi|lnk|apk)(\?|$)", urllib.parse.urlsplit(url).path):
            F.add("High", "URL", "Link downloads an executable/archive file", url, where)
    if html_info:
        for href, text in html_info.links:
            href = clean_url(href)
            if not is_web_url(href):
                if href.lower().startswith(("javascript:", "data:")):
                    F.add("Medium", "URL", "Link runs script / data URI", href[:120])
                continue
            m = re.search(r"(?i)(?:https?://)?((?:[a-z0-9\-]+\.)+[a-z]{2,})(?:/|\b)", text or "")
            if m:
                shown = m.group(1).lower()
                real = host_of(href)
                if real and reg_domain(shown) != reg_domain(real) and "." in shown:
                    F.add("High", "URL", "Link text shows one domain but opens another",
                          href, "Displayed: %s -> real: %s" % (shown, real))
        for f in html_info.forms:
            if f["password"]:
                F.add("High", "Content", "Email contains a form that asks for a password", f["action"] or "(inline form)")
            elif f["action"]:
                F.add("Medium", "Content", "Email contains an HTML form that submits data", f["action"])
        if html_info.iframes:
            F.add("Low", "Content", "Email HTML contains iframes", str(html_info.iframes))
        if html_info.meta_refresh:
            F.add("Medium", "Content", "HTML auto-redirects (meta refresh)", html_info.meta_refresh[0])
