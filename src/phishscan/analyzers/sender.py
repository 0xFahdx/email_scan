"""Sender checks: display name, From/Reply-To/Return-Path, Message-ID."""

import re

from ..reference import BRANDS, FREE_MAIL, ROLE_NAMES
from ..utils import EMAIL_RE, addr_domain, domain_matches, is_ip, reg_domain
from .domains import analyze_domain_name, brand_hits


def analyze_sender(F, H):
    fa, fd, fn = H["from_addr"], H["from_domain"], H["from_name"]
    if not fa:
        F.add("Medium", "Sender", "No valid From address", H.get("from_raw", ""))
        return
    analyze_domain_name(F, fd, "From domain")
    if fd and not is_ip(fd) and not re.search(r"\.[a-z]{2,}$", fd) and not re.search(r"\.xn--[a-z0-9-]+$", fd):
        F.add("Medium", "Sender", "From address has an invalid domain (no real TLD)", fa)
    if H["from_raw"]:
        inner = EMAIL_RE.findall(fn or "")
        for em in inner:
            if reg_domain(addr_domain(em)) != reg_domain(fd):
                F.add("High", "Sender", "Display name contains a different email address (spoofing)",
                      H["from_raw"], "Display shows %s but real sender is %s" % (em, fa))
    if fn:
        for brand, official in BRANDS.items():
            if re.search(r"(?<![a-z])%s(?![a-z])" % re.escape(brand), fn.lower()) and not domain_matches(fd, official):
                F.add("High", "Sender", "Display name impersonates '%s' but sender domain is not official" % brand,
                      H["from_raw"])
                break
        if ROLE_NAMES.search(fn):
            sev = "Medium" if fd in FREE_MAIL else "Low"
            F.add(sev, "Sender", "Display name claims an internal/system role", H["from_raw"],
                  "Attackers pose as IT/Helpdesk/Admin to make requests look official")
    if fd in FREE_MAIL and fn and (ROLE_NAMES.search(fn) or brand_hits(fn.replace(" ", ""))):
        F.add("Medium", "Sender", "Organisation/role name sent from a free webmail account", H["from_raw"])
    if re.search(r"\d{4,}", fa.split("@")[0]):
        F.add("Low", "Sender", "Sender mailbox name has a long number sequence", fa)

    for rt in H["reply_to"]:
        rd = addr_domain(rt)
        if rd and not re.search(r"\.[a-z]{2,}$", rd):
            F.add("Medium", "Sender", "Reply-To has an invalid domain", rt)
        if rd and reg_domain(rd) != reg_domain(fd):
            sev = "High" if rd in FREE_MAIL and fd not in FREE_MAIL else "Medium"
            F.add(sev, "Sender", "Reply-To goes to a different domain than From", rt,
                  "Replies would go to %s instead of %s" % (rt, fa))
            analyze_domain_name(F, rd, "Reply-To domain")
    rp = H["return_path"]
    if rp and "@" in rp and reg_domain(addr_domain(rp)) != reg_domain(fd):
        F.add("Low", "Sender", "Envelope sender (Return-Path) domain differs from From", rp,
              "Common for newsletters/ESPs; suspicious together with auth failures")
    mid = H["message_id"]
    m = re.search(r"@([^>\s]+)>?\s*$", mid or "")
    if m and fd and reg_domain(m.group(1)) != reg_domain(fd) and not domain_matches(m.group(1), ["outlook.com", "prod.outlook.com", "mail.gmail.com", "gmail.com", "amazonses.com", "sendgrid.net", "mailgun.org", "mtasv.net"]):
        F.add("Info", "Sender", "Message-ID domain differs from From domain", mid)
    if re.search(r"\b(1|high|urgent)\b", H["priority"], re.I):
        F.add("Low", "Content", "Message marked as high priority / urgent", H["priority"])
