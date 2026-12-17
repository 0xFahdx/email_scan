"""Header parsing: addresses, Received chain, origin IP, authentication, mailer fingerprint."""

import datetime as dt
import email.utils
import re

from ..reference import BOUNDARY_SIGNATURES
from ..utils import IPV4_RE, addr_domain, dh, is_ip, is_public_ip, parse_date


def parse_received(value):
    v = re.sub(r"\s+", " ", value).strip()
    hop = {"raw": v, "from": "", "rdns": "", "ips": [], "by": "", "with": "", "date": None}
    date_part = v.rsplit(";", 1)[1].strip() if ";" in v else ""
    hop["date"] = parse_date(date_part) if date_part else None
    m = re.search(r"\bfrom\s+(\S+)", v, re.I)
    if m:
        hop["from"] = m.group(1).strip("()[]")
    m = re.search(r"\bby\s+(\S+)", v, re.I)
    if m:
        hop["by"] = m.group(1).strip(";")
    m = re.search(r"\bwith\s+(\S+)", v, re.I)
    if m:
        hop["with"] = m.group(1).strip(";")
    # IPs only from the "from ... by" part = the sending side of this hop
    from_part = re.split(r"\bby\s", v, 1, flags=re.I)[0] if re.search(r"\bfrom\s", v, re.I) else ""
    m = re.search(r"\(([^)]*)\)", from_part)
    if m:
        inner = m.group(1)
        rd = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})", inner)
        if rd:
            hop["rdns"] = rd.group(1).lower()
    ips = []
    for ip in IPV4_RE.findall(from_part):
        if ip not in ips:
            ips.append(ip)
    for cand in re.findall(r"[\[(]\s*(?:IPv6:)?([0-9a-fA-F:]{6,})\s*[\])]", from_part):
        if is_ip(cand) and cand not in ips:
            ips.append(cand)
    hop["ips"] = ips
    return hop


def parse_auth(value):
    v = re.sub(r"\s+", " ", value or "")
    res = {}
    for mech in ("spf", "dkim", "dmarc", "compauth", "arc"):
        found = re.findall(r"\b%s=([a-zA-Z]+)" % mech, v, re.I)
        if found:
            res[mech] = [f.lower() for f in found]
    m = re.search(r"header\.from=([^\s;]+)", v, re.I)
    if m:
        res["header_from"] = m.group(1).lower()
    m = re.search(r"smtp\.mailfrom=([^\s;]+)", v, re.I)
    if m:
        res["mailfrom"] = m.group(1).lower()
    return res


def parse_kv_report(value):
    out = {}
    for piece in re.sub(r"\s+", "", value or "").split(";"):
        if ":" in piece:
            k, v = piece.split(":", 1)
            out.setdefault(k.upper(), v)
    return out


def _addresses(msg, name):
    vals = msg.get_all(name, []) if msg else []
    decoded = [dh(v) for v in vals]
    return [(n.strip(), a.strip().lower()) for n, a in email.utils.getaddresses(decoded) if a or n]


def analyze_headers(le):
    msg = le.msg
    H = {}
    get = (lambda k: dh(msg.get(k)) if msg is not None and msg.get(k) is not None else "")
    H["subject"] = get("Subject")
    H["date"] = get("Date")
    H["message_id"] = get("Message-ID")
    H["x_mailer"] = get("X-Mailer") or get("User-Agent")
    from_list = _addresses(msg, "From")
    H["from_name"], H["from_addr"] = from_list[0] if from_list else ("", "")
    H["from_raw"] = get("From")
    H["reply_to"] = [a for _, a in _addresses(msg, "Reply-To") if a]
    rp = _addresses(msg, "Return-Path")
    H["return_path"] = rp[0][1] if rp else ""
    H["sender"] = get("Sender")
    H["to"] = [a for _, a in _addresses(msg, "To") if a]
    H["cc"] = [a for _, a in _addresses(msg, "Cc") if a]
    H["priority"] = " ".join(x for x in (get("X-Priority"), get("Priority"), get("Importance")) if x)
    H["content_type"] = get("Content-Type")
    H["from_domain"] = addr_domain(H["from_addr"])

    # recipients (for redaction)
    rcpt = set(H["to"] + H["cc"])
    for k in ("Delivered-To", "X-Original-To", "Envelope-To", "X-Rcpt-To", "X-Envelope-To"):
        for _, a in _addresses(msg, k):
            if a:
                rcpt.add(a)

    # Received chain: headers are newest-first; reverse to get the path in order
    received = [dh(r) if not isinstance(r, str) else r for r in (msg.get_all("Received", []) if msg else [])]
    hops = [parse_received(r) for r in received]
    for hop in hops:
        for em in re.findall(r"\bfor\s+<?([^\s<>;]+@[^\s<>;]+)>?", hop["raw"], re.I):
            rcpt.add(em.lower().strip(";"))
    hops.reverse()
    H["hops"] = hops
    H["recipients"] = sorted(a for a in rcpt if a and a != H["from_addr"])

    origin = None
    for hop in hops:
        pub = [ip for ip in hop["ips"] if is_public_ip(ip)]
        if pub:
            origin = {"ip": pub[0], "helo": hop["from"], "rdns": hop["rdns"], "by": hop["by"],
                      "date": hop["date"].isoformat() if hop["date"] else ""}
            break
    H["origin"] = origin
    public_ips = []
    for hop in hops:
        for ip in hop["ips"]:
            if is_public_ip(ip) and ip not in public_ips:
                public_ips.append(ip)
    xo = []
    for k in ("X-Originating-IP", "X-Sender-IP", "X-Source-IP", "X-Client-IP"):
        for ip in IPV4_RE.findall(get(k)):
            if is_public_ip(ip) and ip not in xo:
                xo.append(ip)
    H["x_originating_ips"] = xo

    # Microsoft Forefront reports: '-Untrusted' = first tenant's view
    ff = {}
    for name in ("X-Forefront-Antispam-Report-Untrusted", "X-Forefront-Antispam-Report"):
        vals = msg.get_all(name, []) if msg else []
        if vals:
            ff[name] = parse_kv_report(dh(vals[-1]))
            cip = ff[name].get("CIP", "")
            if is_public_ip(cip) and cip not in public_ips:
                public_ips.append(cip)
    H["forefront"] = ff
    H["public_ips"] = public_ips

    # Authentication results
    auth_headers = []
    for name in ("Authentication-Results", "ARC-Authentication-Results",
                 "X-MS-Exchange-Authentication-Results", "Authentication-Results-Original"):
        for v in (msg.get_all(name, []) if msg else []):
            dv = dh(v)
            m = re.match(r"\s*i=(\d+)", dv)
            auth_headers.append({"header": name, "instance": int(m.group(1)) if m else None,
                                 "value": dv, "parsed": parse_auth(dv)})
    H["auth"] = auth_headers
    H["received_spf"] = [dh(v) for v in (msg.get_all("Received-SPF", []) if msg else [])]

    dkim_sigs = []
    for v in (msg.get_all("DKIM-Signature", []) if msg else []):
        dv = dh(v)
        d = re.search(r"\bd=([^\s;]+)", dv)
        s = re.search(r"\bs=([^\s;]+)", dv)
        dkim_sigs.append({"d": d.group(1).lower() if d else "", "s": s.group(1) if s else ""})
    H["dkim_signatures"] = dkim_sigs

    # Mailer fingerprint from MIME boundary
    boundary = ""
    if msg is not None:
        try:
            boundary = msg.get_boundary() or ""
        except Exception:
            boundary = ""
    H["boundary"] = boundary
    H["mailer_fingerprint"] = ""
    for rx, nm in BOUNDARY_SIGNATURES:
        if boundary and rx.search(boundary):
            H["mailer_fingerprint"] = nm
            break
    H["nodemailer_time"] = ""
    m = re.search(r"sinikael-\?=_\d+-(\d{13})", boundary)
    if m:
        H["nodemailer_time"] = dt.datetime.fromtimestamp(int(m.group(1)) / 1000.0, dt.timezone.utc).isoformat()

    hdr_lines = []
    if msg is not None:
        for k, v in msg.items():
            hdr_lines.append("%s: %s" % (k, v if isinstance(v, str) else str(v)))
    H["all_headers_text"] = "\n".join(hdr_lines) or le.raw_headers
    return H
