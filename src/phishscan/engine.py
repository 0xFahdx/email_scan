"""The analysis pipeline: one email in, one result dict out."""

import datetime as dt
import re

from . import __version__ as VERSION
from .analyzers.attachments import analyze_attachments
from .analyzers.auth import _auth_status, analyze_auth
from .analyzers.content import analyze_content
from .analyzers.headers import analyze_headers
from .analyzers.html_body import BodyHTMLParser
from .analyzers.route import analyze_route
from .analyzers.sender import analyze_sender
from .analyzers.urls import analyze_urls, extract_urls
from .console import c, log
from .findings import Findings
from .intel.lookup import run_intel
from .reference import SEV_ORDER
from .scoring import VERDICT_TEXT, classify, score_findings
from .utils import defang, host_of, is_ip


def analyze(le, intel):
    log(c("\n" + "=" * 70, "bold"))
    log(c(" Analyzing: %s" % le.label, "bold"))
    log(c("=" * 70, "bold"))
    H = analyze_headers(le)
    F = Findings()

    html_info = None
    visible = le.text or ""
    if le.html:
        html_info = BodyHTMLParser()
        try:
            html_info.feed(le.html)
            html_info.close()
        except Exception:
            pass
        html_text = re.sub(r"\s+", " ", "".join(html_info.text)).strip()
        if len(html_text) > len(visible.strip()):
            visible = html_text

    urls = extract_urls(le, html_info)
    att_info = analyze_attachments(F, le.attachments, urls)
    analyze_sender(F, H)
    analyze_auth(F, H)
    analyze_route(F, H)
    analyze_urls(F, urls, html_info, H["recipients"])
    analyze_content(F, H, visible, html_info, le.attachments)

    log("  From      : %s" % (H["from_raw"] or "-"))
    log("  Subject   : %s" % (H["subject"] or "-"))
    log("  Origin IP : %s" % ((H["origin"]["ip"] + "  (HELO " + (H["origin"]["helo"] or "?") + ")") if H["origin"] else "-"))
    log("  Found     : %d URL(s), %d attachment(s), %d public IP(s)" % (len(urls), len(att_info), len(H["public_ips"])))

    R = run_intel(intel, F, H, urls, att_info)
    items = sorted(F.items, key=lambda i: (SEV_ORDER[i["severity"]], i["category"]))
    score, verdict = score_findings(items)
    attack_types = classify(items, H) if verdict != "CLEAN" else []
    if verdict == "LOW RISK":
        attack_types = [a for a in attack_types if "generic" not in a["type"]]

    st = _auth_status(H)
    auth_summary = {m: sorted(set(r for _, r in st.get(m, []))) for m in ("spf", "dkim", "dmarc", "compauth")}

    return {
        "tool": "PhishScan %s" % VERSION,
        "analyzed_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "file": le.source, "label": le.label,
        "verdict": verdict, "score": score, "verdict_text": VERDICT_TEXT[verdict],
        "attack_types": attack_types,
        "summary": {
            "from": H["from_raw"], "from_address": H["from_addr"], "display_name": H["from_name"],
            "reply_to": H["reply_to"], "return_path": H["return_path"], "subject": H["subject"],
            "date": H["date"], "message_id": H["message_id"], "x_mailer": H["x_mailer"],
            "mailer_fingerprint": H["mailer_fingerprint"], "to": H["to"], "cc": H["cc"],
            "origin": H["origin"], "auth": auth_summary,
        },
        "indicators": items,
        "hops": [{"from": h["from"], "rdns": h["rdns"], "ips": h["ips"], "by": h["by"], "with": h["with"],
                  "date": h["date"].isoformat() if h["date"] else ""} for h in H["hops"]],
        "auth_headers": [{"header": a["header"], "value": a["value"]} for a in H["auth"]] +
                        [{"header": "Received-SPF", "value": v} for v in H["received_spf"]],
        "urls": [{"url": u, "source": s, "domain": host_of(u)} for u, s in urls],
        "attachments": att_info,
        "public_ips": H["public_ips"],
        "intel": R,
        "raw_headers": H["all_headers_text"],
        "_recipients": H["recipients"],
    }


def build_iocs(res):
    iocs = []
    seen = set()
    def add(t, v, ctx):
        if v and (t, v) not in seen:
            seen.add((t, v))
            iocs.append({"type": t, "value": v, "defanged": defang(v), "context": ctx})
    s = res["summary"]
    if s["from_address"]:
        add("email", s["from_address"], "From")
    for r in s["reply_to"]:
        add("email", r, "Reply-To")
    if s["return_path"]:
        add("email", s["return_path"], "Return-Path")
    if s["origin"]:
        add("ip", s["origin"]["ip"], "origin IP (first external hop)")
        helo = s["origin"].get("helo", "")
        if helo and "." in helo and not is_ip(helo.strip("[]")):
            add("domain", helo.lower(), "origin HELO name")
    for ip in res["public_ips"]:
        add("ip", ip, "relay IP in Received headers")
    for u in res["urls"]:
        add("domain", u["domain"], "link domain")
    for u in res["urls"]:
        add("url", u["url"], u["source"])
    for a in res["attachments"]:
        add("sha256", a["sha256"], "attachment " + a["name"])
        add("md5", a["md5"], "attachment " + a["name"])
    if s["subject"]:
        add("subject", s["subject"], "Subject")
    return iocs
