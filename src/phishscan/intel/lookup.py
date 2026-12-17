"""Decide which IOCs to look up, run the lookups in parallel, turn results into findings."""

import re
import time
from concurrent.futures import ThreadPoolExecutor

from ..console import c, log
from ..reference import ABUSED_HOSTING, FREE_MAIL, URL_SHORTENERS, WELL_KNOWN
from ..utils import addr_domain, domain_matches, host_of, is_ip, is_public_ip, reg_domain


def run_intel(intel, F, H, urls, att_info):
    """Look up the most useful IOCs, turn results into findings. Returns results dict."""
    R = {"virustotal": [], "abuseipdb": [], "mxtoolbox": []}
    if intel.offline:
        return R
    if not intel.any_configured:
        log(c("  (no API keys configured - skipping threat intelligence; run: python phishscan.py --setup)", "grey"))
        return R

    origin_ips = []
    if H["origin"]:
        origin_ips.append(H["origin"]["ip"])
    for ip in H["x_originating_ips"]:
        if ip not in origin_ips:
            origin_ips.append(ip)
    ff_cip = [rep.get("CIP") for rep in H["forefront"].values() if is_public_ip(rep.get("CIP", ""))]
    for ip in ff_cip:
        if ip not in origin_ips:
            origin_ips.append(ip)
    origin_ips = origin_ips[:3]

    vt_jobs = []
    def job(kind, target, label):
        if kind == "domain" and not re.search(r"\.[a-z]{2,}$", target or ""):
            return
        if target and (kind, target) not in [(k, t) for k, t, _ in vt_jobs]:
            vt_jobs.append((kind, target, label))
    for a in att_info:
        if not a["inline"] or not a["content_type"].startswith("image/"):
            job("file", a["sha256"], "attachment " + a["name"])
    for ip in origin_ips[:1]:
        job("ip", ip, "origin IP")
    fd = H["from_domain"]
    if fd and reg_domain(fd) not in WELL_KNOWN:
        job("domain", reg_domain(fd), "From domain")
    for rt in H["reply_to"]:
        d = reg_domain(addr_domain(rt))
        if d and d not in WELL_KNOWN:
            job("domain", d, "Reply-To domain")
    url_domains = []
    for u, _ in urls:
        h = host_of(u)
        d = h if domain_matches(h, ABUSED_HOSTING | URL_SHORTENERS) else reg_domain(h)
        if d and d not in WELL_KNOWN and not is_ip(d) and d not in url_domains:
            url_domains.append(d)
    for d in url_domains:
        job("domain", d, "link domain")
    for u, _ in urls:
        if reg_domain(host_of(u)) not in WELL_KNOWN:
            job("url", u, "link")

    # Keep the first N lookups that are not already cached (cached ones are free)
    selected, fresh = [], 0
    for kind, target, label in vt_jobs:
        cached = intel.cache.get("vt:%s:%s" % (kind, target)) is not None
        if cached or fresh < intel.vt_limit:
            selected.append((kind, target, label))
            if not cached:
                fresh += 1
    skipped = len(vt_jobs) - len(selected)

    def do_vt():
        out = []
        if not intel.virustotal.key:
            return out
        log(c("  VirusTotal: %d lookup(s)%s" % (len(selected), (", %d skipped (raise with --vt-limit)" % skipped) if skipped else ""), "blue"))
        for kind, target, label in selected:
            r = intel.virustotal.lookup(kind, target)
            if r is None:
                continue
            out.append({"type": kind, "target": target, "label": label, "result": r})
            if r.get("found"):
                log("    %-6s %-48s %s" % (kind, (target[:45] + "...") if len(target) > 48 else target,
                                          c("malicious %d / suspicious %d" % (r["malicious"], r["suspicious"]),
                                            "red" if r["malicious"] else ("yellow" if r["suspicious"] else "green"))))
            elif r.get("found") is False:
                log("    %-6s %-48s %s" % (kind, (target[:45] + "...") if len(target) > 48 else target, c("not in VirusTotal", "grey")))
            else:
                log("    %-6s %-48s %s" % (kind, target[:48], c(r.get("error", "error"), "yellow")))
        return out

    def do_abuse():
        out = []
        for ip in origin_ips:
            r = intel.abuseipdb.check(ip)
            if r:
                out.append({"ip": ip, "result": r})
        return out

    def do_mx():
        out = []
        d = reg_domain(fd) if fd else ""
        if not d or not intel.mxtoolbox.key or d in FREE_MAIL or is_ip(d) or not re.search(r"\.[a-z]{2,}$", d):
            return out
        for cmd in ("blacklist", "dmarc", "spf"):
            r = intel.mxtoolbox.lookup(cmd, d)
            if r:
                out.append({"command": cmd, "domain": d, "result": r})
        return out

    with ThreadPoolExecutor(max_workers=3) as ex:
        f_vt, f_ab, f_mx = ex.submit(do_vt), ex.submit(do_abuse), ex.submit(do_mx)
        R["virustotal"], R["abuseipdb"], R["mxtoolbox"] = f_vt.result(), f_ab.result(), f_mx.result()

    for item in R["abuseipdb"]:
        r = item["result"]
        if "error" in r:
            continue
        log("  AbuseIPDB: %s  score %s%%, %s, %s, %s reports" % (item["ip"], r["score"], r.get("country"), r.get("usage"), r.get("reports")))
    for item in R["mxtoolbox"]:
        r = item["result"]
        if "error" in r:
            continue
        extra = r.get("policy") or ", ".join(r.get("listed_on", [])) or r.get("record", "")[:60]
        log("  MXToolbox %-9s %s: %d failed, %d warnings %s" % (item["command"], item["domain"], len(r["failed"]),
                                                                len(r["warnings"]), ("(" + extra + ")") if extra else ""))

    # Findings from intel
    now = time.time()
    for item in R["virustotal"]:
        r, kind, tgt = item["result"], item["type"], item["target"]
        if not r.get("found"):
            continue
        name = {"url": "link", "domain": "domain", "ip": "IP", "file": "attachment"}[kind]
        strong = kind in ("url", "file")
        if r["malicious"] >= (3 if strong else 5):
            F.add("Critical", "Threat intel", "VirusTotal: %s flagged malicious by %d engines" % (name, r["malicious"]), tgt, item["label"])
        elif r["malicious"] >= (1 if strong else 2):
            F.add("High", "Threat intel", "VirusTotal: %s flagged malicious by %d engine(s)" % (name, r["malicious"]), tgt, item["label"])
        elif r["malicious"] == 1:
            F.add("Low", "Threat intel", "VirusTotal: %s flagged by 1 engine only (weak signal)" % name, tgt, item["label"])
        elif r["suspicious"] >= 2 or (strong and r["suspicious"] >= 1):
            F.add("Medium", "Threat intel", "VirusTotal: %s flagged suspicious" % name, tgt, item["label"])
        if kind == "domain" and r.get("creation_date"):
            age = (now - r["creation_date"]) / 86400.0
            if age < 30:
                F.add("High", "Threat intel", "Newly registered domain (%d days old)" % age, tgt, item["label"])
            elif age < 180:
                F.add("Medium", "Threat intel", "Young domain (%d days old)" % age, tgt, item["label"])
    for item in R["abuseipdb"]:
        r = item["result"]
        if "error" in r:
            continue
        if r.get("tor"):
            F.add("High", "Threat intel", "Email sent from a Tor exit node", item["ip"])
        if r["score"] >= 75:
            F.add("High", "Threat intel", "AbuseIPDB: sending IP is reported for abuse (%d%%)" % r["score"], item["ip"])
        elif r["score"] >= 25:
            F.add("Medium", "Threat intel", "AbuseIPDB: sending IP has abuse reports (%d%%)" % r["score"], item["ip"])
        if r.get("usage") and "hosting" in (r.get("usage") or "").lower():
            F.add("Info", "Threat intel", "Origin IP belongs to a data-center / hosting provider",
                  item["ip"], "%s (%s)" % (r.get("isp"), r.get("usage")))
    for item in R["mxtoolbox"]:
        r, cmd = item["result"], item["command"]
        if "error" in r:
            continue
        if cmd == "blacklist" and r["failed"]:
            F.add("High", "Threat intel", "Sender domain is on %d blacklist(s)" % len(r["failed"]), item["domain"], "; ".join(r["failed"][:5]))
        if cmd == "dmarc":
            if not r.get("record"):
                F.add("Medium", "Threat intel", "Sender domain has no DMARC record - anyone can spoof it", item["domain"])
            elif (r.get("policy") or "").lower() == "none":
                F.add("Low", "Threat intel", "Sender domain DMARC policy is p=none (not enforced)", item["domain"], r.get("record"))
        if cmd == "spf" and not r.get("record"):
            F.add("Low", "Threat intel", "Sender domain has no SPF record", item["domain"])
    return R
