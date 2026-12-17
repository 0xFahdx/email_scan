"""Plain-text report."""

import datetime as dt

from ..scoring import recommendations
from ..utils import defang


def text_report(res):
    s = res["summary"]
    L = []
    L.append("=" * 72)
    L.append("PHISHSCAN REPORT  -  %s" % res["label"])
    L.append("Analyzed: %s   Tool: %s" % (res["analyzed_at"], res["tool"]))
    L.append("=" * 72)
    L.append("VERDICT: %s  (risk score %d/100)" % (res["verdict"], res["score"]))
    L.append(res["verdict_text"])
    for a in res["attack_types"]:
        L.append("  TYPE: %s" % a["type"])
        for r in a["reasons"][:6]:
            L.append("        - %s" % r)
    L.append("")
    L.append("EMAIL")
    L.append("  From        : %s" % s["from"])
    L.append("  Reply-To    : %s" % (", ".join(s["reply_to"]) or "-"))
    L.append("  Return-Path : %s" % (s["return_path"] or "-"))
    L.append("  To          : %s" % (", ".join(s["to"]) or "-"))
    L.append("  Subject     : %s" % s["subject"])
    L.append("  Date        : %s" % s["date"])
    L.append("  Message-ID  : %s" % s["message_id"])
    L.append("  X-Mailer    : %s" % (s["x_mailer"] or "-"))
    L.append("  Built with  : %s" % (s["mailer_fingerprint"] or "unknown"))
    o = s["origin"]
    L.append("  Origin      : %s" % ("%s  HELO=%s  rDNS=%s" % (o["ip"], o["helo"] or "-", o["rdns"] or "-") if o else "-"))
    L.append("  Auth        : " + "  ".join("%s=%s" % (k.upper(), "/".join(v) or "-") for k, v in s["auth"].items()))
    L.append("")
    L.append("INDICATORS (%d)" % len(res["indicators"]))
    for it in res["indicators"]:
        L.append("  [%-8s] %s" % (it["severity"], it["title"]))
        if it["value"]:
            L.append("             value : %s" % defang(it["value"])[:300])
        if it["detail"]:
            L.append("             detail: %s" % it["detail"][:300])
    L.append("")
    L.append("DELIVERY PATH (first hop -> last)")
    for i, h in enumerate(res["hops"], 1):
        L.append("  %2d. from %s %s -> by %s  %s" % (i, h["from"] or "?", ("[" + ", ".join(h["ips"]) + "]") if h["ips"] else "",
                                                  h["by"] or "?", h["date"]))
    L.append("")
    L.append("THREAT INTELLIGENCE")
    I = res["intel"]
    if not any(I.values()):
        L.append("  (not run)")
    for it in I.get("virustotal", []):
        r = it["result"]
        if r.get("found"):
            L.append("  VirusTotal %-6s %s : malicious=%s suspicious=%s harmless=%s%s" % (
                it["type"], defang(it["target"]), r["malicious"], r["suspicious"], r["harmless"],
                ("  created=%s" % dt.datetime.fromtimestamp(r["creation_date"], dt.timezone.utc).date()) if r.get("creation_date") else ""))
        elif r.get("found") is False:
            L.append("  VirusTotal %-6s %s : not seen by VirusTotal" % (it["type"], defang(it["target"])))
    for it in I.get("abuseipdb", []):
        r = it["result"]
        if "error" not in r:
            L.append("  AbuseIPDB  %s : score=%s%% country=%s isp=%s usage=%s reports=%s" % (
                defang(it["ip"]), r["score"], r["country"], r["isp"], r["usage"], r["reports"]))
    for it in I.get("mxtoolbox", []):
        r = it["result"]
        if "error" not in r:
            L.append("  MXToolbox  %-9s %s : failed=%d warnings=%d %s" % (it["command"], it["domain"], len(r["failed"]),
                                                                       len(r["warnings"]), r.get("record", "") or ""))
    L.append("")
    L.append("URLS (%d)" % len(res["urls"]))
    for u in res["urls"][:200]:
        L.append("  %s   [%s]" % (defang(u["url"]), u["source"]))
    L.append("")
    L.append("ATTACHMENTS (%d)" % len(res["attachments"]))
    for a in res["attachments"]:
        L.append("  %s  (%s, %d bytes%s)" % (a["name"], a["content_type"], a["size"], ", inline" if a["inline"] else ""))
        L.append("     sha256 %s" % a["sha256"])
        L.append("     md5    %s" % a["md5"])
        for n in a["notes"]:
            L.append("     note   %s" % n)
    L.append("")
    L.append("RECOMMENDED ACTIONS")
    for a in recommendations(res):
        L.append("  - " + a)
    L.append("")
    return "\n".join(L)
