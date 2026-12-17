"""Self-contained HTML report (light/dark, links defanged)."""

import datetime as dt
import html

from ..scoring import recommendations
from ..utils import defang, reg_domain


def html_report(res):
    e = html.escape
    s = res["summary"]
    vc = {"MALICIOUS": "#d92d20", "SUSPICIOUS": "#dc6803", "LOW RISK": "#0e7490", "CLEAN": "#039855"}[res["verdict"]]
    sevc = {"Critical": "#7a1fa2", "High": "#d92d20", "Medium": "#dc6803", "Low": "#0e7490", "Info": "#667085"}

    def row(k, v):
        return "<tr><th>%s</th><td>%s</td></tr>" % (e(k), v)

    o = s["origin"]
    summary_rows = "".join([
        row("From", e(s["from"] or "-")),
        row("Reply-To", e(", ".join(s["reply_to"]) or "-")),
        row("Return-Path", e(s["return_path"] or "-")),
        row("To", e(", ".join(s["to"]) or "-")),
        row("Subject", e(s["subject"] or "-")),
        row("Date", e(s["date"] or "-")),
        row("Message-ID", "<code>%s</code>" % e(s["message_id"] or "-")),
        row("X-Mailer", e(s["x_mailer"] or "-")),
        row("Built with", e(s["mailer_fingerprint"] or "unknown")),
        row("Origin", e("%s  (HELO %s, rDNS %s)" % (defang(o["ip"]), o["helo"] or "-", o["rdns"] or "-")) if o else "-"),
        row("Authentication", " ".join(
            "<span class='pill %s'>%s: %s</span>" % (
                "bad" if set(v) & {"fail", "softfail", "permerror"} else ("ok" if v == ["pass"] else "meh"),
                k.upper(), e("/".join(v) or "none"))
            for k, v in s["auth"].items())),
    ])

    ind_rows = "".join(
        "<tr><td><span class='sev' style='background:%s'>%s</span></td><td>%s</td><td><b>%s</b>%s</td><td class='mono'>%s</td></tr>" % (
            sevc[i["severity"]], e(i["severity"]), e(i["category"]), e(i["title"]),
            ("<div class='muted'>%s</div>" % e(i["detail"])) if i["detail"] else "", e(defang(i["value"])[:400]))
        for i in res["indicators"]) or "<tr><td colspan=4>No indicators.</td></tr>"

    hop_rows = "".join(
        "<tr><td>%d</td><td>%s</td><td class='mono'>%s</td><td>%s</td><td>%s</td></tr>" % (
            n, e(h["from"] or "?"), e(", ".join(h["ips"])), e(h["by"] or "?"), e(h["date"]))
        for n, h in enumerate(res["hops"], 1)) or "<tr><td colspan=5>No Received headers.</td></tr>"

    vt_map = {(i["type"], i["target"]): i["result"] for i in res["intel"].get("virustotal", [])}

    def vt_cell(kind, target):
        r = vt_map.get((kind, target))
        if not r:
            return "<span class='muted'>-</span>"
        if r.get("found") is False:
            return "<span class='muted'>not in VT</span>"
        if "error" in r:
            return "<span class='muted'>%s</span>" % e(r["error"])
        cls = "bad" if r["malicious"] else ("meh" if r["suspicious"] else "ok")
        return "<a class='pill %s' href='%s' target='_blank' rel='noopener'>%d/%d</a>" % (
            cls, e(r["link"]), r["malicious"], r["malicious"] + r["suspicious"] + r["harmless"] + r["undetected"])

    url_rows = "".join(
        "<tr><td class='mono'>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            e(defang(u["url"])[:300]), e(u["source"]), vt_cell("domain", reg_domain(u["domain"])), vt_cell("url", u["url"]))
        for u in res["urls"][:300]) or "<tr><td colspan=4>No links.</td></tr>"

    att_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%d</td><td class='mono'>%s<br>md5 %s</td><td>%s</td><td>%s</td></tr>" % (
            e(a["name"]), e(a["content_type"]), a["size"], e(a["sha256"]), e(a["md5"]),
            e("; ".join(a["notes"])), vt_cell("file", a["sha256"]))
        for a in res["attachments"]) or "<tr><td colspan=6>No attachments.</td></tr>"

    intel_rows = []
    for it in res["intel"].get("virustotal", []):
        r = it["result"]
        if r.get("found"):
            extra = []
            if r.get("creation_date"):
                extra.append("created %s" % dt.datetime.fromtimestamp(r["creation_date"], dt.timezone.utc).date())
            for k in ("registrar", "country", "as_owner", "type", "threat_label"):
                if r.get(k):
                    extra.append("%s: %s" % (k, r[k]))
            intel_rows.append(("VirusTotal", it["type"], it["target"], vt_cell(it["type"], it["target"]), ", ".join(extra)))
        else:
            intel_rows.append(("VirusTotal", it["type"], it["target"], vt_cell(it["type"], it["target"]), it["label"]))
    for it in res["intel"].get("abuseipdb", []):
        r = it["result"]
        if "error" in r:
            continue
        cls = "bad" if r["score"] >= 50 else ("meh" if r["score"] >= 25 else "ok")
        intel_rows.append(("AbuseIPDB", "ip", it["ip"],
                           "<a class='pill %s' href='%s' target='_blank' rel='noopener'>%s%%</a>" % (cls, e(r["link"]), r["score"]),
                           "%s, %s, %s, %s reports%s" % (r["country"], r["isp"], r["usage"], r["reports"], ", TOR" if r.get("tor") else "")))
    for it in res["intel"].get("mxtoolbox", []):
        r = it["result"]
        if "error" in r:
            continue
        cls = "bad" if r["failed"] else ("meh" if r["warnings"] else "ok")
        detail = "; ".join(r["failed"] + r["warnings"]) or r.get("record", "") or "%d checks passed" % r["passed"]
        intel_rows.append(("MXToolbox", it["command"], it["domain"],
                           "<a class='pill %s' href='%s' target='_blank' rel='noopener'>%d failed</a>" % (cls, e(r["link"]), len(r["failed"])),
                           detail))
    intel_html = "".join(
        "<tr><td>%s</td><td>%s</td><td class='mono'>%s</td><td>%s</td><td>%s</td></tr>" % (
            e(a), e(b), e(defang(cc)), d, e(str(x))) for a, b, cc, d, x in intel_rows) or \
        "<tr><td colspan=5>Threat intelligence was not run (offline or no API keys).</td></tr>"

    ioc_rows = "".join("<tr><td>%s</td><td class='mono'>%s</td><td>%s</td></tr>" % (
        e(i["type"]), e(i["defanged"]), e(i["context"])) for i in res["iocs"])
    recs = "".join("<li>%s</li>" % e(r) for r in recommendations(res))

    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PhishScan - %(title)s</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--text:#101828;--muted:#667085;--line:#e4e7ec}
@media (prefers-color-scheme:dark){:root{--bg:#0c111d;--card:#161b26;--text:#f5f5f6;--muted:#94969c;--line:#2a3140}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:1200px;margin:0 auto;padding:24px}
.hero{display:flex;gap:20px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px 24px;margin-bottom:18px}
.badge{background:%(vc)s;color:#fff;border-radius:12px;padding:14px 18px;text-align:center;min-width:130px}
.badge b{display:block;font-size:24px;letter-spacing:.5px}.badge span{font-size:12px;opacity:.9}
h1{font-size:18px;margin:0 0 4px}h2{font-size:15px;margin:0 0 10px}
section{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:18px;overflow-x:auto}
table{width:100%%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:7px 8px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;white-space:nowrap}
.kv th{width:150px}.mono,code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;word-break:break-all}
.muted{color:var(--muted);font-size:12px}.sev{color:#fff;border-radius:6px;padding:2px 8px;font-size:12px;font-weight:600}
.pill{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;margin:1px 2px;text-decoration:none}
.ok{background:#d1fadf;color:#05603a}.bad{background:#fee4e2;color:#b42318}.meh{background:#fef0c7;color:#93370d}
details pre{white-space:pre-wrap;word-break:break-all;font-size:12px;max-height:500px;overflow:auto}
ul{margin:0;padding-left:20px}footer{color:var(--muted);font-size:12px;text-align:center;padding:8px}
</style></head><body><div class="wrap">
<div class="hero"><div class="badge"><b>%(verdict)s</b><span>risk %(score)d / 100</span></div>
<div><h1>%(subject)s</h1><div class="muted">%(file)s - analyzed %(at)s</div><div style="margin-top:6px">%(vtext)s</div></div></div>
%(types)s<section><h2>Recommended actions</h2><ul>%(recs)s</ul></section>
<section><h2>Email summary</h2><table class="kv">%(summary)s</table></section>
<section><h2>Indicators (%(nind)d)</h2><table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Value</th></tr>%(ind)s</table></section>
<section><h2>Threat intelligence</h2><table><tr><th>Source</th><th>Type</th><th>Target</th><th>Result</th><th>Details</th></tr>%(intel)s</table></section>
<section><h2>Delivery path (first hop -> mailbox)</h2><table><tr><th>#</th><th>From (HELO)</th><th>IP</th><th>Received by</th><th>Time</th></tr>%(hops)s</table></section>
<section><h2>Links (%(nurl)d)</h2><table><tr><th>URL (defanged)</th><th>Found in</th><th>VT domain</th><th>VT URL</th></tr>%(urls)s</table></section>
<section><h2>Attachments (%(natt)d)</h2><table><tr><th>Name</th><th>Type</th><th>Bytes</th><th>Hashes</th><th>Notes</th><th>VT</th></tr>%(atts)s</table></section>
<section><h2>IOCs (%(nioc)d)</h2><table><tr><th>Type</th><th>Value (defanged)</th><th>Context</th></tr>%(iocs)s</table></section>
<section><details><summary><b>Authentication headers</b></summary><pre>%(authh)s</pre></details></section>
<section><details><summary><b>Raw headers</b></summary><pre>%(raw)s</pre></details></section>
<footer>%(tool)s - links are defanged on purpose - do not visit them from a normal browser</footer>
</div></body></html>""" % {
        "title": e(res["label"]), "vc": vc, "verdict": e(res["verdict"]), "score": res["score"],
        "subject": e(s["subject"] or "(no subject)"), "file": e(res["label"]), "at": e(res["analyzed_at"]),
        "vtext": e(res["verdict_text"]), "recs": recs,
        "types": ("<section><h2>What kind of attack is this?</h2>%s</section>" % "".join(
            "<div style='margin-bottom:8px'><span class='pill bad'>%s</span><ul>%s</ul></div>" % (
                e(a["type"]), "".join("<li>%s</li>" % e(r) for r in a["reasons"][:8]))
            for a in res["attack_types"])) if res["attack_types"] else "", "summary": summary_rows,
        "nind": len(res["indicators"]), "ind": ind_rows, "intel": intel_html, "hops": hop_rows,
        "nurl": len(res["urls"]), "urls": url_rows, "natt": len(res["attachments"]), "atts": att_rows,
        "nioc": len(res["iocs"]), "iocs": ioc_rows,
        "authh": e("\n\n".join("%s: %s" % (a["header"], a["value"]) for a in res["auth_headers"]) or "-"),
        "raw": e(res["raw_headers"]), "tool": e(res["tool"]),
    }
