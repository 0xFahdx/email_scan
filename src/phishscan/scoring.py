"""Risk score, verdict, attack type and recommended actions."""

import collections

from .reference import SEV_WEIGHT


def score_findings(items):
    groups = collections.defaultdict(list)
    for it in items:
        groups[it["title"]].append(it)
    score = 0.0
    for title, its in groups.items():
        w = max(SEV_WEIGHT[i["severity"]] for i in its)
        score += w + 0.25 * w * min(len(its) - 1, 2)
    score = int(min(100, round(score)))
    if score >= 60:
        verdict = "MALICIOUS"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    elif score >= 10:
        verdict = "LOW RISK"
    else:
        verdict = "CLEAN"
    return score, verdict


def classify(items, H):
    """Name the kind of attack, with the reasons. Returns list of {type, reasons}."""
    titles = [(i["severity"], i["title"], i["value"]) for i in items if i["severity"] != "Info"]
    def having(*words):
        return [t for sev, t, v in titles if any(w.lower() in t.lower() for w in words)]
    spoof_signals = having("SPF failed", "DMARC failed", "compauth", "DMARC not enforced", "Reply-To goes",
                           "Forged X-Mailer", "lookalike name")
    out = []
    imp = having("impersonates", "Lookalike", "Brand name", "Display name contains a different",
                 "Punycode", "Organisation/role name sent from a free")
    role = having("internal/system role")
    if imp or (role and spoof_signals) or (len(having("SPF failed", "DMARC failed", "compauth")) and H.get("from_domain")):
        reasons = imp + (role if spoof_signals else []) + spoof_signals
        kinds = []
        if having("impersonates", "Brand name", "Lookalike", "Punycode"):
            kinds.append("brand")
        if role:
            kinds.append("internal IT/role")
        if having("SPF failed", "DMARC failed", "compauth", "DMARC not enforced"):
            kinds.append("sender-domain spoofing")
        out.append({"type": "Impersonation" + (" (%s)" % ", ".join(kinds) if kinds else ""),
                    "reasons": sorted(set(reasons))})
    cred = having("password", "login, or account", "login or account", "pre-filled with the recipient",
                  "login form", "Link text shows one domain", "hides the real host")
    if cred:
        out.append({"type": "Credential phishing", "reasons": sorted(set(cred))})
    mal = [t for sev, t, v in titles if (sev in ("Critical", "High") and ("Attachment" in t or "attachment" in t
           or "executable" in t.lower() or "macro" in t.lower() or "PDF contains" in t))] + having("Link downloads")
    if mal:
        out.append({"type": "Malware delivery", "reasons": sorted(set(mal))})
    if having("seed phrase"):
        out.append({"type": "Crypto wallet theft", "reasons": having("seed phrase")})
    money = having("Money / prize")
    if money and (having("Reply-To goes", "free webmail") or len(titles) >= 4):
        out.append({"type": "Financial scam / BEC", "reasons": sorted(set(money + having("Reply-To goes", "free webmail")))})
    elif money:
        out.append({"type": "Spam / marketing lure", "reasons": money})
    if not out:
        top = [t for sev, t, v in titles if sev in ("Critical", "High", "Medium")][:5]
        if top:
            out.append({"type": "Phishing / deceptive email (generic)", "reasons": top})
    return out


VERDICT_TEXT = {
    "MALICIOUS": "Very likely phishing / malicious. Do not click or reply. Quarantine and block the IOCs.",
    "SUSPICIOUS": "Suspicious. Needs manual review before anyone interacts with it.",
    "LOW RISK": "Some weak signals only. Probably legitimate or marketing, but stay alert.",
    "CLEAN": "No significant phishing indicators found.",
}


def recommendations(res):
    v = res["verdict"]
    if v == "MALICIOUS":
        return ["Quarantine / purge this email from all mailboxes (search by subject, sender and Message-ID).",
                "Block the sender address, Reply-To address, link domains and origin IP (see iocs.csv).",
                "Check proxy/DNS logs for anyone who opened the links; reset passwords and revoke sessions for them.",
                "If an attachment was opened, isolate the device and scan it.",
                "Report the sender domain/IP (abuse contact) and the URLs to your email security vendor."]
    if v == "SUSPICIOUS":
        return ["Hold the email and review it manually before releasing.",
                "Verify the request with the sender through a known, separate channel.",
                "Consider blocking the suspicious links/domains listed in iocs.csv."]
    if v == "LOW RISK":
        return ["Probably not dangerous, but confirm unusual requests with the sender.",
                "No blocking needed unless other reports come in."]
    return ["No action needed."]
