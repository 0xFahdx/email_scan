"""Text checks: urgency, credential and money lures, evasion tricks."""

import re

from ..reference import CRYPTO_SEED, KEYWORDS
from ..utils import ZERO_WIDTH_RE


def kw_hits(text, words):
    low = (text or "").lower()
    hits = []
    for w in words:
        if re.search(r"(?<!\w)%s(?!\w)" % re.escape(w.lower()), low):
            hits.append(w)
    return hits


def analyze_content(F, H, visible_text, html_info, attachments):
    subj = H["subject"] or ""
    full = subj + "\n" + (visible_text or "")
    for cat, words in KEYWORDS.items():
        hits = kw_hits(full, words)
        need = 2 if cat != "money" else 3
        if len(hits) >= need:
            title = {"urgency": "Pressure / urgency language",
                     "credentials": "Asks about passwords, login or account verification",
                     "money": "Money / prize / payment lure"}[cat]
            F.add("Medium" if cat != "money" else "Low", "Content", title, ", ".join(hits[:8]))
    sh = kw_hits(subj, KEYWORDS["urgency"] + KEYWORDS["credentials"])
    if sh:
        F.add("Low", "Content", "Suspicious words in subject", subj[:150], ", ".join(sh[:5]))
    if CRYPTO_SEED.search(full):
        F.add("Critical", "Content", "Asks for a crypto wallet recovery/seed phrase", CRYPTO_SEED.search(full).group(0))
    if any(0x1D400 <= ord(ch) <= 0x1D7FF for ch in subj):
        F.add("Low", "Content", "Stylised Unicode letters in subject (spam-filter evasion)", subj[:100])
    zw = len(ZERO_WIDTH_RE.findall((visible_text or "") + subj))
    if zw >= 5:
        F.add("Low", "Content", "Hidden zero-width characters in text (filter evasion)", "%d characters" % zw)
    real_atts = [a for a in attachments if not a["inline"] and not a["ctype"].startswith("image/")]
    if real_atts and len((visible_text or "").strip()) < 60:
        F.add("Medium", "Content", "Body is almost empty - the email exists only to deliver the attachment",
              "%d characters of text, attachment: %s" % (len((visible_text or "").strip()), real_atts[0]["name"]))
    images = (html_info.images if html_info else 0) + sum(1 for a in attachments if a["ctype"].startswith("image/"))
    if images and len((visible_text or "").strip()) < 80:
        F.add("Low", "Content", "Body is mostly images with little text (image/QR-code phishing?)",
              "%d image(s), %d characters of text" % (images, len((visible_text or "").strip())))
