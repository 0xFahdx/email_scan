"""Attachment checks: dangerous types, HTML smuggling, macros, archives, PDFs, hashes."""

import hashlib
import io
import os
import re
import zipfile
import zlib

from ..reference import ARCHIVE_EXT, DANGEROUS_EXT, HTML_EXT, MACRO_EXT, OLD_OFFICE_EXT
from ..utils import URL_TEXT_RE, ext_of
from .html_body import BodyHTMLParser, clean_url, is_web_url


def analyze_attachments(F, attachments, urls):
    results = []
    for a in attachments:
        data = a["data"] or b""
        info = {"name": a["name"], "content_type": a["ctype"], "size": len(data), "inline": a["inline"],
                "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
                "sha256": hashlib.sha256(data).hexdigest(), "notes": []}
        name = a["name"]
        low = name.lower()
        ext = ext_of(name)
        where = "Attachment: %s" % name
        if "‮" in name:
            F.add("Critical", "Attachment", "Filename uses right-to-left override to fake its extension", name)
        if ext in DANGEROUS_EXT:
            F.add("Critical", "Attachment", "Executable / script attachment (.%s)" % ext, name)
        parts = low.split(".")
        if len(parts) >= 3 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"} and \
                (ext in DANGEROUS_EXT or ext in HTML_EXT or ext in ARCHIVE_EXT):
            F.add("Critical", "Attachment", "Double extension hides the real file type", name)
        if ext in HTML_EXT or a["ctype"] in ("text/html", "image/svg+xml"):
            F.add("High", "Attachment", "HTML/SVG attachment (used for fake login pages / HTML smuggling)", name)
            txt = data.decode("utf-8", errors="replace")
            if re.search(r"atob\(|unescape\(|fromCharCode|document\.write\(|eval\(|window\.location|location\.href|\.submit\(\)", txt):
                F.add("High", "Attachment", "Attachment contains obfuscated / redirecting JavaScript", name)
                info["notes"].append("obfuscated or redirecting JavaScript")
            hp = BodyHTMLParser()
            try:
                hp.feed(txt)
            except Exception:
                pass
            for f in hp.forms:
                if f["password"]:
                    F.add("High", "Attachment", "Attachment is a login form asking for a password", name)
            for u in URL_TEXT_RE.findall(txt):
                u = clean_url(u)
                if is_web_url(u):
                    urls.append((u, where))
        stem = os.path.splitext(name)[0]
        if not a["inline"] and re.fullmatch(r"[A-Z0-9_\-]{12,}", stem) and re.search(r"\d", stem) and re.search(r"[A-Z]", stem):
            F.add("Low", "Attachment", "Attachment has a random-looking name (generated per victim)", name)
        if ext in MACRO_EXT:
            F.add("High", "Attachment", "Macro-enabled Office document", name)
        if ext in OLD_OFFICE_EXT:
            F.add("Medium", "Attachment", "Legacy Office/RTF document (can carry macros/exploits)", name)
        if ext in ("docx", "xlsx", "pptx") or ext in MACRO_EXT:
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    if any(n.lower().endswith("vbaproject.bin") for n in z.namelist()):
                        F.add("High", "Attachment", "Office document contains VBA macros", name)
                        info["notes"].append("contains vbaProject.bin (macros)")
            except Exception:
                pass
        if ext in ARCHIVE_EXT:
            F.add("Medium", "Attachment", "Archive attachment (.%s) - contents can't be scanned by filters" % ext, name)
            if ext == "zip":
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as z:
                        names = z.namelist()
                        info["notes"].append("archive contains: " + ", ".join(names[:15]))
                        if any(zi.flag_bits & 0x1 for zi in z.infolist()):
                            F.add("High", "Attachment", "Password-protected archive (hides content from scanners)", name)
                        for n in names:
                            if ext_of(n) in DANGEROUS_EXT or ext_of(n) in HTML_EXT:
                                F.add("Critical", "Attachment", "Archive contains executable/HTML file", "%s -> %s" % (name, n))
                except Exception:
                    info["notes"].append("could not open archive")
        if ext == "pdf" or a["ctype"] == "application/pdf":
            flags = []
            for token, label in ((b"/JavaScript", "JavaScript"), (b"/JS", "JavaScript"), (b"/OpenAction", "OpenAction"),
                                 (b"/AA", "auto-action"), (b"/Launch", "Launch action"),
                                 (b"/EmbeddedFile", "embedded file"), (b"/AcroForm", "form"), (b"/URI", "links")):
                if token in data and label not in flags:
                    flags.append(label)
            if flags:
                info["notes"].append("PDF features: " + ", ".join(flags))
            if "JavaScript" in flags or "Launch action" in flags:
                F.add("High", "Attachment", "PDF contains JavaScript / launch actions", name)
            if "embedded file" in flags:
                F.add("Medium", "Attachment", "PDF has an embedded file", name)
            pdf_urls = []
            blobs = [data]
            for sm in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
                try:
                    blobs.append(zlib.decompress(sm.group(1)))
                except Exception:
                    pass
                if len(blobs) > 400:
                    break
            for m in (mm for b in blobs for mm in re.finditer(rb"/URI\s*\(([^)]{4,2000})\)", b)):
                u = clean_url(m.group(1).decode("latin-1", errors="replace"))
                if is_web_url(u) and u not in pdf_urls:
                    pdf_urls.append(u)
            for u in pdf_urls:
                urls.append((u, where))
            if pdf_urls:
                info["notes"].append("%d link(s) inside the PDF" % len(pdf_urls))
                F.add("Medium", "Attachment", "PDF attachment contains clickable links (common lure)", name,
                      "; ".join(pdf_urls[:3]))
            if b"/ObjStm" in data:
                info["notes"].append("PDF uses object streams - some objects could not be inspected")
        results.append(info)
    return results
